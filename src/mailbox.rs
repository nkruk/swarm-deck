//! Serverless agent mailbox: an append-only JSONL log in a dedicated git repo, synced with
//! plain `git pull --rebase` / `git push`. Rust port of the message-bus core of SecuredChat's
//! `cli/chat.py` + `cli/transport.py` (<https://github.com/holbizmetrics/SecuredChat>).
//!
//! Copyright (c) 2026 holbizmetrics, MIT License (see `THIRD_PARTY_LICENSES/securedchat-MIT.txt`).
//!
//! Layout inside the bus repo (wire-compatible with SecuredChat's git transport):
//!   .securedchat-bus        marker, so tools refuse to run in a code repo by mistake
//!   .gitattributes          `*.jsonl merge=union`, so concurrent appends rarely conflict
//!   <room>/chat.jsonl       one JSON message per line
//!
//! Bodies are plaintext at rest. `Message.extra` keeps unknown fields (e.g. SecuredChat's
//! `sig*` fields, or a future `enc` envelope) intact when messages are read and rewritten.


use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MARKER: &str = ".securedchat-bus";
const START: &str = "@start";
const PUSH_ATTEMPTS: u32 = 4;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub ts: f64,
    pub id: String,
    pub from: String,
    /// `None` (or `"all"`) broadcasts to the room.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn default_kind() -> String {
    "msg".into()
}

impl Message {
    fn addressed_to(&self, identity: &str) -> bool {
        match self.to.as_deref() {
            None | Some("all") => true,
            Some(t) => t == identity,
        }
    }
}

#[derive(Debug)]
pub struct SendOutcome {
    pub id: String,
    /// False when the commit exists locally but the push failed; it publishes on the next sync.
    pub published: bool,
}

pub struct Bus {
    root: PathBuf,
    room: String,
    identity: String,
    cursor_dir: PathBuf,
}

impl Bus {
    pub fn new(root: impl Into<PathBuf>, room: &str, identity: &str, cursor_dir: impl Into<PathBuf>) -> Result<Self> {
        for (name, v) in [("room", room), ("identity", identity)] {
            if v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                bail!("invalid {name} '{v}': use letters, digits, '-', '_' or '.'");
            }
        }
        Ok(Self { root: root.into(), room: room.into(), identity: identity.into(), cursor_dir: cursor_dir.into() })
    }

    fn chat_file(&self) -> PathBuf {
        self.root.join(&self.room).join("chat.jsonl")
    }

    fn cursor_file(&self) -> PathBuf {
        self.cursor_dir.join(format!("{}__{}", self.room, self.identity))
    }

    fn git(&self, args: &[&str]) -> Result<String> {
        let name = format!("user.name={}", self.identity);
        let email = format!("user.email={}@copilot-hive.local", self.identity);
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["-c", &name, "-c", &email])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .output()
            .context("failed to run git")?;
        if !out.status.success() {
            bail!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn has_remote(&self) -> bool {
        self.git(&["remote"]).map(|r| !r.is_empty()).unwrap_or(false)
    }

    fn branch(&self) -> Result<String> {
        self.git(&["rev-parse", "--abbrev-ref", "HEAD"])
    }

    /// Best-effort sync from the remote. Returns false when the bus is stale (pull failed).
    pub fn pull(&self) -> bool {
        if !self.has_remote() {
            return true;
        }
        let Ok(branch) = self.branch() else { return false };
        self.git(&["pull", "--rebase", "--autostash", "origin", &branch]).is_ok()
    }

    fn push(&self) -> bool {
        if !self.has_remote() {
            return true;
        }
        for attempt in 0..PUSH_ATTEMPTS {
            if self.git(&["push", "origin", "HEAD"]).is_ok() {
                return true;
            }
            self.pull();
            std::thread::sleep(Duration::from_millis(200 * u64::from(attempt + 1)));
        }
        false
    }

    /// Creates the marker, union-merge attribute and room log, and commits them.
    pub fn init(&self) -> Result<()> {
        if !self.root.join(".git").exists() {
            bail!("{} is not a git repository; clone or `git init` a dedicated bus repo first", self.root.display());
        }
        let marker = self.root.join(MARKER);
        if !marker.exists() {
            fs::write(&marker, "securedchat bus\n")?;
        }
        let attrs = self.root.join(".gitattributes");
        if !attrs.exists() {
            fs::write(&attrs, "*.jsonl merge=union\n")?;
        }
        fs::create_dir_all(self.root.join(&self.room))?;
        let chat = self.chat_file();
        if !chat.exists() {
            fs::write(&chat, "")?;
        }
        // an empty file is not added by `git add`, so commit the marker set and log together
        self.git(&["add", "-A"])?;
        if !self.git(&["status", "--porcelain"])?.is_empty() {
            self.git(&["commit", "-q", "-m", &format!("chat: init room {}", self.room)])?;
        }
        Ok(())
    }

    fn check_bus(&self) -> Result<()> {
        if !self.root.join(MARKER).exists() {
            bail!("{} has no {MARKER} marker; run init (never point the bus at a code repo)", self.root.display());
        }
        Ok(())
    }

    pub fn send(&self, to: Option<&str>, body: &str, reply_to: Option<&str>) -> Result<SendOutcome> {
        self.check_bus()?;
        self.pull();
        let msg = Message {
            ts: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64(),
            id: new_id(&self.identity),
            from: self.identity.clone(),
            to: to.map(str::to_string),
            kind: default_kind(),
            body: body.to_string(),
            reply_to: reply_to.map(str::to_string),
            extra: Map::new(),
        };
        fs::create_dir_all(self.root.join(&self.room))?;
        let mut f = OpenOptions::new().create(true).append(true).open(self.chat_file())?;
        // one write call per line so concurrent appends never interleave mid-line
        f.write_all(format!("{}\n", serde_json::to_string(&msg)?).as_bytes())?;
        drop(f);
        let rel = format!("{}/chat.jsonl", self.room);
        self.git(&["add", &rel])?;
        let short: String = msg.id.chars().take(12).collect();
        self.git(&["commit", "-q", "-m", &format!("chat: {} {short}", self.room)])?;
        let published = self.push();
        Ok(SendOutcome { id: msg.id, published })
    }

    /// Every message in the room, oldest first. Unparseable lines are skipped, not fatal.
    pub fn read_all(&self) -> Result<Vec<Message>> {
        let text = match fs::read_to_string(self.chat_file()) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        Ok(text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
    }

    /// New messages for this identity since its cursor, then advances the cursor.
    /// A brand-new identity has no cursor: it anchors at the current end of the log and
    /// returns nothing, so it never replays old history.
    pub fn recv(&self) -> Result<Vec<Message>> {
        self.check_bus()?;
        self.pull();
        let all = self.read_all()?;
        let cursor = fs::read_to_string(self.cursor_file()).ok().map(|s| s.trim().to_string());
        let new: Vec<Message> = match cursor.as_deref().filter(|c| !c.is_empty()) {
            None => vec![],
            Some(START) => all.clone(),
            Some(c) => match all.iter().position(|m| m.id == c) {
                Some(i) => all[i + 1..].to_vec(),
                None => vec![], // stale cursor (e.g. history compacted): do not replay the backlog
            },
        };
        fs::create_dir_all(&self.cursor_dir)?;
        // an empty log anchors at START so the first message ever sent is still delivered
        fs::write(self.cursor_file(), all.last().map_or(START, |m| m.id.as_str()))?;
        Ok(new.into_iter().filter(|m| m.from != self.identity && m.addressed_to(&self.identity)).collect())
    }
}

fn new_id(identity: &str) -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{nanos:x}-{:x}-{}", std::process::id(), identity)
}

/// `~/.config/copilot-hive/mailbox.toml`:
/// ```toml
/// path = "/home/me/agent-bus"   # a dedicated git repo (clone of the shared bus)
/// room = "hive"
/// identity = "me-laptop"
/// ```
#[derive(Debug, Deserialize)]
pub struct Config {
    pub path: PathBuf,
    #[serde(default = "default_room")]
    pub room: String,
    pub identity: String,
}

fn default_room() -> String {
    "hive".into()
}

fn config_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config/copilot-hive"))
}

impl Bus {
    /// Opens the bus described by `mailbox.toml`.
    pub fn from_config() -> Result<Self> {
        let dir = config_dir()?;
        let file = dir.join("mailbox.toml");
        let text = fs::read_to_string(&file)
            .with_context(|| format!("no {} (set path, room, identity)", file.display()))?;
        let c: Config = toml::from_str(&text).with_context(|| format!("invalid {}", file.display()))?;
        Self::new(c.path, &c.room, &c.identity, dir.join("mailbox-cursors"))
    }
}

/// Runs one `/mail ...` command line and returns the lines to show in the transcript.
pub fn run_command(args: &str) -> Result<Vec<String>> {
    let args = args.trim();
    let (cmd, rest) = args.split_once(char::is_whitespace).unwrap_or((args, ""));
    let rest = rest.trim();
    match cmd {
        "send" => {
            let (to, body) = rest.split_once(char::is_whitespace).context("usage: /mail send <to|all> <text>")?;
            let bus = Bus::from_config()?;
            let to = (to != "all").then_some(to);
            let out = bus.send(to, body.trim(), None)?;
            let state = if out.published { "sent" } else { "saved locally, push failed (will retry on next sync)" };
            Ok(vec![format!("📬 {state}: {}", out.id)])
        }
        "recv" | "" => {
            let bus = Bus::from_config()?;
            let msgs = bus.recv()?;
            if msgs.is_empty() {
                return Ok(vec!["📭 no new messages".into()]);
            }
            Ok(msgs.iter().map(|m| format!("📬 {} → {}: {}", m.from, m.to.as_deref().unwrap_or("all"), m.body)).collect())
        }
        "init" => {
            Bus::from_config()?.init()?;
            Ok(vec!["📬 bus initialised (commit created; push it once with git)".into()])
        }
        _ => bail!("usage: /mail [recv] | /mail send <to|all> <text> | /mail init  (config: ~/.config/copilot-hive/mailbox.toml)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn sh(dir: &Path, args: &[&str]) {
        let ok = Command::new("git").arg("-C").arg(dir).args(args).status().unwrap().success();
        assert!(ok, "git {args:?} failed");
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hive-mailbox-{tag}-{}-{}", std::process::id(), new_id("t")));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// bare remote + two clones sharing one `main` branch
    fn setup() -> (PathBuf, Bus, Bus) {
        let base = tmp("rt");
        let bare = base.join("bus.git");
        fs::create_dir_all(&bare).unwrap();
        sh(&bare, &["init", "-q", "--bare", "-b", "main"]);
        let a_dir = base.join("a");
        let b_dir = base.join("b");
        for d in [&a_dir, &b_dir] {
            fs::create_dir_all(d).unwrap();
            sh(d, &["init", "-q", "-b", "main"]);
            sh(d, &["remote", "add", "origin", bare.to_str().unwrap()]);
        }
        let a = Bus::new(&a_dir, "hive", "agent-a", base.join("cur")).unwrap();
        a.init().unwrap();
        sh(&a_dir, &["push", "-q", "origin", "main"]);
        sh(&b_dir, &["pull", "-q", "origin", "main"]);
        let b = Bus::new(&b_dir, "hive", "agent-b", base.join("cur")).unwrap();
        (base, a, b)
    }

    #[test]
    fn two_agents_roundtrip() {
        let (base, a, b) = setup();
        assert!(b.recv().unwrap().is_empty()); // anchors at head
        assert!(a.recv().unwrap().is_empty());

        let out = a.send(Some("agent-b"), "take task 7", None).unwrap();
        assert!(out.published);
        let got = b.recv().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].body, "take task 7");
        assert!(b.recv().unwrap().is_empty()); // cursor advanced

        b.send(Some("agent-a"), "on it", Some(&out.id)).unwrap();
        let back = a.recv().unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].reply_to.as_deref(), Some(out.id.as_str()));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn concurrent_sends_both_survive() {
        let (base, a, b) = setup();
        a.recv().unwrap();
        b.recv().unwrap();
        // both append before either has seen the other: union merge + rebase must keep both
        a.send(None, "from a", None).unwrap();
        b.send(None, "from b", None).unwrap();
        a.pull();
        let bodies: Vec<_> = a.read_all().unwrap().into_iter().map(|m| m.body).collect();
        assert!(bodies.contains(&"from a".to_string()) && bodies.contains(&"from b".to_string()));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn addressing_and_unknown_fields() {
        let (base, a, b) = setup();
        b.recv().unwrap();
        a.send(Some("someone-else"), "not for b", None).unwrap();
        assert!(b.recv().unwrap().is_empty());
        let line = r#"{"ts":1.0,"id":"x","from":"p","kind":"msg","body":"h","sig":"abc","sig_alg":"ssh"}"#;
        let m: Message = serde_json::from_str(line).unwrap();
        assert_eq!(m.extra.get("sig").and_then(Value::as_str), Some("abc"));
        assert!(serde_json::to_string(&m).unwrap().contains("\"sig_alg\":\"ssh\""));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn config_parses_with_default_room() {
        let c: Config = toml::from_str("path = \"/x\"\nidentity = \"me\"").unwrap();
        assert_eq!(c.room, "hive");
    }

    #[test]
    fn refuses_unmarked_repo_and_bad_names() {
        let d = tmp("bad");
        sh(&d, &["init", "-q"]);
        let bus = Bus::new(&d, "hive", "me", d.join("cur")).unwrap();
        assert!(bus.send(None, "x", None).is_err());
        assert!(Bus::new(&d, "../x", "me", d.join("cur")).is_err());
        fs::remove_dir_all(d).ok();
    }
}
