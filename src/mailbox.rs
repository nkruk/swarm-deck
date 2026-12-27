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
//! Bodies are plaintext at rest unless encryption is configured (see `Crypto`): then the body is
//! sealed with age (post-quantum hybrid keys) into an `enc` envelope and only `from`/`to`/`ts`/`id`/`reply_to`
//! stay readable. `Message.extra` keeps unknown fields (e.g. SecuredChat's `sig*` fields)
//! intact when messages are read and rewritten.


use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use age::pq;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::sync::Mutex;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MARKER: &str = ".securedchat-bus";
/// Serialises bus operations inside this process (UI commands vs. the background poller).
static BUS_LOCK: Mutex<()> = Mutex::new(());
const SIG_ALG: &str = "ed25519-raw";
/// How many delivered message ids are remembered per room/identity (oldest forgotten first).
const MAX_SEEN: usize = 5000;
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

/// Optional end-to-end body encryption (age, pq keys; compatible with the `age` CLI).
/// GitHub and the bus repo see only ciphertext, but `from`, `to`, `ts` and `reply_to` stay visible,
/// and whatever process decrypts (this app) is part of the trusted endpoint.
#[derive(Default)]
pub struct Crypto {
    pub identity: Option<pq::Identity>,
    /// name -> public key (`age1pq1...`), as the other agents' identities are addressed.
    pub recipients: BTreeMap<String, pq::Recipient>,
    /// Fail the send instead of falling back to plaintext when a recipient has no key.
    pub require: bool,
}

const ENC_VERSION: u64 = 1;
const ENC_ALG: &str = "age-pq";

impl Crypto {
    fn seal(&self, to: Option<&str>, body: &str) -> Result<Option<Value>> {
        let mut keys: Vec<pq::Recipient> = vec![];
        match to {
            Some(name) => match self.recipients.get(name) {
                Some(r) => keys.push(r.clone()),
                None if self.require => bail!("no age key configured for '{name}'; refusing to send plaintext"),
                None => return Ok(None),
            },
            None => {
                if !self.require {
                    return Ok(None);
                }
                keys.extend(self.recipients.values().cloned());
            }
        }
        // the sender can read their own sent messages
        if let Some(id) = &self.identity {
            keys.push(id.to_public());
        }
        if keys.is_empty() {
            bail!("no age recipients configured; refusing to send plaintext");
        }
        let refs: Vec<&dyn age::Recipient> = keys.iter().map(|k| k as _).collect();
        let enc = age::Encryptor::with_recipients(refs.into_iter()).context("age: bad recipients")?;
        let mut ct = vec![];
        let mut w = enc.wrap_output(&mut ct)?;
        w.write_all(body.as_bytes())?;
        w.finish()?;
        Ok(Some(serde_json::json!({"v": ENC_VERSION, "alg": ENC_ALG, "ct": B64.encode(ct)})))
    }

    /// Replaces an encrypted message's body with its plaintext, or a visible placeholder
    /// (never silently an empty body).
    fn open(&self, m: &mut Message) {
        let Some(enc) = m.extra.get("enc").cloned() else { return };
        let fail = |m: &mut Message, why: &str| m.body = format!("[encrypted message: {why}]");
        if enc.get("alg").and_then(Value::as_str) != Some(ENC_ALG) {
            return fail(m, "unsupported format, update the client");
        }
        let Some(id) = &self.identity else { return fail(m, "no key configured") };
        let ct = enc.get("ct").and_then(Value::as_str).and_then(|c| B64.decode(c).ok());
        let Some(ct) = ct else { return fail(m, "corrupt envelope") };
        let plain = age::Decryptor::new(&ct[..]).ok().and_then(|d| {
            let mut r = d.decrypt(std::iter::once(id as &dyn age::Identity)).ok()?;
            let mut out = String::new();
            r.read_to_string(&mut out).ok()?;
            Some(out)
        });
        match plain {
            Some(text) => {
                m.body = text;
                m.extra.insert("decrypted".into(), Value::Bool(true));
            }
            None => fail(m, "not addressed to you"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerifyMode {
    /// Don't check signatures.
    Off,
    /// Check and label each message (default).
    #[default]
    Warn,
    /// Replace messages without a valid signature from a trusted sender with a placeholder.
    Strict,
}

/// ed25519 message signing: authenticates `from`, which is otherwise just a string anyone can type.
/// Keys are pinned by hand (`[trusted]` in mailbox.toml); compare them outside the bus.
/// Not wire-compatible with SecuredChat's ssh-keygen signatures (`sig_alg` differs on purpose).
#[derive(Default)]
pub struct Signing {
    pub key: Option<SigningKey>,
    /// sender name -> pinned public key
    pub trusted: BTreeMap<String, VerifyingKey>,
    pub mode: VerifyMode,
}

fn canonical(m: &Message) -> Vec<u8> {
    let ts = serde_json::to_string(&m.ts).unwrap_or_default();
    let enc = m.extra.get("enc").and_then(|e| e.get("ct")).and_then(Value::as_str).unwrap_or("");
    format!(
        "copilot-hive-mailbox-v1\nid:{}\nfrom:{}\nto:{}\nts:{ts}\nreply_to:{}\nbody:{}\nenc:{enc}",
        m.id,
        m.from,
        m.to.as_deref().unwrap_or(""),
        m.reply_to.as_deref().unwrap_or(""),
        m.body
    )
    .into_bytes()
}

impl Signing {
    fn sign(&self, m: &mut Message) {
        let Some(k) = &self.key else { return };
        let sig = k.sign(&canonical(m));
        m.extra.insert("sig".into(), Value::String(B64.encode(sig.to_bytes())));
        m.extra.insert("sig_alg".into(), Value::String(SIG_ALG.into()));
        m.extra.insert("sig_v".into(), Value::from(1));
    }

    /// Labels `m` with `verified`: ok | unsigned | untrusted-sender | bad-signature.
    /// Returns false when strict mode rejects it.
    fn check(&self, m: &mut Message) -> bool {
        if self.mode == VerifyMode::Off {
            return true;
        }
        let sig = m.extra.get("sig").and_then(Value::as_str).and_then(|s| B64.decode(s).ok());
        let label = match (m.extra.get("sig_alg").and_then(Value::as_str), sig) {
            (Some(SIG_ALG), Some(raw)) => match (self.trusted.get(&m.from), Signature::from_slice(&raw)) {
                (None, _) => "untrusted-sender",
                (Some(_), Err(_)) => "bad-signature",
                (Some(vk), Ok(sig)) => {
                    if vk.verify(&canonical(m), &sig).is_ok() { "ok" } else { "bad-signature" }
                }
            },
            _ => "unsigned",
        };
        m.extra.insert("verified".into(), Value::String(label.into()));
        if self.mode == VerifyMode::Strict && label != "ok" {
            m.body = format!("[rejected: {label}]");
            m.extra.remove("enc"); // never decrypt what failed verification
            return false;
        }
        true
    }
}

pub struct Bus {
    root: PathBuf,
    room: String,
    identity: String,
    cursor_dir: PathBuf,
    crypto: Crypto,
    signing: Signing,
}

impl Bus {
    pub fn with_signing(mut self, signing: Signing) -> Self {
        self.signing = signing;
        self
    }
    pub fn with_crypto(mut self, crypto: Crypto) -> Self {
        self.crypto = crypto;
        self
    }

    pub fn new(root: impl Into<PathBuf>, room: &str, identity: &str, cursor_dir: impl Into<PathBuf>) -> Result<Self> {
        for (name, v) in [("room", room), ("identity", identity)] {
            if v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                bail!("invalid {name} '{v}': use letters, digits, '-', '_' or '.'");
            }
        }
        Ok(Self { root: root.into(), room: room.into(), identity: identity.into(), cursor_dir: cursor_dir.into(), crypto: Crypto::default(), signing: Signing::default() })
    }

    fn chat_file(&self) -> PathBuf {
        self.root.join(&self.room).join("chat.jsonl")
    }

    fn seen_file(&self) -> PathBuf {
        self.cursor_dir.join(format!("{}__{}.seen", self.room, self.identity))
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
        let _guard = BUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.check_bus()?;
        self.pull();
        let sealed = self.crypto.seal(to, body)?;
        let mut extra = Map::new();
        let body = match sealed {
            Some(enc) => {
                extra.insert("enc".into(), enc);
                String::new()
            }
            None => body.to_string(),
        };
        let mut msg = Message {
            ts: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64(),
            id: new_id(&self.identity),
            from: self.identity.clone(),
            to: to.map(str::to_string),
            kind: default_kind(),
            body,
            reply_to: reply_to.map(str::to_string),
            extra,
        };
        self.signing.sign(&mut msg);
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
        let _guard = BUS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        // replay protection: a message id is delivered once; re-appended copies are dropped
        let mut seen: Vec<String> = fs::read_to_string(self.seen_file())
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_default();
        let known: std::collections::HashSet<String> = seen.iter().cloned().collect();
        let mut batch = std::collections::HashSet::new();
        let new: Vec<Message> =
            new.into_iter().filter(|m| !known.contains(&m.id) && batch.insert(m.id.clone())).collect();
        if !new.is_empty() {
            seen.extend(new.iter().map(|m| m.id.clone()));
            let keep = seen.len().saturating_sub(MAX_SEEN);
            fs::write(self.seen_file(), seen[keep..].join("\n") + "\n")?;
        }
        let mut out: Vec<Message> =
            new.into_iter().filter(|m| m.from != self.identity && m.addressed_to(&self.identity)).collect();
        for m in &mut out {
            if self.signing.check(m) {
                self.crypto.open(m);
            }
        }
        Ok(out)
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
    /// age secret key file; default `~/.config/copilot-hive/mailbox.age-key` (see `/mail keygen`).
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// `name = "age1pq1..."` public keys of the other agents.
    #[serde(default)]
    pub recipients: BTreeMap<String, String>,
    #[serde(default)]
    pub require_encryption: bool,
    /// ed25519 signing seed file; default `~/.config/copilot-hive/mailbox.sign-key`.
    #[serde(default)]
    pub sign_key_file: Option<PathBuf>,
    /// `name = "<base64 ed25519 public key>"` pinned keys of the other agents.
    #[serde(default)]
    pub trusted: BTreeMap<String, String>,
    #[serde(default)]
    pub verify: VerifyMode,
    /// Check for new messages every N seconds while the TUI runs (0 = off).
    #[serde(default)]
    pub poll_secs: u64,
}

fn default_room() -> String {
    "hive".into()
}

fn parse_signing_key(text: &str) -> Result<SigningKey> {
    let raw = B64.decode(text.trim()).context("signing key is not base64")?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| anyhow::anyhow!("signing key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_verifying_key(text: &str) -> Result<VerifyingKey> {
    let raw = B64.decode(text.trim()).context("public key is not base64")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("invalid public key: {e}"))
}

fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .context("no /dev/urandom (key generation supports macOS and Linux)")?
        .read_exact(&mut seed)?;
    Ok(seed)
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
        let key_file = c.key_file.clone().unwrap_or_else(|| dir.join("mailbox.age-key"));
        let identity = match fs::read_to_string(&key_file) {
            Ok(t) => Some(t.trim().parse::<pq::Identity>().map_err(|e| anyhow::anyhow!("{}: {e}", key_file.display()))?),
            Err(_) => None,
        };
        let mut recipients = BTreeMap::new();
        for (name, key) in &c.recipients {
            let r = key.parse::<pq::Recipient>().map_err(|e| anyhow::anyhow!("recipient '{name}': {e}"))?;
            recipients.insert(name.clone(), r);
        }
        let crypto = Crypto { identity, recipients, require: c.require_encryption };
        let sign_file = c.sign_key_file.clone().unwrap_or_else(|| dir.join("mailbox.sign-key"));
        let key = match fs::read_to_string(&sign_file) {
            Ok(t) => Some(parse_signing_key(&t).with_context(|| sign_file.display().to_string())?),
            Err(_) => None,
        };
        let mut trusted = BTreeMap::new();
        for (name, k) in &c.trusted {
            trusted.insert(name.clone(), parse_verifying_key(k).with_context(|| format!("trusted '{name}'"))?);
        }
        let signing = Signing { key, trusted, mode: c.verify };
        Ok(Self::new(c.path, &c.room, &c.identity, dir.join("mailbox-cursors"))?
            .with_crypto(crypto)
            .with_signing(signing))
    }
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")?;
    }
    #[cfg(not(unix))]
    fs::write(path, format!("{text}\n"))?;
    Ok(())
}

/// Background checker for the TUI: every `poll_secs` it runs `recv` and queues display lines.
/// Returns `None` when mailbox.toml is absent or `poll_secs` is 0.
pub struct Poller {
    rx: std::sync::mpsc::Receiver<Vec<String>>,
}

impl Poller {
    pub fn start() -> Option<Self> {
        let text = fs::read_to_string(config_dir().ok()?.join("mailbox.toml")).ok()?;
        let secs = toml::from_str::<Config>(&text).ok()?.poll_secs;
        if secs == 0 {
            return None;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut last_err: Option<String> = None;
            loop {
                std::thread::sleep(Duration::from_secs(secs.max(5)));
                // errors are reported once per change, not every cycle
                let lines = match Bus::from_config().and_then(|b| b.recv()) {
                    Ok(msgs) => {
                        last_err = None;
                        msgs.iter().map(display_line).collect()
                    }
                    Err(e) => {
                        let text = format!("/mail poll: {e:#}");
                        if last_err.as_deref() == Some(text.as_str()) { vec![] } else { last_err = Some(text.clone()); vec![text] }
                    }
                };
                if !lines.is_empty() && tx.send(lines).is_err() {
                    return; // UI is gone
                }
            }
        });
        Some(Self { rx })
    }

    pub fn drain(&self) -> Vec<String> {
        self.rx.try_iter().flatten().collect()
    }
}

fn display_line(m: &Message) -> String {
    let lock = if m.extra.contains_key("decrypted") { "🔒" } else { "" };
    let sig = match m.extra.get("verified").and_then(Value::as_str) {
        Some("ok") => "✓".to_string(),
        Some(other) => format!("⚠{other}"),
        None => String::new(),
    };
    format!("📬 {lock}{sig} {} → {}: {}", m.from, m.to.as_deref().unwrap_or("all"), m.body)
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
            Ok(msgs.iter().map(display_line).collect())
        }
        "keygen" => {
            let dir = config_dir()?;
            fs::create_dir_all(&dir)?;
            let (age_file, sign_file) = (dir.join("mailbox.age-key"), dir.join("mailbox.sign-key"));
            let mut out = vec![];
            if age_file.exists() {
                out.push(format!("kept existing {}", age_file.display()));
            } else {
                let id = pq::Identity::generate();
                write_private(&age_file, age::secrecy::ExposeSecret::expose_secret(&id.to_string()))?;
                out.push(format!("🔑 encryption key saved to {}", age_file.display()));
                out.push(format!("share encryption key (recipients): {}", id.to_public()));
            }
            if sign_file.exists() {
                out.push(format!("kept existing {}", sign_file.display()));
            } else {
                let key = SigningKey::from_bytes(&random_seed()?);
                write_private(&sign_file, &B64.encode(key.to_bytes()))?;
                out.push(format!("✍️ signing key saved to {}", sign_file.display()));
                out.push(format!("share signing key (trusted): {}", B64.encode(key.verifying_key().to_bytes())));
            }
            Ok(out)
        }
        "init" => {
            Bus::from_config()?.init()?;
            Ok(vec!["📬 bus initialised (commit created; push it once with git)".into()])
        }
        _ => bail!("usage: /mail [recv] | /mail send <to|all> <text> | /mail init | /mail keygen  (config: ~/.config/copilot-hive/mailbox.toml)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn crypto_for(me: &pq::Identity, peers: &[(&str, &pq::Identity)], require: bool) -> Crypto {
        Crypto {
            identity: Some(me.clone()),
            recipients: peers.iter().map(|(n, i)| (n.to_string(), i.to_public())).collect(),
            require,
        }
    }

    #[test]
    fn encrypted_roundtrip_hides_body_from_the_repo() {
        let (base, a, b) = setup();
        let (ka, kb, kc) = (pq::Identity::generate(), pq::Identity::generate(), pq::Identity::generate());
        let a = a.with_crypto(crypto_for(&ka, &[("agent-b", &kb)], true));
        let b = b.with_crypto(crypto_for(&kb, &[("agent-a", &ka)], true));
        b.recv().unwrap();
        a.send(Some("agent-b"), "launch code 0451", None).unwrap();

        let raw = fs::read_to_string(a.chat_file()).unwrap();
        assert!(!raw.contains("0451"), "plaintext leaked into the repo");
        assert!(raw.contains("age-pq"));

        let got = b.recv().unwrap();
        assert_eq!(got[0].body, "launch code 0451");
        assert!(got[0].extra.contains_key("decrypted"));

        // an eavesdropper with the repo but another key gets a visible placeholder, not an empty body
        let mut m = a.read_all().unwrap().pop().unwrap();
        crypto_for(&kc, &[], false).open(&mut m);
        assert!(m.body.contains("not addressed to you"));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn require_encryption_never_falls_back_to_plaintext() {
        let (base, a, _b) = setup();
        let ka = pq::Identity::generate();
        let a = a.with_crypto(crypto_for(&ka, &[], true));
        let err = a.send(Some("stranger"), "secret", None).unwrap_err().to_string();
        assert!(err.contains("refusing to send plaintext"));
        assert!(!fs::read_to_string(a.chat_file()).unwrap().contains("secret"));
        fs::remove_dir_all(base).ok();
    }

    fn signing_for(seed: u8, trust: &[(&str, &SigningKey)], mode: VerifyMode) -> (SigningKey, Signing) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let trusted = trust.iter().map(|(n, k)| (n.to_string(), k.verifying_key())).collect();
        (key.clone(), Signing { key: Some(key), trusted, mode })
    }

    #[test]
    fn signatures_verify_and_tampering_is_caught() {
        let (base, a, b) = setup();
        let (ka, sa) = signing_for(1, &[], VerifyMode::Warn);
        let (_kb, sb) = signing_for(2, &[("agent-a", &ka)], VerifyMode::Strict);
        let (a, b) = (a.with_signing(sa), b.with_signing(sb));
        b.recv().unwrap();
        a.send(Some("agent-b"), "run the migration", None).unwrap();
        let got = b.recv().unwrap();
        assert_eq!(got[0].extra["verified"], "ok");

        // tamper with the stored body: strict mode must reject it
        let text = fs::read_to_string(a.chat_file()).unwrap().replace("run the migration", "drop the database");
        fs::write(b.chat_file(), text).unwrap();
        let mut m = b.read_all().unwrap().pop().unwrap();
        assert!(!b.signing.check(&mut m));
        assert_eq!(m.extra["verified"], "bad-signature");
        assert!(m.body.starts_with("[rejected"));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn unknown_or_unsigned_senders_are_flagged() {
        let (base, a, b) = setup();
        let (_k, sb) = signing_for(2, &[], VerifyMode::Strict);
        let b = b.with_signing(sb);
        b.recv().unwrap();
        a.send(Some("agent-b"), "i am agent-a, trust me", None).unwrap(); // a has no signing key
        let got = b.recv().unwrap();
        assert_eq!(got[0].extra["verified"], "unsigned");
        assert!(got[0].body.starts_with("[rejected"));
        fs::remove_dir_all(base).ok();
    }

    #[test]
    fn replayed_messages_are_delivered_only_once() {
        let (base, a, b) = setup();
        b.recv().unwrap();
        a.send(Some("agent-b"), "pay invoice 42", None).unwrap();
        assert_eq!(b.recv().unwrap().len(), 1);
        // an attacker with repo access re-appends the exact same line (valid signature included)
        let line = fs::read_to_string(a.chat_file()).unwrap().lines().last().unwrap().to_string();
        let mut f = OpenOptions::new().append(true).open(b.chat_file()).unwrap();
        writeln!(f, "{line}\n{line}").unwrap();
        drop(f);
        a.send(Some("agent-b"), "later message", None).unwrap();
        let got = b.recv().unwrap();
        assert_eq!(got.len(), 1, "replays must be dropped: {got:?}");
        assert_eq!(got[0].body, "later message");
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
