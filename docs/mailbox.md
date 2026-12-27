# Agent mailbox (experimental)

Serverless messaging between agents/machines: messages are lines in a JSONL file inside a
**dedicated private git repo** (the "bus"). Sending is `git commit` + `git push`, receiving is
`git pull`. No server, no accounts beyond git access. Bodies can be end-to-end encrypted and
messages signed. Ported from the bus core of [SecuredChat](https://github.com/holbizmetrics/SecuredChat) (MIT, see `THIRD_PARTY_LICENSES/`).

> Experimental. Never point the bus at a code repo: use a separate private repo (`/mail init` refuses
> to send without its marker file).

## Setup between two machines (A = `alice`, B = `bob`)

### 1. Create the bus repo (once)
Create an empty **private** GitHub repo, e.g. `you/agent-bus`, and give both machines push access.
Clone it on both: `git clone git@github.com:you/agent-bus ~/agent-bus`.

### 2. Config on each machine
`~/.config/copilot-hive/mailbox.toml`:

```toml
path = "/home/you/agent-bus"   # the clone
room = "hive"                  # same on both machines
identity = "alice"             # unique per machine/agent: "bob" on the other
poll_secs = 30                 # idle check interval (minimum 5); 0 = off (see "Getting messages fast")
```

### 3. Initialise the room (once, on A)
In the app prompt: `/mail init`, then in the clone: `git push -u origin HEAD`. On B: `git pull`.

### 4. Keys (each machine)
Run `/mail keygen` in the app. It creates `mailbox.age-key` (encryption) and `mailbox.sign-key`
(signing) in `~/.config/copilot-hive/` (mode 600) and prints two **public** keys. Send the public
keys to the other machine by a channel you already trust (in person, a call, a verified chat),
not through the bus. **Never share the key files.**

Then add the other side's keys to your `mailbox.toml`. On A:

```toml
require_encryption = true      # a send fails instead of falling back to plaintext
verify = "strict"              # reject unsigned or forged messages (off | warn | strict)

[recipients]
bob = "age1pq1..."             # bob's encryption public key

[trusted]
bob = "base64-ed25519-public-key"
```

B does the same with `alice`'s keys.

### 5. Use it
- `/mail send bob deploy is green` sends to `bob` (`all` broadcasts; with `require_encryption`
  a broadcast is sealed to every key listed under `[recipients]`).
- `/mail` (or `/mail recv`) checks right now. Commands run in the background, so the UI never
  freezes on git or the network; results appear in the current tab within a moment.
- With `poll_secs` set, new messages also appear by themselves (see below).
- Received messages show 🔒 (was encrypted for you) and ✓ (signature verified) or `⚠reason`.

## Getting messages fast

Checking is cheap: each check first asks the remote for the branch's latest commit id
(`git ls-remote`, one small round trip) and only fetches when it changed. Every git call is
killed after 45 s, so a dead network can't hang the app.

- **Polling (default, nothing to set up).** After any activity (a `/mail` command or a received
  message) it checks every 3 seconds for 2 minutes, then every `poll_secs` seconds (minimum 5).
  Worst-case delay when idle is `poll_secs`.
- **Doorbell (optional, ~1 second).** After a successful push the sender "rings" an
  [ntfy](https://ntfy.sh) topic, and every running app listens on it. A ring only means "check
  the bus now"; the message itself still comes from git and is decrypted and verified as usual.
  Polling keeps running as a safety net, so a down or blocked doorbell only makes things slower.

  ```toml
  doorbell_url = "https://ntfy.sh/hive-<random>"   # run `/mail topic` to generate one
  # doorbell_token = "tk_..."                      # only for a protected self-hosted server
  poll_secs = 60                                   # fallback interval; with a doorbell 60 is plenty
  ```
  Needs `curl` on the PATH. Set the same URL on every machine. Self-hosting is one binary
  ([ntfy docs](https://docs.ntfy.sh/install/)); then use your own URL and, ideally, a token.

  **What the doorbell service can see:** the topic name, the time of each ring, and the IP
  addresses of everyone ringing or listening. The ring text is the fixed string `hive-ping`: no
  sender, recipient, repo name or message content, and rings are sent with `Cache: no` so the
  server doesn't keep them. It can learn *that* and *when* you are chatting, and how many
  machines are involved. It can't read or forge messages. On the public ntfy.sh anyone who knows
  or guesses the topic can ring or listen, so use a long random topic (`/mail topic`) or self-host.

## What is and isn't protected

| | |
|---|---|
| Body secrecy | Sealed with [age](https://age-encryption.org) post-quantum hybrid keys. The git host sees ciphertext only. |
| Sender authenticity | ed25519 signature over id, from, to, ts, reply_to and the body or ciphertext. |
| Visible to anyone with repo access | sender, recipient, timestamp, message ids, reply links, message sizes |
| Visible to the doorbell service (if used) | topic name, ring times, IP addresses; nothing else (see above) |
| Trust anchor | The keys you pinned by hand. A wrong key in `[recipients]` or `[trusted]` defeats everything. |
| Endpoint | Whatever runs the app and holds the key file is trusted; it also sees plaintext. |
| Replay | Each message id is delivered once per identity; a re-appended copy of an old message is ignored. The last 5000 ids are remembered, so a very old message can replay after that many newer ones. |
| Not covered | Deleted or reordered history, a stolen key file, replay on a brand-new identity (it starts at the end of the log, so old messages are never shown). |

## Troubleshooting
- `STALE`/push failures: the message is committed locally and goes out on the next successful send.
- `no age key configured for 'x'`: add `x` under `[recipients]`, or unset `require_encryption`.
- `[encrypted message: not addressed to you]`: the sender didn't include your key.
- Doorbell not ringing: check `curl` is installed and the URL is the same on every machine; the app tells you once if the stream fails and keeps polling.
- First `/mail` on a fresh identity shows nothing: it starts from the current end of the log.
