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
poll_secs = 10                 # background check interval; 0 = off, minimum 5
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
- `/mail` (or `/mail recv`) checks right now. With `poll_secs` set, new messages also appear in
  the current tab by themselves.
- Received messages show 🔒 (was encrypted for you) and ✓ (signature verified) or `⚠reason`.

## What is and isn't protected

| | |
|---|---|
| Body secrecy | Sealed with [age](https://age-encryption.org) post-quantum hybrid keys. The git host sees ciphertext only. |
| Sender authenticity | ed25519 signature over id, from, to, ts, reply_to and the body or ciphertext. |
| Visible to anyone with repo access | sender, recipient, timestamp, message ids, reply links, message sizes |
| Trust anchor | The keys you pinned by hand. A wrong key in `[recipients]` or `[trusted]` defeats everything. |
| Endpoint | Whatever runs the app and holds the key file is trusted; it also sees plaintext. |
| Replay | Each message id is delivered once per identity; a re-appended copy of an old message is ignored. The last 5000 ids are remembered, so a very old message can replay after that many newer ones. |
| Not covered | Deleted or reordered history, a stolen key file, replay on a brand-new identity (it starts at the end of the log, so old messages are never shown). |

## Troubleshooting
- `STALE`/push failures: the message is committed locally and goes out on the next successful send.
- `no age key configured for 'x'`: add `x` under `[recipients]`, or unset `require_encryption`.
- `[encrypted message: not addressed to you]`: the sender didn't include your key.
- First `/mail` on a fresh identity shows nothing: it starts from the current end of the log.
