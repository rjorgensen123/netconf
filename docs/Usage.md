# How to use netconf

**In short:** this is the usage guide. [Home](Home.md) tells you what netconf is and what you can use it
for; here is **how** you actually do it, with examples. What the filter permits is described in
full in [Filter](Filter.md). The exact contract — every signature, every field, every error
variant — is in [API](API.md).

---

## Getting started

```toml
[dependencies]
netconf = { version = "0.8", features = ["russh-transport"] }
krypto  = "=0.10.0" # for the password
```

**The feature flag is not optional if you are talking to real equipment.** Without
`russh-transport` you get the protocol layer and the simulated transport, but no SSH.

The session is async. netconf brings no runtime of its own; with `russh-transport` it runs on
tokio.

---

## Connecting to a device

```rust
use netconf::russh_transport::RusshTransport;
use netconf::{Auth, ConnectOptions, NetconfSession, SshPolicy, Timeouts};
use std::time::Duration;

let opts = ConnectOptions {
    host: "pe1.example.net".into(),
    port: 830,
    username: "netops".into(),
    auth: Auth::Password(krypto::SecretString::from_string(password)?),
    ssh_policy: SshPolicy::Modern,
    timeouts: Timeouts {
        connect: Duration::from_secs(10),
        per_rpc: Duration::from_secs(30),
        per_commit: Some(Duration::from_secs(120)),
        total: Duration::from_secs(180),
        max_total: Duration::from_secs(300),
    },
    platform_hint: None,
    host_key: Some(approved_fingerprint), // "SHA256:…"
};

let mut session = NetconfSession::<RusshTransport>::connect(&opts).await?;
```

**The password must be a `krypto::SecretString`.** That is not a recommendation — the type system
does not accept an ordinary string, so the password cannot end up in a log by accident. It is used
for SSH password authentication: one transient copy is made for the login and zeroized after use,
and the SSH library holds its own while it logs in. SSH keys are not used.

**The port** is 830, the NETCONF port, or 22, where the `netconf` subsystem usually answers as
well. NETCONF runs as a subsystem on the SSH session. If the device refuses the subsystem, the error
is `TransportError::SubsystemUnavailable` — on Junos, `set system services netconf ssh` is missing.

**`host_key` is required.** It is the fingerprint you expect, `SHA256:<base64 without padding>`,
compared byte for byte. If the device presents a different key, the connection fails as
`TransportError::HostKey`, carrying the fingerprint it did present. `None` is refused before
anything connects: `connect` authenticates, which means it sends your password, so there is no
unverified connection. A value of a form other than `SHA256:` and 43 base64 characters is
refused before connecting too. How you get the fingerprint the first time is under
[The host key](#the-host-key--who-are-you-talking-to).

**`platform_hint`** is reserved for a table of differences between equipment generations. It is
not read; use `None`.

### Time limits

There are **two levels, and both are yours to set:**

| Field | Means | Default |
|---|---|---|
| `max_total` | the absolute ceiling on any session, set once when you adopt netconf — 1 to 10 minutes | 5 min |
| `total` | **this** session's lifetime — at least 1 second, at most `max_total` | 5 min |
| `connect` | establishing the connection: TCP, SSH handshake, host key check, login and the subsystem | 30 s |
| `per_rpc` | each single read and send of a request | 60 s |
| `per_commit` | each read and send of `commit` and `commit_confirmed`; `None` is `per_rpc` | `None` |

The clock starts when you connect. When `total` runs out, the transport refuses with
`Timeout { op: "session-ttl", .. }` regardless of activity — the next task gets a new session. In
`RusshTransport` a read after the device's end-of-file still gives the close outcome, and `close`
still sends its end-of-file and disconnect when they go at once.
Small tasks do not need long lives; a sequence with a commit-confirmed window needs more. The
transport keeps these limits: `RusshTransport` bounds every send and read by them, never past the
session's deadline.

Values outside the ranges are refused at connect, with a message that says what was given and what
the range is. Nothing is silently clamped. To change only some of them:

```rust
let timeouts = Timeouts {
    total: Duration::from_secs(20),
    ..Timeouts::default()
};
```

### Old equipment

```rust
ssh_policy: SshPolicy::LegacyJunos,
// or LegacyJunos without an algorithm you do not accept:
ssh_policy: SshPolicy::LegacyJunos.without(&["ssh-dss"])?,
```

Older devices require SSH algorithms that modern libraries have stopped offering. `LegacyJunos` is
a **superset** of `Modern`: the modern algorithms are still negotiated first, and SHA-1 key
exchange, `ssh-rsa`, `ssh-dss`, CBC ciphers and `hmac-sha1` are allowed in addition, among others;
[API](API.md#ssh-policy--always-per-device-never-global) has the full list. No policy
offers 3DES. Every policy asks for strict key exchange against the Terrapin attack; it takes effect
only where the device supports it.
`Modern` offers the post-quantum hybrid key exchanges first, ML-KEM (RFC 10042) and sntrup761
(RFC 9941) each joined with a classical one, and a device that has none of them negotiates as
before.
`SshPolicy::Custom` is your own lists of algorithms, chosen from the names `Modern` and
`LegacyJunos` offer and in your order, so that a device that has only an algorithm you left out
gets no connection; a list that breaks the rules is refused before connecting, and one that holds
a legacy name is logged as `LegacyJunos` is. `without` gives a policy's lists without the names
you give, as a `Custom`, as in the example above.

**Set it per device, never globally.** A connection under `LegacyJunos` is logged with
`legacy = true`; the first one to each device as a warning. To mark your own events by
algorithm name, the list is `netconf::LEGACY_ALGORITHMS`:

```rust
if netconf::is_legacy(algorithm) {
    tracing::warn!(algorithm, "SSH algorithm outside today's recommendations");
}
```

The point is not to forbid the old algorithms — the range of equipment requires them. The point is
that they must be **visible**, so nobody discovers five years from now that half the network
negotiated something weak.

If no algorithm is common, `TransportError::Negotiation` carries **what the device offered**; when
the key exchange fails otherwise, `offered` is empty. Against
an old box, "negotiation failed" is useless; "it offered these four algorithms" tells you at once
that it needs `LegacyJunos`.

---

## The host key — who are you talking to

The first time you meet a device you do not have its fingerprint. Simply trusting the first thing
you see is weak, but requiring it up front makes it impossible to get started.

SSH solves this itself: **the device presents its key during the key exchange, before anyone logs
in.**

```rust
use netconf::russh_transport::observe_host_key;

let fingerprint = observe_host_key(host, 830, &SshPolicy::Modern, &Timeouts::default()).await?;
// show it to a person → the person approves it → store it
```

**The function takes no password parameter at all.** That no secret can leak from it is a property
of the signature, not a rule you have to remember. It runs the key exchange, reads the
fingerprint and disconnects. It runs under the same `timeouts` as a connection: `connect` bounds
it, and `total` too.

It **pins nothing**. The step from "observed" to "approved" is yours — and should require a person.
Then you pass the fingerprint as `host_key` when connecting.

If you are already connected:

```rust
let seen: Option<String> = session.transport().observed_host_key();
```

### Is the device there, and does it answer?

A timeout tells you the device has a problem, and not which one. `check_device` takes a
connection step by step — TCP, the SSH handshake and host key, the login, the NETCONF subsystem,
the hello, and one request — and tells you how far it got and how long each step took. Run it
when a request has timed out, before you open anything new towards the device.

```rust
use netconf::russh_transport::{Verdict, check_device};

// The same options as a connection. `connect` is the time the whole check gets,
// so a short one makes a quick check.
let check = check_device(&opts).await?;

match check.verdict() {
    Verdict::Ok | Verdict::Slow => { /* go on */ }
    Verdict::VerySlow => { /* it answers, barely */ }
    Verdict::Dead | Verdict::NoContact => { /* leave it, and tell someone */ }
    _ => {}
}
println!("{}", check.summary()); // one line: the verdict, the time, where it stopped and why
println!("{check}");             // everything: each step with its time, and what the device showed
```

Read as much of the report as you need: one word (`verdict()`), one line (`summary()`), or all of
it (`steps()`, `stopped()`, `fingerprint()`, `capabilities()`, `session_id()`, `banner()`,
`stderr()`). The
verdict's bounds follow the time limit you give: `Ok` is under a tenth of it, `Slow` under half.

It costs the device one connection, one login and one NETCONF session, opened and closed. It
reads no configuration and runs no command, and it needs no policy. If even a login is too much,
`observe_host_key` stops before it. netconf never runs the check by itself: when to run it, and
what to do with the answer, is yours to decide.

---

## Binding a policy

**Nothing works until you bind a policy.** A session without one refuses every read, every
command and every change.

```rust
use netconf::{Access, ConfigPolicy, Scope};

session.set_policy(
    ConfigPolicy::with_default_floor()
        .grant(Scope::LogicalUnits, Access::Rwd)
        .grant(Scope::InterfaceDescriptions, Access::Rw),
);
```

Bind it once, after connecting. Every typed helper on the session checks it itself, before
anything is sent. If something is refused, you get `NetconfError::Policy` with the reason, and the
device has seen nothing. How to build a policy is [further down](#building-a-policy).

---

## Reading

```rust
let interfaces = session
    .get_configuration(Some("<configuration><interfaces/></configuration>"))
    .await?;
let circuits = session.command("show l2circuit connections").await?;
let up = session.command("show interfaces terse | match ge-").await?;
```

Both return the device's reply as text: XML from `get_configuration`, the command's output inside
the `<rpc-reply>` from `command`. Parsing it is your job.

- **`get_configuration(None)`** reads the whole configuration. That includes the sensitive trees
  (`system`, `security`, `access`, `groups`, `apply-groups`, `event-options`), and so requires
  `allow_read` on every one of them. A filter that names only other trees needs no grant.
- **`command`** runs `show …` by default; everything else needs a grant. Pipes are allowed when
  they only filter or format what is shown. `show configuration <tree>` is gated like
  `get_configuration`.

**What you read has the device's secrets redacted**, unless your policy says `allow_secrets()` or
is `all_free`. See [Redaction](#redaction).

---

## Changing configuration safely

This is the main flow, and it is built around **a person seeing what will actually happen before
it happens**.

```rust
use netconf::{Format, LoadAction};

let payload = "set interfaces ge-0/0/1 unit 123 description \"customer A\"\n\
               set interfaces ge-0/0/1 unit 123 vlan-id 123";

// Phase 1: check against the policy, lock, load, fetch the diff.
let prepared = session
    .prepare_change(payload, Format::Set, LoadAction::Merge)
    .await?;

// Show the diff to the person who approves it.
println!("{}", prepared.redacted_diff());

// Phase 2: commit, if the device still shows the same diff, then unlock.
let replies = session.confirm_commit(&prepared, "ge-0/0/1.123 for customer A").await?;
```

**The policy is checked first, before anything is sent.** If the change is not allowed, you get
`NetconfError::Policy`, and the device has not even been locked. Only `Format::Set` can be checked;
`Text` and `Xml` require `ConfigPolicy::all_free(Access::Rwd)`.

**The commit comment is one line of printable ASCII**: the characters from space to `~` and a tab,
at most 512 of them (`netconf::junos::MAX_COMMIT_COMMENT`), whatever the policy. Anything else — a
line break, another control character, a letter outside ASCII such as `æ` — is refused as
`NetconfError::Policy` before anything is sent; `confirm_commit` then keeps the lock and the loaded
change, so you can call it again with another comment.

**Between phase 1 and 2 the candidate stays loaded and locked.** If you are not going to commit,
clean up:

```rust
session.abort_change().await?; // discard, then unlock
```

**If the device changed in between, nothing is committed.** `confirm_commit` fetches a fresh diff
and compares it with the approved one, byte for byte, on the diff as the device wrote it — so a
change inside a value the policy redacts counts too. If they differ, it discards and unlocks, and
returns `NetconfError::Drift { fresh }` inside `NetconfError::WithReplies`. `fresh` is the diff the
device shows now, redacted as the approved one was, so a person can see what changed.

```rust
match session.confirm_commit(&prepared, "ge-0/0/1.123").await {
    Ok(replies) => { /* committed and unlocked */ }
    Err(NetconfError::WithReplies { error, .. }) if matches!(*error, NetconfError::Drift { .. }) => {
        if let NetconfError::Drift { fresh } = *error {
            println!("the device changed since approval:\n{fresh}");
        }
    }
    Err(e) => { /* see Errors */ }
}
```

`prepare_change`, `confirm_commit` and `abort_change` return the device's answers to each request
they made, by RPC name — `"lock"`, `"load-configuration"`, `"commit-configuration"`, `"unlock"`,
`"discard-changes"`. A failure before the commit is cleaned up: they discard and unlock before
they return, so the device is not left locked with a candidate nobody approved. There are two
exceptions, both on purpose:

- **A request that got no answer** — a timeout, a broken connection, a call given up while it
  waits. The session sends nothing more, so no cleanup goes out; closing the session is what ends
  the lock.
- **A commit comment that is refused.** `confirm_commit` keeps the lock and the loaded change, so
  you can call it again with another comment, or call `abort_change`.

**Approval across a restart.** If the approval is stored and the commit happens in a new process,
`PreparedChange::from_diff(stored_diff)` rebuilds the change from the stored diff; the new session
must lock and load first. The fresh diff is then filtered under the session's policy and compared
with the stored one. Under a policy that lets secrets through nothing is filtered, and the stored
diff matches when it equals the fresh diff as it is or the fresh diff filtered, so a stored
`redacted_diff()` works there too; a change inside a redacted value is then not seen.

`prepared.diff` is what the policy let through; `prepared.redacted_diff()` is always redacted. They
are the same string unless the policy has `allow_secrets()` or is `all_free` — then the diff
carries the device's secrets, netconf logs a `secrets_in_diff` warning (never the content), and
`redacted_diff()` is the one to **show, log and store**.

### Letting the device undo it

```rust
session.commit_confirmed(10, Some("ge-0/0/1.123")).await?;
// … verify that the service works …
session.commit(None).await?; // confirms; without it the device rolls back after 10 minutes
```

This is the safety net under everything else: if you lose the connection midway, or the change took
down the very thing you were working over, **the device reverts by itself**. Nobody has to make it
in time to save it.

**The confirmed commit is recorded as yours only when it is.** `commit_confirmed` reads the
device's commit history before it commits and after, and takes the commit for its own when it is
the one new entry and stands under the user you are logged in as. If someone else committed at
the same moment, the error is `CommittedThenFailed` and says what it found: your commit is live,
and you decide what to do with it.

**The confirming commit checks the device first.** It commits only if the device's last commit is
still the confirmed one and the candidate is clean. Otherwise it is withheld as
`NetconfError::ChangedSinceConfirmed`, which carries both commit entries and the diff — and the
device rolls the confirmed commit back when its time runs out. A confirming commit would otherwise
also commit whatever someone else loaded in between. `session.confirmed_commit()` returns the
record the session keeps of the confirmed commit, without asking the device: it is there until your
own confirming `commit` has gone through, also after the device has rolled the commit back by
itself, or it was confirmed in another way. While the session keeps that record, `commit_check` is
refused as `NetconfError::Policy` before anything is sent: on Junos a commit check confirms a
pending confirmed commit, and `commit` is the call that confirms it.

### The individual operations

`lock` · `unlock` · `load_configuration` · `compare` · `commit_check` · `commit` ·
`commit_confirmed` · `rollback` · `discard_changes` — all exist separately, and each returns the
device's `<rpc-reply>`:

```rust
session.lock().await?;
session
    .load_configuration("delete interfaces ge-0/0/1 unit 123", LoadAction::Merge, Format::Set)
    .await?;
let diff = session.compare().await?;
session.commit_check().await?;
session.commit(Some("remove ge-0/0/1.123")).await?;
session.unlock().await?;
```

Use `prepare_change` and `confirm_commit` when you can: the ordering is easy to get wrong by hand,
and the mistake is silent. Note that `load_configuration` takes the action before the format.

**What you give up with a bare `commit`.** It puts the whole candidate into operation, and the
candidate is shared. Whatever someone else has left there uncommitted goes with your change, and
the policy never read it: the policy reads what you load, not what the commit makes live. On its
own, `commit` shows you no diff, holds no lock and checks nothing against what you approved.
`prepare_change` and `confirm_commit` give you all three. If you commit by hand, lock first and
read `compare()` before you commit, as above.

`lock`, `unlock`, `discard_changes` and `rollback(0)` are changes: they need a policy that permits
a change, since the candidate is everyone's. So is `commit_check`: on Junos a commit check confirms
a pending confirmed commit.

- `compare()` returns the diff text alone, empty when there is no change.
- `rollback(0)` discards the candidate's changes. `rollback(n)` for `n > 0` loads an older
  configuration whole, which the filter cannot read, and requires `all_free(Rwd)`.
- `session.set_synchronize_commits(true)` sends every commit as `commit synchronize`, for a device
  with two routing engines. A device configured with `system commit synchronize` does that itself
  and needs nothing from the session.

---

## Building a policy

The model is **where × what**: each rule says "at this place, these operations are allowed".
**Everything else is denied.** On top of that there is a floor no rule can override. The floor
is netconf's own under `with_default_floor()` and `read_only()`; `ConfigPolicy::new(&[...])` takes
a floor you choose yourself, and an empty list protects no top-level tree, though a whole logical
system or tenant still cannot be deleted — everything else the filter does holds all the same. The full rules are in [Filter](Filter.md).

```rust
use netconf::{Access, ConfigPolicy, Match, Op, Scope};

// The common case: start from the floor and grant what you need.
let policy = ConfigPolicy::with_default_floor()
    .grant(Scope::LogicalUnits, Access::Rwd)
    .grant(Scope::InterfaceDescriptions, Access::Rw);

// Paths of your own.
let policy = ConfigPolicy::with_default_floor()
    .allow("interfaces * unit *", Match::Subtree, &[Op::Set, Op::Delete])
    .allow("protocols l2circuit neighbor *", Match::Subtree, &[Op::Set]);

// A sensitive tree to read, and a command beyond `show`.
let policy = ConfigPolicy::with_default_floor()
    .grant(Scope::Protocols, Access::Rw)
    .allow_read("system")
    .allow_command("request system storage cleanup");

// Read, change nothing — whatever is granted.
let policy = ConfigPolicy::read_only().allow_read("system");

// Nothing at all — what a session without a policy has.
let policy = ConfigPolicy::all_deny();

// Everything, the filter off. Choose it deliberately.
let policy = ConfigPolicy::all_free(Access::Rwd);
```

**The floor:** under `with_default_floor()` and `read_only()`, deleting an entire protected
top-level tree — `delete interfaces`, `delete protocols` — is refused no matter what you grant.
That mistake must not be possible to configure your way into. `ConfigPolicy::new` holds the floor
you give it, and protects no top-level tree when the list is empty; `all_free` has no floor.
Deleting a whole logical system or a whole tenant is refused under every policy but `all_free`,
whatever the list holds.

**Unknown input rejects the whole payload** — an unknown verb, an empty path, an unbalanced or
single quote, a `/*` comment, a `#` inside a word, a control character. A line that is not understood would otherwise go
**unchecked** to the device, and that is the road around the whole filter.

**Ask the policy what it permits.** `policy.describe()` gives a summary for a log or an operator,
and `rules()`, `protected_roots()`, `read_allows()` and `command_allows()` give it as data.

You can run the same check yourself, without a session — to validate a payload before you ever
connect:

```rust
fn check(payload: &str, policy: &ConfigPolicy) -> Result<(), String> {
    policy.check_set_payload(payload)
}
```

`check_set_payload` judges every line with its verb, as the session does. `parse_set_payload`
and `check` are there for looking at the changes themselves; a change is an operation and a path,
so `check` cannot apply the rules that hang on the verb — `wildcard delete`, `replace`, `rename`
and `copy`.

`policy.check_command(cmd)` does the same for a command.

---

## Redaction

The filter governs what you may **change**. Redaction governs what is safe to **show**.

Configuration from a device contains the device's own secrets: obfuscated passwords, SNMP keys,
private keys. They end up in a diff, in a `show` printout, in your log — and from there in a
log service and a backup.

**netconf redacts them before they reach you.** The replies, the diff, the device's hello and the
device's text in an error have each secret replaced by a marker that says what was there and how
to read it:

```text
encrypted-password [SENSITIVE: hidden by netconf — allow_secrets() on the policy shows it]; ## SECRET-DATA
```

The redaction **preserves the line structure exactly** — line count, indentation, line endings,
statement names — as long as no line is longer than the filter reads, 256 KiB (such a line and
what follows it are hidden behind one marker), no more than 1024 elements are open at once (a
`<name>` written as it is counts as one, also in text and inside quotes, until it is closed; the
line that passes that and what follows it are hidden behind one marker, and the session refuses
such a reply or diff), the filtered text stays within 128 MiB (the line whose output would pass
that and what follows it are hidden behind one marker, and the session refuses such a reply or
diff), and none holds a `\"` (such a line is hidden from the `\` on). A redacted
diff is still readable as a diff.

To read the secrets themselves, say so in the policy. `all_free` redacts nothing but what the
device wrote on stderr, which is redacted whatever the policy.

```rust
let policy = ConfigPolicy::with_default_floor()
    .allow_read("system")
    .allow_secrets();
```

The same filter is available for text you hold yourself:

```rust
use netconf::{contains_secrets, redact_secrets};

if contains_secrets(text) {
    tracing::warn!("the text carries secrets — keeping the redacted version");
}
let safe = redact_secrets(text);
// `encrypted-password "$9$…";` comes out as `encrypted-password [SENSITIVE: …];`
```

`redact_secrets` is the filter the session uses. It leaves an SNMP community readable, because an
SNMP community is not a secret. What is taken out, and why, is listed in
[Filter](Filter.md#the-read-filter--secrets-in-what-you-fetch).

---

## Warnings, session facts and closing

**Warnings from the device are not errors.** Junos often answers with warnings that are entirely
normal — a commit warning, a statement with no effect. The call succeeds, and the warnings are
kept:

```rust
for w in session.take_warnings() {
    tracing::info!(message = ?w.message, "device warning");
}
```

The reply a call returns holds its own warnings as well. `take_warnings` also has those of the
requests a call makes inside it, which you do not see — the diff read by `prepare_change`, the
commit history read by `commit`.

**What the device writes on stderr reaches you too.** Junos puts its explanation there when
something is wrong with the NETCONF subsystem itself. A request that fails brings it in its error:
`Timeout` has it in `stderr`, a closed connection in `ssh.stderr`, a refused subsystem in `stderr`,
and a hello that `connect` cannot use comes inside `WithStderr`, with the text in `stderr`.
When the request went well and the device wrote something all the same, ask for it:

```rust
if let Some(said) = session.take_stderr() {
    tracing::warn!(%said, "the device wrote on stderr");
}
```

Each piece is handed over once. What you do not take goes with the next error, or comes back from
`close()` in `end.ssh.stderr`.

The text is free text from the device, and netconf treats it as sensitive: it is redacted whatever
the policy, made printable, capped at 4096 bytes a session, and never written to netconf's own
log. The redaction takes the secrets it knows the shape of. **A secret written in a form it does
not know passes**, so handle the text as you handle the device's replies, and think before you log
it.

**What the session knows about the device:**

```rust
let id: Option<u64> = session.session_id();   // the device's session id
let caps: &[String] = session.capabilities(); // what the device announced
let hello: String = session.hello();          // its whole <hello>, redacted
let framing = session.framing();              // end-of-message or chunked
```

**Close the session** when you are done. `close()` sends `<close-session/>`, waits for the answer
and closes SSH. It returns every warning the session still holds, and what the device said over
SSH:

```rust
let end = session.close().await?;
for w in end.warnings {
    tracing::info!(message = ?w.message, "device warning");
}
```

If the close fails, the error is `NetconfError::CloseFailed`, which carries the same `SessionEnd`.

---

## Logging

netconf logs through [`tracing`](https://crates.io/crates/tracing) and never decides where it ends
up: attach a subscriber in your program. Without one, the logging is close to free. Every event has
an `event` field:

| `event` | When |
|---|---|
| `ssh_connect` | a connection starts — with `legacy = true` under `LegacyJunos`, and under a `Custom` policy that holds a legacy name |
| `ssh_connect_refused`, `ssh_host_key_probe_refused` | the options were refused before connecting — `reason` says why; no start event precedes it |
| `ssh_connect_failed`, `ssh_auth_failed` | the connection or the login failed |
| `ssh_host_key_verified`, `ssh_host_key_mismatch` | the host key matched, or did not |
| `ssh_session_established`, `ssh_session_closed` | the session is up, or closed |
| `ssh_session_failed` | the SSH connection broke under an established session — with why |
| `ssh_host_key_probe`, `ssh_host_key_enrollment`, `ssh_host_key_observed`, `ssh_host_key_probe_failed` | `observe_host_key`; `ssh_host_key_probe` only for a probe that goes on the wire |
| `netconf_subsystem_stderr` | the device wrote on the subsystem's stderr — how much, never what |
| `ssh_empty_data` | the device sent an empty SSH data message: skipped, not read as a close; once per transport |
| `secrets_in_diff` | a diff carries secrets because the policy lets them through — never the content |

A password is never logged. A host or username with a control character is refused before it is
logged.

---

## Testing without equipment

The entire protocol layer runs against a simulated transport. That is how the library itself is
tested.

```rust
use netconf::mock::MockTransport;
use netconf::{Access, ConfigPolicy, NetconfSession, Scope};

let (transport, sent) = MockTransport::recording(vec![
    // The device's hello, split in two: the session puts the pieces together.
    b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities>".to_vec(),
    b"<capability>urn:ietf:params:netconf:base:1.0</capability></capabilities>\
      <session-id>4711</session-id></hello>]]>]]>"
        .to_vec(),
    // The reply to the first request.
    b"<rpc-reply message-id=\"1\"><ok/></rpc-reply>]]>]]>".to_vec(),
]);

let mut session = NetconfSession::establish(transport, true).await?;
assert_eq!(session.session_id(), Some(4711));

// A lock is a change, so the policy needs a change grant.
session.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw));
session.lock().await?;

// What the client sent: its hello, then the lock.
let bytes = sent.lock().unwrap().clone();
assert!(String::from_utf8_lossy(&bytes).contains("<lock>"));
```

`recording()` gives you a shared handle to what was sent, which still works **after** the transport
has been moved into the session. Splitting the device's messages into small pieces is how you
verify that the framing is handled.

---

## Errors you can get

`NetconfError` tells the causes apart, so you can act on them without parsing text. It is
`#[non_exhaustive]`, so a `match` needs a wildcard arm.

| Error | Means | What to do |
|---|---|---|
| `Policy` | the session refused the request and did not send it — **your** policy, or a rule that holds under every policy | fix the request or the policy |
| `Drift` | the diff changed between approval and commit | have a person look at `fresh`, the diff the device shows now |
| `ChangedSinceConfirmed` | the device changed after a confirmed commit | it rolls back by itself; look at what changed |
| `Device` | the device said no | read `message`, `path` and `explanation()` — that is Junos answering; further errors are in `also` |
| `Transport` | the network, SSH, the login or the host key — or options refused before anything was sent | see below |
| `Protocol` | the device's answer could not be read, or did not belong to the request | `received` is what the device sent |
| `Timeout` | a time limit ran out | `op` says which, `limit` how long it was, and `during` what was going on — through a session with the request a call sent, not the `<close-session/>` of `close()`, `while waiting for an answer — request 3 (<commit-configuration>)`; `partial` is what had arrived; `stderr` is what the device wrote on stderr |
| `CommittedThenFailed` | the commit went in, then a later step failed | the change is live; `reply` is the device's answer to the commit |
| `CommitUnanswered` | a commit was sent and no readable answer came back | the device has not said whether it took effect — see «A request that got no answer» below |
| `WithReplies` | an operation failed after some of its requests went through | handle `error`; `replies` are the device's answers to the lock, the load, the discard and the unlock among those, not to the reads |
| `CleanupFailed` | an operation failed, and the cleanup after it failed too | handle `error`; `cleanup` is each step that failed |
| `CloseFailed` | `close()` failed | handle `error`; `end` has the warnings the session held |
| `WithStderr` | the hello exchange of `connect` failed with an error that has no place for what the device wrote on stderr — a hello that cannot be used — and the device wrote something | handle `error`; `stderr` is what the device wrote |

### A request that got no answer

A timeout, a broken connection or a call given up while it waits leaves a request without an
answer, and the answer may still come.
The session sends one request at a time, so it sends nothing more after that: a new request would
read the late answer as its own. Every call is refused with a `Protocol` error that says which
request is unanswered, and `session.unanswered()` says the same.

netconf reports what happened; what to do is yours to decide. The steps it gives you: close the
session, check that the device answers (`check_device`, above), and read what it holds on a new
session.

```rust
use netconf::{ConnectOptions, NetconfError, NetconfSession, NetconfTransport};

async fn ex<T: NetconfTransport>(
    mut session: NetconfSession<T>,
    opts: &ConnectOptions,
    policy: netconf::ConfigPolicy,
) -> Result<(), NetconfError> {
    if let Err(NetconfError::CommitUnanswered(why)) = session.commit(Some("change 4711")).await {
        // Which request, on which session, and what happened instead of an answer.
        let unanswered = session.unanswered();
        // Close it: the device lets go of the lock, and what it still sends comes back here.
        let closed = session.close().await;

        // On a new session, read what the device holds.
        let mut session = NetconfSession::<T>::connect(opts).await?;
        session.set_policy(policy);
        let history = session.commit_history().await?;
        let took_effect = history
            .first()
            .is_some_and(|c| c.log() == Some("change 4711"));
        let _ = (why, unanswered, closed, took_effect);
    }
    Ok(())
}
```

`commit_history()` gives the device's commits as data, the newest first — who committed, through
what, when and with which comment. You know what you sent, so you can tell a commit that took
effect from one that died. A time limit is the limit: a commit given five minutes waits five
minutes, so put the slack you want for a slow device into `per_commit`.

`Transport` carries a `TransportError`:

| `TransportError` | Means |
|---|---|
| `HostKey` | the device's key is not the one you pinned, or its key or signature was refused; `observed` is the key it presented, when netconf got to see it |
| `Negotiation` | no common SSH algorithms, or another key exchange failure; `offered` is what the device offered, empty for the second |
| `AuthRejected` | the login was refused; `remaining_methods` is what the device accepts, and `partial_success` says the password was accepted but more is required |
| `SubsystemUnavailable` | logged in, but the device has no NETCONF over SSH |
| `Closed` | the device ended the connection; `ssh` has what it said |
| `InvalidOptions` | the options cannot be used; refused before anything was sent — a missing or wrongly formed `host_key`, a `SshPolicy::Custom` list that breaks the rules, `Timeouts` outside their frames, a host or username that is empty or holds what it cannot, port 0 |
| `Io` | anything else on the way — the connection broke, the address was wrong |

```rust
match e {
    NetconfError::Policy(reason) => { /* the device has seen nothing */ }
    NetconfError::Device(d) => { /* d.message, d.path, d.explanation() */ }
    NetconfError::Transport(TransportError::HostKey { observed, .. }) => { /* … */ }
    NetconfError::CommittedThenFailed { reply, error } => { /* the change is live */ }
    _ => { /* … */ }
}
```

The text of every error is redacted under the policy, as a reply is.

---

## Low level

If you need to build or parse NETCONF messages yourself, `netconf::rpc` and `netconf::framing` are
open — the hello, wrapping, capability parsing, reply parsing, diff extraction, and the framing of
RFC 6242 in both modes. `session.rpc(xml)` sends any request and returns the reply.

`session.rpc` is the raw line to the device: it goes **around** the policy — it is the layer the
typed helpers are built on — but not around the redaction. The request is your own text, and
netconf does not read what it does, so keep input you do not control away from it. One call is one
request: text that is two requests to the device, or none, is refused before anything is sent, and
the error says what the text is instead.

The parser is **lenient on purpose**: it matches on element names and ignores namespaces, so both
classic Junos and standard mode are understood. It never panics on broken input.

---

## Limitations

- **The filter is enforced on what you submit, not on the resulting diff.** That is why only set
  format can be checked, and other formats need `all_free(Rwd)`.
- **No table of differences between equipment generations.** `platform_hint` is reserved for it.
- **No keepalive.** A session lives for one task, within `total`, and the next task gets a new one.
