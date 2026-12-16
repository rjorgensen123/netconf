# netconf — API contract (v0.8.0-rc3)

**The version is a floor: v0.8.0-rc3 is the LOWEST netconf this contract describes.** Every netconf
from 0.8.0-rc3 onwards has what is written here. 0.8.0-rc3 is where the public surface last changed, so
the contract starts there and describes nothing older. The number is raised only when the public surface
itself changes — to the crate version at that moment — and stands still while it does not, however
many releases pass in between. A contract *newer* than the crate it describes would promise
something the code does not do, so it can never be ahead of `Cargo.toml`.

The whole public surface of `netconf` — precise enough to reimplement the crate from. How to *use*
the crate is in `docs/Usage.md`; the filter rules told in prose, in `docs/Filter.md`; what the crate
is, in `docs/Home.md`.

**The authoritative source is `src/lib.rs` + `CHANGELOG.md`; on divergence the code wins.** The
`VERSION` constant (mirrors `Cargo.toml`) is the anchor that says which filter/feature set is
active — the mapping version → capabilities lives in `CHANGELOG.md`.

Two normative rules bind whoever *changes* the surface:

- **Verify input and output.** All input is validated (type, length, range, character set —
  fail-closed; unknown values/verbs are rejected, never silently skipped). **No log event carries
  a secret the crate can recognize**, and no log event carries configuration or diff content.
  **Data the consumer asked for goes out with the device's secrets redacted** —
  `get_configuration`, `command`, `compare`, `PreparedChange::diff` and the raw `rpc` reply alike —
  unless the policy has `allow_secrets` or is `all_free` (`all_deny` redacts even then, §7);
  `redact` (§7) is that filter, and the
  drift guard compares like with like, since a fresh diff under the same policy reads the same
  way. **What the device said goes with every answer, an error included**: an error
  carries the device's content — the diff, the reply, the bytes, what it said over SSH — in fields
  of its own beside the explanation, through the same filter as a reply. Error texts that echo
  configuration are redacted before they are built. Text the device wrote is made printable
  before it goes into an error's text or a log line. An uncovered case → update this
  document.
- **The feedback contract.** What the crate answers — success, errors and status — lives HERE:
  `Result` with the error model of §8, and the tracing facade (the logging section) for
  events. An answer not written here is a gap in the contract and should be reported — not
  interpreted.

---

## What the crate is

A narrow, asynchronous **NETCONF client (RFC 6241/6242) for Junos**. The governing
compatibility requirement is the whole span **Junos R14 → Junos Evo**. The RPC set is stable
across that span; the problems live in **SSH negotiation** and **reply parsing** — which is why
framing and the error model are the core, not RPC building.

**No YANG layer, no multivendor abstraction.** `#![forbid(unsafe_code)]` — zero `unsafe`.
Device passwords are taken **exclusively** as `krypto::SecretString` (krypto 0.10.0) —
secrets never cross the API boundary as plain text; that is type-enforced, not a convention.

## Root exports — 1:1 with `lib.rs`

```rust
pub const VERSION: &str;  // the crate version (mirrors Cargo.toml); the anchor for the active filter/feature set

pub mod change; pub mod error; pub mod framing; pub mod junos;
pub mod mock; pub mod policy; pub mod redact; pub mod rpc;
#[cfg(feature = "russh-transport")] pub mod russh_transport;
pub mod session; pub mod transport;

pub use change::PreparedChange;
pub use error::{DeviceError, NetconfError, TransportError};
pub use framing::{Decoder, Framing};
pub use junos::{CommitRecord, Format, LoadAction};
pub use policy::{Access, Change, ConfigPolicy, Match, Op, ParseError, Scope, Violation};
pub use redact::{contains_secrets, redact_secrets, Redactor, REDACTED};
pub use session::NetconfSession;
pub use transport::{
 is_legacy, Auth, ConnectOptions, NetconfTransport, Platform, SshPolicy, Timeouts,
 LEGACY_ALGORITHMS,
};
```

**Public modules:** `change` · `error` · `framing` · `junos` · `mock` · `policy` · `redact` ·
`rpc` · `session` · `transport` · `russh_transport` *(behind the `russh-transport` feature)*.

> **Note:** `rpc` and `mock` are `pub mod` without root re-exports — reachable as
> `netconf::rpc::…` / `netconf::mock::…` and in active use by consumers (§10).

**Derived traits.** `Op`, `Match`, `Access`, `Scope`, `Framing`, `Format`, `LoadAction`,
`Platform`, `ConfirmedCheck`, `CheckStep` and `Verdict` are `Copy + Eq`. `Change`, `Violation`,
`ParseError`, `CommitRecord`, `ExitSignal` and `SshDisconnect` are `Clone + Eq`; `SshMessages` is
`Clone + Eq` and `Default`. `Timeouts` is `Copy` and `Default`; `DeviceError`, `Redactor` and
`SessionEnd` are `Clone` and `Default`; `ConfigPolicy`, `Rule` and `PreparedChange` are `Clone`.
Everything implements `Debug` except `Auth`, `SshPolicy`, `ConnectOptions`, `NetconfSession`,
`MockTransport` and `RusshTransport` — `Auth` holds the password. `NetconfError`,
`TransportError`, `DeviceError` and `ParseError` implement `Display` and `std::error::Error`;
`DeviceChanged`, `CheckStep`, `Verdict` and `DeviceCheck` implement `Display`.

---

## 1. The transport abstraction

The NETCONF layer is written against a trait, **never against russh directly**. That is what
lets a different SSH implementation slot in unchanged without touching the layers above it.

```rust
#[async_trait]
pub trait NetconfTransport: Send + Sized {
 async fn connect(opts: &ConnectOptions) -> Result<Self, NetconfError>;
 async fn send(&mut self, bytes: &[u8]) -> Result<(), NetconfError>; // already framed
 async fn recv(&mut self) -> Result<Bytes, NetconfError>; // arbitrary pieces; empty = the peer closed
 async fn close(self) -> Result<SshMessages, NetconfError>; // what the device said over SSH; empty when not SSH
 fn take_stderr(&mut self) -> Option<String> { None } // what the device wrote on stderr, not handed over yet; redacted and printable
 #[doc(hidden)] fn reply_budget(&mut self, _budget: ReplyBudget) {} // sealed, see below
 #[doc(hidden)] fn take_stderr_at_end(&mut self, _ending: Ending) -> Option<String> { self.take_stderr() } // sealed, see below
 #[doc(hidden)] fn take_arrived(&mut self, _before: BeforeRequest) -> Vec<u8> { Vec::new() } // sealed, see below
}
```

The trait is declared with `#[async_trait]` (the `async-trait` crate), so an implementation outside
the crate is written `#[async_trait::async_trait] impl NetconfTransport for …`. `Bytes` is
`bytes::Bytes`, of the crate `bytes` 1. `recv` hands back
pieces of any size; `Decoder` (§3) puts them together. `RusshTransport` skips an empty SSH data
message and logs it as `ssh_empty_data`: it is not read as a close. A transport outside the crate
that returns a `Timeout` fills `limit` with the limit that ran out and `during` with what it was
doing, or leaves `during` empty (§8).

**`reply_budget` is sealed**. It is how the session tells the transport which budget the
request it is about to send runs under — `ReplyBudget::PerCommit` for a commit RPC,
`ReplyBudget::PerRpc` for everything else (§1, `per_commit`). `ReplyBudget` sits in a private
module and cannot be named outside the crate, so outside it the method can be neither called nor
overridden, and it is not part of the surface: an implementation outside the crate needs nothing
for it. `RusshTransport` applies `per_commit` through it. A transport implemented outside the crate is
never told which RPC is a commit, so whatever it does with `Timeouts` applies to every RPC alike.

**`take_stderr_at_end` is sealed** the same way, by `Ending` (0.8.0). When the hello exchange times
out, the session takes through it all that is left of the device's stderr and adds it to the
`stderr` of that `Timeout`. When the exchange fails with an error that has no place of its own for
the text — a hello that cannot be used — the session takes it the same way, and returns the error
inside `WithStderr` when there is any (§8). The default hands over what `take_stderr` does;
`RusshTransport` hands over the line the device has not ended as well.

**`take_arrived` is sealed** the same way, by `BeforeRequest` (0.8.0). Just before a request goes
out, with every request answered, the session takes through it, without waiting, the data the
device has sent that has arrived and not been read, and does not send the request when there is
any (§2, «A request without an answer»). The default returns nothing. `RusshTransport` takes the
messages its channel hands over at once and returns the data among them; every other one — stderr,
the EOF, an exit status or signal, the close, a data message with nothing in it — it keeps, in
order, for its next read or its close, which handle them as they handle a message from the
channel. It keeps at most 256: then it takes nothing more from the channel, and the rest waits
there for the next read or the close.

```rust
pub struct ConnectOptions {
 pub host: String,
 pub port: u16, // SSH's port: 830 is the NETCONF port, 22 is where the subsystem usually answers; RusshTransport refuses 0 (§9)
 pub username: String,
 pub auth: Auth,
 pub ssh_policy: SshPolicy,
 pub timeouts: Timeouts,
 pub platform_hint: Option<Platform>, // RESERVED — not read (see below)
 pub host_key: Option<String>, // the pinned fingerprint; RusshTransport refuses None (§9)
}

pub struct Timeouts {
 pub connect: Duration, pub per_rpc: Duration,
 pub per_commit: Option<Duration>, // commit RPCs (≥ 1 s, ≤ max_total); None = per_rpc
 pub total: Duration,     // THIS session's TTL (≥ 1 s, ≤ max_total)
 pub max_total: Duration, // the absolute ceiling, the consumer's adoption choice
}
impl Timeouts {
 pub const MIN_CEILING: Duration; // 1 minute  (lower bound for the ceiling)
 pub const MAX_CEILING: Duration; // 10 minutes (upper bound for the ceiling)
 pub fn validate(&self) -> Result<(), String>; // fail-closed, called by the transport at connect, and by observe_host_key
}
impl Default for Timeouts { … } // connect 30 s · per_rpc 60 s · per_commit None · total 300 s · max_total 300 s

pub enum Auth { Password(SecretString) } // password ONLY — a design choice
pub enum Platform { Junos, JunosEvo } // reserved together with platform_hint
```

### The session lifetime (TTL) — read this before adopting the crate

The lifetime has **two levels**, and the clock starts when the connection is started.
A reached deadline → `Timeout { op: "session-ttl" }` on every further send and read, regardless of
activity; a read after the device's EOF ends in the close outcome instead (§9). **The transport
enforces time:** `RusshTransport` does, `MockTransport` does not, and
`NetconfSession` itself keeps no clock — `connect`, `validate` and the deadline below are the
transport's. `close()` reports a `Timeout` like any request, in `CloseFailed`.

- **`max_total` — the absolute ceiling.** Your adoption choice, set once when you take the
  crate into use (default **5 minutes**; frame **1–10 minutes**,
  `MIN_CEILING`..=`MAX_CEILING`). Once a session's deadline is reached, every further send and
  read is refused as `session-ttl`, whatever the activity, so no request is sent or answered
  after it; a read after the device's EOF gives the close outcome instead (§9). The connection
  ends when `close` sends its disconnect. For a session that is dropped it ends at once, without a
  disconnect message, as the SSH layer stops and shuts it down. For one dropped while a key
  exchange is running or data is waiting to go out, after a disconnect that could not be sent in
  time, and for a session held and left unused, the SSH layer ends it once `total` has passed
  without traffic.
- **`total` — THIS session's TTL.** Your per-task message about how long this particular
  session gets to live: **≥ 1 s and ≤ the ceiling**. Small tasks do not need long lives; a
  sequence that must span a commit-confirmed window needs more.
- `connect` and `per_rpc` must not be zero — a zero in either is a session that can never
  do anything. Neither has to fit inside `total`: in `RusshTransport` a single wait is
  `min(per_rpc, remaining TTL)`.
- `per_commit`, when it is set, must be **≥ 1 s and ≤ `max_total`**; `None` is always
  valid and means `per_rpc`. It need not fit inside `total` either: in `RusshTransport` a single
  wait in a commit is `min(per_commit, remaining TTL)`.
- Values outside the frames are **rejected at connect** by the transport (`validate`,
  fail-closed, as `Transport(InvalidOptions)` with a message that says what was given and what
  the range is; for a zero `connect` or `per_rpc`, what was given and why it cannot work)
  — nothing is silently clamped. In the messages for `max_total`, `total` and `per_commit`, each
  duration is written as `Duration` writes itself, so it reads as the value given:
  `Timeouts::total is 500ms — …` (0.8.0); those for a zero `connect` and `per_rpc` say `0s` as
  fixed text.
- `connect` (30 s default) bounds establishment as a whole, counted from when the connection is
  started — the same moment as the TTL clock — and never past the session deadline:
  the TCP connection, the SSH handshake and host key check, authentication, opening the channel
  and the device's answer to the subsystem request. Running out is `Timeout { op: "ssh-connect" }`, or
  `Timeout { op: "ssh-subsystem" }` while waiting for the subsystem answer, or `Timeout { op: "session-ttl" }`
  when the deadline is what ran out. The hello is not part of it: in `RusshTransport`, `per_rpc`
  (60 s default) bounds each single read, the hello's included, and each single send. `observe_host_key` runs
  under the same bound and the same validation, with the same tags (§9). When `connect`
  or `observe_host_key` gives up — the bound running out, or any other failure — the TCP
  connection is closed at once, and the device sees it end.
- **Commit RPCs have their own budget**: `per_commit` takes the place of `per_rpc` for `commit`
  and `commit_confirmed` — and so for the commit inside `confirm_commit` — because a commit on a
  device can take far longer than an ordinary RPC. `commit_check` stays on `per_rpc`, as does
  every other request. `None` (the default) runs commits under `per_rpc`. A commit that outlasts
  its budget is `CommitUnanswered(Timeout { op: "rpc-recv" })` (§4), whichever budget it ran
  under — from `confirm_commit` too, since no cleanup goes out after it (§5).
- The consequence you MUST design for: a session has a deadline. Handle
  `Timeout { op: "session-ttl" }` deliberately (typically: a new connection for the next task). The
  values are parameters and will be calibrated with operational experience.

**Reserved field:** `platform_hint`/`Platform` is not read — only `None`/default is in
active use. A placeholder for a future quirks table (platform differences; eventually non-Juniper
too). Setting the field has no effect yet.

**`Auth` has a single variant, and that is a design choice.** No SSH keys: authentication is
per-user against RADIUS/TACACS+. The password crosses the boundary exclusively as
`krypto::SecretString`.

### SSH policy — always per device, never global

```rust
pub enum SshPolicy {
 Modern,
 LegacyJunos,
 Custom { kex: Vec<String>, hostkey: Vec<String>, cipher: Vec<String>, mac: Vec<String> },
}
impl SshPolicy {
 pub fn validate(&self) -> Result<(), String>; // Ok for Modern and LegacyJunos; the rules below for Custom; called by the transport before connecting
 pub fn without(&self, names: &[&str]) -> Result<SshPolicy, String>; // this policy's lists without names, as a Custom
}

pub const LEGACY_ALGORITHMS: &[&str]; // diffie-hellman-group1-sha1, -group14-sha1, -group-exchange-sha1, ssh-rsa, ssh-dss, 3des-cbc, aes{128,192,256}-cbc, hmac-sha1, hmac-sha1-etm@openssh.com
pub fn is_legacy(algorithm: &str) -> bool; // is this name in LEGACY_ALGORITHMS?
```

**The rule:** a legacy policy is set per device and never globally, and every `connect` under one
is logged (one warning per device — after that it stays visible through the tagging;
`observe_host_key` names the policy in its `ssh_host_key_probe` event instead). `LegacyJunos` is a
**superset** of `Modern` — modern algorithms are still negotiated first; the old ones are merely
allowed in addition. We do **not** forbid the old ones (the R14→Evo span requires them), but they
must be **visible**: `is_legacy()` exists so the consumer can mark them in logs and audit. The
transport's own `legacy` tag follows the **policy**, not the algorithm actually negotiated, which
it does not learn: `LegacyJunos` is legacy, and a `Custom` policy is legacy when it holds a name
`is_legacy()` knows.

What each policy offers, in order of preference:

| | `Modern` | `LegacyJunos` appends |
|---|---|---|
| key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `mlkem1024nistp384-sha384`, `mlkem768nistp256-sha256`, then `curve25519-sha256`, `curve25519-sha256@libssh.org`, `diffie-hellman-group16-sha512`, `diffie-hellman-group14-sha256`, `ecdh-sha2-nistp256`, `-nistp384`, `-nistp521` | `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha256`, then `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group1-sha1` |
| host key | `ssh-ed25519`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `rsa-sha2-512`, `rsa-sha2-256` | `ssh-rsa`, `ssh-dss` |
| cipher | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr` | `aes256-cbc`, `aes192-cbc`, `aes128-cbc` |
| MAC | `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512`, `hmac-sha2-256` | `hmac-sha1-etm@openssh.com`, `hmac-sha1` |

The first five key exchanges of `Modern` are post-quantum hybrids, each a post-quantum key
exchange joined with a classical one: ML-KEM with X25519 or a NIST curve (RFC 10042), and
sntrup761 with X25519 (RFC 9941), under its name and its earlier `@openssh.com` one. They keep the
session keys safe from someone who records the traffic now and has a quantum computer later. A
device that has none of them negotiates as before, since SSH takes the first name in the client's
list that the device also has.

Every policy also asks for strict key exchange (`kex-strict-c-v00@openssh.com`), the countermeasure
to the Terrapin attack (CVE-2023-48795). The name goes last in the key exchange list but is not an
algorithm, and it has an effect only with a device that supports it.

`3des-cbc` is in `LEGACY_ALGORITHMS`, so it is marked when seen, but **no policy offers it**.
`LegacyJunos` offers the names in both columns above and no others, though russh has more.
Of what it appends, the two full-strength key exchanges, `diffie-hellman-group18-sha512` and
`diffie-hellman-group-exchange-sha256`, are not legacy, and the other ten are:
`diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`,
`diffie-hellman-group1-sha1`, `ssh-rsa`, `ssh-dss`, `aes256-cbc`, `aes192-cbc`, `aes128-cbc`,
`hmac-sha1-etm@openssh.com` and `hmac-sha1`.

**`Custom` is your own lists**, for leaving out an algorithm you do not accept: a device that has
nothing else then gets no connection. Each list may hold only names that `Modern` or `LegacyJunos`
offers in that same list — `none`, `clear`, `3des-cbc` and the negotiation markers are refused, as
is every other name. Each list needs at least one name, and no name twice. The order is yours: the
first name is preferred. Strict key exchange is asked for after your key exchanges, as under the
other policies; you do not list it and cannot remove it. No host certificate algorithm is offered,
and compression is as under the other policies. `validate` checks the lists in the order key
exchange, host key, cipher, MAC, and `connect`, `observe_host_key` and `check_device` call it and
refuse a policy that breaks the rules as `Transport(InvalidOptions)` with its text, one of:

- `SshPolicy::Custom: the list of <kinds> is empty — each list needs at least one name`
- `SshPolicy::Custom: «<name>» is in the list of <kinds> twice`
- `SshPolicy::Custom: «<name>» is not one of the <kinds> netconf offers — the names are those of Modern and LegacyJunos`

where `<kinds>` is `key exchanges`, `host key algorithms`, `ciphers` or `MACs`, and `<name>` is
made printable. `connect`, `observe_host_key` and `check_device` have a fourth, also as
`Transport(InvalidOptions)`, for a name that passes `validate` and that the SSH library cannot
use: `SshPolicy: «<name>» is not one of the <kinds> this SSH library can use`.
`without` builds a `Custom` from a policy you have: `SshPolicy::LegacyJunos.without(&["ssh-dss"])`
is `LegacyJunos`'s lists without `ssh-dss`, in the same order. A name that is in none of the
policy's lists is refused with `SshPolicy::without: «<name>» is in none of this policy's lists, so
there is nothing to leave out`, and a list left empty is refused by `validate` when it is used.

Under every policy, the device's host key must be of a type the policy allows — `ssh-ed25519` an
Ed25519 key, each `ecdsa-sha2-nistpNNN` an ECDSA key on that curve, `rsa-sha2-512`,
`rsa-sha2-256` or `ssh-rsa` an RSA key, `ssh-dss` a DSA key — or it is refused as `HostKey` (§9).
russh enforces it (0.8.0): the negotiated algorithm comes from the policy's own list, the key must
be of the type that algorithm names, and the signature must be made with exactly that algorithm.
netconf's own check of the key's type stands behind it and is not reached with the lists netconf
offers. A device that announces `rsa-sha2-512` or `rsa-sha2-256` and signs with
SHA-1 is refused, so leaving `ssh-rsa` out leaves SHA-1 signatures out. russh refuses such a device
before netconf sees its key, and that `HostKey` has no `observed`.

---

## 2. The session

```rust
pub struct NetconfSession<T: NetconfTransport>;

impl<T: NetconfTransport> NetconfSession<T> {
 pub async fn connect(opts: &ConnectOptions) -> Result<Self, NetconfError>;
 pub async fn establish(transport: T, offer_1_1: bool) -> Result<Self, NetconfError>;
 pub async fn rpc(&mut self, inner: &str) -> Result<String, NetconfError>; // the raw line: one request, the caller's own text, no policy asked; the <rpc-reply>, secrets redacted
 pub async fn close(self) -> Result<SessionEnd, NetconfError>; // the warnings it held and what the device said over SSH; a failure is CloseFailed
 pub fn hello(&self) -> String; // the device's <hello>, whole, secrets redacted
 pub fn capabilities(&self) -> &[String]; // made printable
 pub fn session_id(&self) -> Option<u64>;   // the device's <session-id> from hello, its text alone; None when absent or not a number as RFC 6241 writes one
 pub fn take_warnings(&mut self) -> Vec<DeviceError>; // warnings from replies that succeeded
 pub fn take_stderr(&mut self) -> Option<String>; // what the device wrote on the subsystem's stderr, not handed over yet (§8)
 pub fn unanswered(&self) -> Option<String>; // the request that got no answer, in words; Some = the session sends nothing more
 pub fn framing(&self) -> Framing;
 pub fn transport(&self) -> &T;
 pub fn set_policy(&mut self, policy: ConfigPolicy);
 pub fn policy(&self) -> Option<&ConfigPolicy>;
 pub fn set_synchronize_commits(&mut self, on: bool); // off by default
}
```

**`set_policy`** binds the filter to the session — once, after connecting, by
convention: each call replaces the policy, nothing enforces a single call. Every typed
helper (§4, §5) passes it before anything goes on the wire: without a bound policy
nothing is permitted — no read, no `show`, no command, no change — exactly as under
`ConfigPolicy::all_deny()`, and a policy that can change nothing (`read_only`, `all_free(Ro)`,
rules without a change grant) refuses `load_configuration`, `commit`, `commit_confirmed`,
`commit_check`, `lock`, `unlock`, `discard_changes` and `rollback` — the candidate is shared, so a
lock shuts others out of it and a discard, or `rollback(0)`, throws away what they had in it, and on
Junos a commit check confirms a pending confirmed commit (§4). A `rollback` to a previous
configuration loads one whole and so needs `all_free(Rwd)` like a `Text` load. The refusals are `NetconfError::Policy`: `no policy
bound to the session — nothing is permitted, as under ConfigPolicy::all_deny() …`, `all-deny:
nothing is permitted …`, `the policy bound to this session permits no change — no load, no commit,
no commit check, no rollback, no lock and no discard; it has no change grant, or is read_only or
all_free(Ro)`.

**`rpc`** is the raw line to the device, for what the crate has no function for. The request is
the caller's own text: the crate does not read what it does, so no policy is asked — it goes around
the gates, with or without a policy bound — and what it does to the device, a lock or a commit,
the session does not know of. The reply and the errors are redacted as for any request. **One call
is one request:** the text must be one XML element with nothing but whitespace around it, and in
end-of-message framing it must not hold `]]>]]>`. Text that would be two requests to the device —
two elements side by side, or an end tag that closes the `<rpc>` it is sent in — or none, or that
leaves an element open, closes one with another's end tag, or holds markup the XML reader cannot
read, is refused as `Protocol` with nothing sent: `the request is not one request, and was not
sent: <what it is instead>`. So is text that begins with a byte order mark: `it begins with a byte
order mark, which a NETCONF message does not have` (0.8.0). So is an attribute value that holds
`<`, which XML does not allow there: `it is not well-formed XML: an attribute in it holds `<``
(0.8.0). That is the whole check: of the attributes it reads nothing else, and it passes entities
as they stand.
The session is as it was after the refusal. The requests of the typed helpers pass the same check.

**`set_synchronize_commits`** is for devices with two Routing Engines. When it is on,
`commit` and `commit_confirmed` — and so `confirm_commit` — carry `<synchronize/>`, the Junos
`commit synchronize`, which commits on both (§4). It is **off by default**, and the consumer
decides: a dual-RE device configured with `system commit synchronize` synchronizes every commit by
itself, which is the recommended setup. Off, no commit carries it; `commit_check` never carries it.

One session per connection, **no pooling**. `connect` announces base:1.1 and falls back to EOM if
the peer does not announce 1.1. `establish` exists for an already-connected transport — it is what
the mock tests use, and why all protocol logic is testable without hardware. Both hellos are EOM
framed; chunked is used only when **both** sides announced base:1.1. The device's first message
must be a `<hello>` — `the document is not a <hello> but a <name> — refusing to read it as one` —
and a capability is read where RFC 6241 puts it, a `<capability>` in the `<capabilities>` of the
hello, and nowhere else. A hello with no capabilities
is `Protocol`, and so is one that is not UTF-8, that does not parse as XML, or that uses an entity
other than the five predefined ones and character references anywhere in its text; attribute
values are not read. A hello that ends with an element left open is `Protocol`, as a reply is:
`hello: incomplete XML (unclosed elements at EOF)`, with the hello in `received`. A hello whose
elements and capabilities hold more than 1 MiB, 1048576 bytes, together is `Protocol` (0.8.0):
the names of every element that opens, as written and local, and the text of every capability,
counted as they are read, with what making a capability printable adds, and a fixed cost for each
element and for each capability kept, near what each takes in memory: `hello: the device's hello
exceeds the maximum (1048576 B) the elements and capabilities of one hello may hold`, with the
hello in `received`. It is counted while the hello is read, so a hello of open elements is refused
where it passes the bound, not at its end; an element counts when its start tag opens it, whether
or not it closes, and an empty element written `<x/>` is not counted. Before the
`<hello>` and after it, only whitespace, comments, processing instructions, the XML declaration
and a doctype may stand, as in a reply: a second element, text, a CDATA section or a reference
there is `Protocol`, `hello has <what> outside its root element — refusing to read it`,
with the hello in `received` (0.8.0). Data the device
sends after its hello, before the first request, stops a switch to chunked framing as `Protocol`;
 whitespace there is tolerated. The hello with no capabilities, the hello that is not
UTF-8 and the data after it go with the error in `received`. A hello exchange that fails ends the
session before it began, so all that is left of what the device wrote on stderr goes with the
error (0.8.0): a `Timeout` carries it in `stderr`, and an error that has no place of its own for
it, such as the `Protocol` error of a hello that cannot be used, comes inside
`WithStderr { stderr, error }` when the device wrote something, and as it is when it wrote nothing;
an error that carries what the device said over SSH, such as `Closed`, comes as it is (§8).
A transport that returns
empty bytes before a whole message is in — the peer closed — is `Transport(Closed { detail:
"peer closed before a complete message", partial, .. })`,
for the hello and for every reply, and a `Timeout` while a message is coming in carries it the same
way. `partial` is the content of the message received so far. In chunked framing that is the data
of its chunks, joined without the chunk headers, so it passes the filter as a finished reply does
(0.8.0). What cannot be taken apart as chunks, such as a header cut off at the end, follows as it
stands. When none of the content has come, `partial` is the bytes as they arrived.

**What the device sent goes with the error**. The parsing, the de-framer and the
transport build their errors without a policy to hand; the session passes each one through the
policy's filter before it reaches the caller, exactly as it passes a reply: `received`, `partial`,
the diffs, what the device said over SSH and the text of an `Io` error come with the device's
secrets redacted unless the policy has `allow_secrets` or is `all_free` — `all_deny` redacts even
with `allow_secrets` (§7). What the device wrote on stderr is the exception: the transport redacts
it, whatever the policy (§8). During `connect` and
`establish` no policy is bound yet, so they are redacted. Bytes that are not part of valid UTF-8
are written as `\xNN`, so nothing the device sent is lost on the way.

**`rpc()`** wraps the body in `<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
message-id="N">` (N counts from 1 per session) and returns the raw reply. What it refuses, as
`Protocol` — each with the reply in `received`:

- a reply whose `message-id` is present and is not, byte for byte, the one the request was sent
  with: `reply message-id `<text>` does not match the request's (N) …`, the device's
  text filtered as the reply is and made printable.
  A reply **without** one is accepted — Junos omits it
  on some replies;
- a reply whose `<rpc-reply>` tag has an attribute that cannot be read as XML writes one — a
  value without quotes such as `message-id=7`, or an attribute written twice — whichever
  attribute it is, since whether a `message-id` is among them cannot be told: `the <rpc-reply>
  has an attribute that cannot be read — its message-id cannot be checked against the
  request's (N)`;
- a document that is not an `<rpc-reply>`: `reply is not an <rpc-reply> but a <root> — refusing
  to read it as one`, naming the root that stood there — an empty `<rpc-reply/>` is an ordinary
  answer;
 a document that holds a fatal `<rpc-error>`, as its root or inside it, is `Device` whatever
  its root, since the error is the more specific answer; a document with no element at all is
  `reply contains no elements at all`;
- anything before the root element or after it but whitespace, comments, processing
  instructions, the XML declaration and a doctype (0.8.0): `reply has <what> outside its root
  element — refusing to read it`, where `<what>` is `a second element, <name>,`, `text`, `a CDATA
  section` or `a reference`, an entity or a character reference. A second `<rpc-reply>` is
  refused so, and a fatal `<rpc-error>` after the root as well;
- a reply that begins with a byte order mark, which a NETCONF message does not have (0.8.0):
  `reply begins with a byte order mark, which a NETCONF message does not have — refusing to read
  it`;
- errors that gather more than 1 MiB, 1048576 bytes, together (0.8.0): the device's text in
  every field of every `<rpc-error>` of the reply, what `other` holds, and the names `info` and
  `other` keep, counted as they are read, a fixed cost for each `<rpc-error>` and for each entry
  kept in `other` or in the parts of `info`, and for each element that opens inside a field its
  name and a fixed cost, twice inside `<error-info>`, near what each takes in memory: `rpc-reply:
  the device's error text exceeds the maximum (1048576 B) the errors of one reply may hold`.
  Each element nested in `<error-info>` carries the names of the elements it stands in, so it is
  the depth of the nesting, or a great many elements, more than the length of the reply, that
  reaches it;
- a line longer than 256 KiB, 262144 bytes, when the policy does not let the secrets through
  (0.8.0): the read filter does not read such a line (§7), and the reply is refused once it is
  known to be UTF-8, before anything in it is read: `rpc-reply: a line of the reply (N B) exceeds
  the maximum (262144 B) the secret filter reads in one line`, where `N` is the length in bytes of
  the first such line. A line is what stands between two line breaks (`\n`). `received` passes
  the filter, so that line and everything after it are one marker there (§7). The session then
  sends nothing more, as after any reply it cannot read (below). Under a policy that lets the
  secrets through, the filter does not run and the reply is read as any is. A certificate on one
  line can come near this bound (§7);
- more than 1024 elements open at once, when the policy does not let the secrets through
  (0.8.0): the read filter keeps track of no more (§7), and the reply is refused after the check
  on the length of a line, before anything else in it is read: `rpc-reply: the reply has more
  than 1024 elements open at once, the most the secret filter keeps track of — the reply is
  refused`. A `<name>` written as it is counts as one, also in text and inside quotes, until it
  is closed. `received` is the reply as the filter lets it out, the line that passes the bound
  and everything after it one marker there (§7). The session then sends nothing more, as after
  any reply it cannot read (below). This holds for every reply a call hands over; the replies the
  session reads for itself — the compare, the commit history, the candidate a `rename` or `copy`
  load reads, the answer to `<close-session/>` — are not filtered whole, and the diff is held to
  the bound by `compare()` (§4). Under a policy that lets the secrets through, the filter does not
  run and the reply is read as any is;
- filtered text past 128 MiB, 134217728 bytes, when the policy does not let the secrets through
  (0.8.0): the read filter stops where its output would pass that (§7), and the reply is refused
  where one past the bound on open elements is, in the same way: `rpc-reply: the filtered reply
  passed 134217728 B, the most the secret filter gives out — the reply is refused`;
- XML that does not parse, or is incomplete at the end, or uses an entity other than the five
  predefined ones and character references — anywhere in the reply's text; attribute values are
  not read, so an attribute written against XML's rules makes the reply fail on the
  `<rpc-reply>` tag, as above, and elsewhere only when the reader cannot read the tag at all;
- a reply that is not UTF-8.

An `<rpc-error>` becomes `Device` (§8): the first error of the reply, carrying every other
`<rpc-error>` of it — further errors and warnings, in the device's order — in `DeviceError::also`.
 Warnings alone do not fail the call; they are kept for `take_warnings()`.

**The reply goes out with the device's secrets redacted**, each replaced by `REDACTED`
(§7), unless the session's policy has `allow_secrets` or is `all_free` — `all_deny` redacts even
with `allow_secrets` (§7). This is the one place
every reply passes, so it holds for the typed helpers and for raw `rpc()` alike; a session with no
policy bound has nothing that lets a secret out.

**`close()`** sends `<close-session/>` and **waits for the reply**, bounded by the
transport's read budget, then closes the transport, and returns a **`SessionEnd`**:

```rust
pub struct SessionEnd { // netconf::session::SessionEnd
 pub warnings: Vec<DeviceError>, // every warning the session held, in the device's order
 pub ssh: SshMessages, // what the device said over SSH, as the transport returned it closing; in stderr, first what the device wrote as it ended without answering (0.8.0)
}
```

`warnings` are those of earlier replies that `take_warnings()` has not handed over, then those of
the reply to `<close-session/>` — the session ends here, and nothing could take them after. When
that reply holds an error — the device refusing to close — its warnings are with that error, in
the `also` of the `Device` error in `CloseFailed`, as for any reply. `ssh`
is what the transport's `close` returns, with the device's secrets redacted unless the policy lets
them through: the login banner, the subsystem's exit status or signal, a disconnect message; and
in `stderr`, what the device wrote on the subsystem's stderr and no error or `take_stderr` had
handed over, beginning with what it wrote as it ended the session without answering
`<close-session/>` (0.8.0; §8);
empty for a transport that is not SSH. What goes wrong is reported as for any request: a send that fails, a reply that does not
come in time or is left incomplete (`Timeout`, or `Closed` with `partial`), a reply that cannot be
read or is not the answer to this request (`Protocol`), and an `<rpc-error>`, the device refusing
(`Device`). A device that ends the session without replying has ended it — unless it left a
message incomplete, or said something over SSH as it ended: an exit status or signal, or a
disconnect message, is then the answer, and it is reported as the `Closed` that carries it. The
login banner was said at the login and does not count. The transport is closed either way, and
**every failure is `CloseFailed { error, end }`**: the error, and the `SessionEnd`, so
the warnings reach the caller then too; when closing the transport fails, what the device said is
in that error, and `end.ssh` is empty but for `stderr`, which holds what the device wrote as it
ended the session without answering `<close-session/>`, when it did (0.8.0). When both the
close-session and closing the transport fail, `error` is `CleanupFailed` with the step `"close"`.

**`hello()`** returns the device's `<hello>` whole, as it sent it, with its secrets
redacted unless the policy lets them through. The session reads the capabilities — one in CDATA
too — and the session id out of it; the rest is here, such as the comments where Junos writes
the login's user and class. A session id that is not a number reads as `None`. Unlike the
capabilities, the session id is read from the text of its element only: a character reference or
CDATA in it is not read, so `<session-id>1&#50;</session-id>` reads as 1, and one in CDATA as
`None`.

**`transport()`** gives read access to the transport, so the consumer can ask about
things the NETCONF layer does not know — first and foremost which host key SSH actually saw.

---

### A request without an answer

The session sends **one request at a time, and none on top of one that got no answer**. The next
message from the device is then the answer to the request just sent. A request that ends in
anything but the device's answer — a timeout, a connection that fails or ends, a framing violation,
a reply whose `message-id` is not the request's or cannot be read, a call given up before its
answer came — breaks that: its answer may still come, and a request sent now would read it as its
own. Junos leaves `message-id` out of some replies, so nothing would tell. A reply that came whole
and was refused for what it holds — any refusal in the list under `rpc()` but the two about its
`message-id` — leaves what the request did on the device unknown (0.8.0), and the session sends
nothing more after it either. An `<rpc-error>` is the device's answer, and changes nothing.

- The failure comes back as it is: `Timeout`, `Transport`, `Protocol`, and `CommitUnanswered` for a
  commit. A `Timeout` names the request at the end of its `during` (§8).
- A call whose future is dropped while it waits — a `tokio::time::timeout` around it that runs
  out, a `select!` that takes another branch — is given up before its answer came, and nothing
  comes back from it (0.8.0). The session records a request as unanswered just before it goes out,
  and clears the record only when its answer has been read, so the record of a call given up
  stays. In a call that sends several requests, the one on its way is the one recorded, and
  nothing the call would have sent after it goes out, a cleanup included.
- `unanswered()` then says which request it was: `request <message-id> (<element>) on session
  <session-id> to <username>@<host>:<port>: <what happened>` — the session part as far as it is
  known — where what happened is `it got no answer within its time limit`, `the connection failed
  or ended before its answer`, `a reply came whole and was refused` (0.8.0) after a reply refused
  for what it holds, `what came back could not be read as its answer` after a framing violation, a
  reply whose `message-id` is not the request's or cannot be read, or an error of another kind
  than `Timeout` or `Transport` from the transport's send or read, or `the call was given up
  before its answer came`.
- Data the device sends that no request asked for is held to the same rule, as far as the session
  sees it when the next request is about to go out. With every request answered, nothing is due
  from it; data the session has already read from the transport, together with the hello or an
  earlier reply, and data that has arrived and not been read, would be read as the next request's
  answer. Just before a request goes out, the session takes from the transport, without waiting,
  what has arrived (0.8.0): `RusshTransport` hands over the data among the messages its channel
  hands over at once, and every other transport, `MockTransport` among them, hands over nothing
  (§1). With data there, the request is not sent: `Protocol`, `the device sent data that no
  request asked for — the session is out of step, and sends nothing more`, with the data in
  `received`, and `unanswered()` says `the device sent data that no request asked for on session
  <session-id> to <username>@<host>:<port>` — the session part as far as it is known. Data that
  arrives after that look, while the request is on its way, is read as that request's answer, and
  held to the checks `rpc()` makes of a reply — a `message-id` that is not the request's, or a
  root that is not `<rpc-reply>`, ends the request in `Protocol`, and an `<rpc-reply>` without a
  `message-id` passes as its answer. `close()` does not make this check: it sends
  `<close-session/>` and takes the device's next message for its answer, whether the session has
  read it already or not.
- Every request after it is refused before anything is sent, as `Protocol`: `the session is out of
  step, and sends nothing more — <unanswered>. Its answer may still come, and a new request would
  read it as its own. Close the session, check that the device answers, and read its state on a
  new one`. After a reply that came whole and was refused, the middle sentence is `What the
  request did on the device is not known.`, and after data no request asked for it is `More may
  come, and a new request would read it as its answer.` (0.8.0).
- `commit()`, `commit_confirmed` and `confirm_commit` return both refusals as `Protocol`, not as
  `CommitUnanswered`: nothing was sent. On a session already out of step, `commit_confirmed`,
  `confirm_commit`, and `commit()` with the record of a confirmed commit kept, are refused at the
  read they send before the commit; `commit_confirmed` then puts `the commit history could not be
  read before the confirmed commit, and nothing was committed: ` in front of the refusal's text.
- `close()` does not send `<close-session/>` then. It closes the transport, which hands over what
  the device still sends on the way — the late answer, when it comes, is in the `Closed` error's
  `partial`, inside `CloseFailed`. The device lets go of the session's lock when the session ends.

The device may have carried the request out. Whether the device answers at all is what
`check_device` (§9) says, and whether a commit took effect is read on a new session, with
`commit_history()` (§4): the crate reports, and the consumer decides.

## 3. Framing (RFC 6242)

```rust
pub enum Framing { Eom, Chunked }
// EOM, DEFAULT_MAX_MESSAGE, MAX_CHUNKS and encode are in netconf::framing,
// not re-exported at the root.
pub const EOM: &[u8] = b"]]>]]>";
pub const DEFAULT_MAX_MESSAGE: usize = 64 * 1024 * 1024;
pub const MAX_CHUNKS: usize = 1024 * 1024; // the most chunks one message may come in
pub fn encode(mode: Framing, msg: &[u8]) -> Vec<u8>;

pub struct Decoder;
impl Decoder {
 pub fn new(mode: Framing) -> Self;
 pub fn with_max_message_size(mode: Framing, max: usize) -> Self;
 pub fn set_mode(&mut self, mode: Framing); // only on a message boundary
 pub fn push(&mut self, data: &[u8]);
 pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, NetconfError>; // Ok(None) = more bytes needed
}
```

**EOM is the baseline; chunked is used only when hello announces it** — framing is chosen by
announced capabilities, never by a version assumption.

`encode` in chunked mode writes the whole message as one chunk, `\n#<len>\n<data>\n##\n`; an empty
message is the end marker alone, never a chunk of size 0.

`Decoder` is **incremental** and tolerates a message — and the EOM sequence itself — being split
across arbitrary TCP boundaries. It never panics on invalid input; a violation is `Protocol`.
Every violation carries what the device sent in `received`: a buffer past the cap,
a chunk-size that is empty, not one RFC 6242 allows, 0 or past the cap, and a chunk header that is
not one — `\n#` missing at a chunk's start, no LF after `##` or after the chunk-size — where the
text also names the bytes found where the frame broke and their offset: `chunked: expected \n# at
chunk start, found `XY` at byte 7`. In end-of-message framing that is the buffer as it stood, and
a whole message longer than the cap carries that message alone, without its terminator and what
follows. In chunked framing every violation carries the message's content, as `partial` does
(§2), not the chunk headers (0.8.0): for a broken frame, the data of the chunks before it, then
the rest as the device sent it from the chunk header where the frame broke, or the buffer as it
stood when no chunk came before it.
Whitespace between chunked messages is discarded, anything else there is a violation,
and a chunk size of 0 is refused. The chunk-size is read as RFC 6242 writes it: decimal
digits, no leading zero, at most 4294967295 — `007` is a violation, and so is a chunk-size of
more than ten digits, as soon as the eleventh has come and before its LF (0.8.0). De-framing a
message costs time in proportion to its size, however many reads it arrives in: the EOM search
and the chunked walk both resume where they stopped, rather than start over on every
read; what is read again is only the header of a chunk that a read cut off, and a header is at
most `\n#` and ten digits.

**The size cap is part of the contract:** `DEFAULT_MAX_MESSAGE` = **64 MiB** — `Decoder::new` uses
it, `with_max_message_size` sets another — applied to the
de-framer's buffer and to a single chunk (fail-closed — the guard against a device that never ends
a message or states an absurd chunk length). In EOM mode the buffer is refused once it passes the
cap without a terminator, and so is a whole message longer than the cap; in chunked mode the
chunks' total is always held under it, and the buffered bytes, chunk headers included, are held
under it while the message is incomplete. A message may come in at most `MAX_CHUNKS` chunks,
1048576 — `chunked: the message is in more than 1048576 chunks, the most one message may come in` —
so what the de-framer keeps to track the chunks is bounded too. NETCONF has **no streaming of a single reply** (chunked framing is wire
framing, not incremental delivery) — large configurations are therefore read in **segments**:
`get_configuration` with a filter, subtree by subtree. The consumer must be deliberate about
what it asks for.

`set_mode` must **only** be called when the residual buffer is empty — typically right after
hello (always EOM) when the session switches to chunked.

---

## 4. Junos helpers

> **`get_configuration` and `command` are gated:** sensitive trees require
> `allow_read` (None = the whole config → requires all); commands: only `show …` by default,
> `show configuration <tree>` is gated by the read grants (abbreviation-tolerant on the DENY
> side), the rest requires `allow_command` or `all_free(Rwd)`, and `read_only` refuses it whatever
> is granted. Without a bound policy nothing is permitted.
>
> **`load_configuration` enforces the session's policy** (the one write entrance with a
> payload): no policy → refused (`NetconfError::Policy`); `Format::Set` → parsed (fail-closed)
> and checked; `Text`/`Xml` → refused unless the policy is `all_free(Rwd)` (deliberate,
> format-agnostic full control).

Typed operations on top of the generic RPC layer, so the consumer never handcrafts XML.

```rust
pub enum LoadAction { Merge, Replace, Override }
pub enum Format { Text, Set, Xml }
pub struct CommitRecord { /* private */ } // one commit of commit_history()
impl CommitRecord {
 pub fn fields(&self) -> &[(String, String)]; // every field, name and text, in the device's order
 pub fn sequence_number(&self) -> Option<&str>;
 pub fn user(&self) -> Option<&str>;
 pub fn client(&self) -> Option<&str>;
 pub fn date_time(&self) -> Option<&str>;
 pub fn seconds(&self) -> Option<&str>;
 pub fn log(&self) -> Option<&str>;
}
// MAX_COMMIT_COMMENT is in netconf::junos, not re-exported at the root.
pub const MAX_COMMIT_COMMENT: usize = 512; // the most characters a commit comment may hold — one line of printable ASCII and a tab

impl<T: NetconfTransport> NetconfSession<T> {
 pub async fn lock(&mut self) -> Result<String, NetconfError>; // the <rpc-reply>, secrets redacted
 pub async fn unlock(&mut self) -> Result<String, NetconfError>; // the <rpc-reply>
 pub async fn load_configuration(&mut self, payload: &str, action: LoadAction, format: Format)
 -> Result<String, NetconfError>; // the <rpc-reply>; Set/Text escaped; Xml passed through verbatim
 pub async fn commit_check(&mut self) -> Result<String, NetconfError>; // the <rpc-reply>, secrets redacted; a change; refused while the record of a confirmed commit is kept
 pub async fn commit(&mut self, comment: Option<&str>) -> Result<String, NetconfError>; // the <rpc-reply>; no readable answer → CommitUnanswered; confirming a confirmed commit: checks the device first
 pub async fn commit_confirmed(&mut self, minutes: u32, comment: Option<&str>)
 -> Result<String, NetconfError>; // the <rpc-reply>; no readable answer → CommitUnanswered; records the device's last commit; with a record kept: checks the device's last commit first
 pub fn confirmed_commit(&self) -> Option<String>; // the record commit_confirmed keeps, secrets redacted; the device is not asked; None when none was kept, or this session's commit that confirms it went through
 pub async fn commit_history(&mut self) -> Result<Vec<CommitRecord>, NetconfError>; // the device's commits as data, the newest first
 pub async fn rollback(&mut self, n: u32) -> Result<String, NetconfError>; // the <rpc-reply>; 0 = last committed; n > 0 needs all_free(Rwd)
 pub async fn discard_changes(&mut self) -> Result<String, NetconfError>; // the <rpc-reply>
 pub async fn get_configuration(&mut self, filter: Option<&str>) -> Result<String, NetconfError>; // the <rpc-reply>, secrets redacted
 pub async fn compare(&mut self) -> Result<String, NetconfError>; // the diff text, whole whatever the read grants are, secrets redacted; "" = empty; absent = Protocol
 pub async fn command(&mut self, cmd: &str) -> Result<String, NetconfError>; // the <rpc-reply>, secrets redacted
}
```

**Every helper returns the device's answer**: the `<rpc-reply>`, with the device's
secrets redacted unless the policy lets them through, as `rpc()` does — all but `compare`, which
returns the diff text (below), `commit_history`, which returns the device's commits as
`Vec<CommitRecord>`, and `confirmed_commit`, which returns the session's record as
`Option<String>`. Junos answers `<commit-configuration>` with `<commit-results>`: one
`<routing-engine>` for each routing engine, its name, `<commit-check-success/>` or
`<commit-success/>`, and its messages — for `commit_check` the reply is what the check found. It
answers `lock`, `unlock` and `discard_changes` with `<ok/>`, and `load_configuration` and
`rollback`, which is a `<load-configuration>`, with `<load-configuration-results>`; whatever it
answers comes back. Warnings in a reply that succeeds are in `take_warnings()`. The operations of
§5 give back their requests' answers the same way.

**`lock` and `unlock` succeed only on the device's `<ok/>`** (0.8.0), as RFC 6241 §7.5 and §7.6
have it: a reply that holds no `<ok/>` as a child of `<rpc-reply>`, and no `<rpc-error>`, is
refused as `Protocol` — `lock: the reply holds no <ok/> — the device has not confirmed the lock`,
and the same with `unlock` — carrying the reply as the policy lets it out, and the session's own
record of the lock is set or cleared only on the `<ok/>`; a warning beside the `<ok/>` does not
matter, and an `<rpc-error>` is the device's `Device` error.

**Every helper passes the session's policy first**, `confirmed_commit` excepted: it sends nothing
and passes none. See `set_policy` in §2: no
policy or `all_deny` refuses all the others before anything is sent; `load_configuration`,
`prepare_change`, `commit`, `commit_confirmed`, `commit_check`, `lock`, `unlock`, `discard_changes`
and `rollback` also need a policy that permits a change, and
`rollback(n > 0)` needs `all_free(Rwd)`: `rollback <n> loads a previous configuration whole, which
the policy cannot check; like a Text or Xml load it requires the deliberate
ConfigPolicy::all_free(Rwd)`.

**What a bare `commit` does not give you.** `commit` puts the **whole candidate** into operation,
and the candidate is shared: what someone else has left there uncommitted goes with it, and so does
anything loaded with the raw `rpc`. The policy read what this session loaded, not what the commit
puts into operation. Called on its own it shows nothing of what goes into operation, holds no lock
— the candidate can change between a load and the commit — and checks nothing against what was
approved. That is the consumer's to choose. `compare` shows what a commit would carry;
`prepare_change` and `confirm_commit` (§5) lock, hand over the diff, and commit only when the
candidate still is what was seen.

**A confirmed commit is confirmed only into the state it was made in**. `commit_confirmed` reads
`<get-commit-information/>` before the commit and after it, and keeps the commit as its record
when it can tell that it is its own: it is the one new entry above what was the device's last
commit before, and the device has it under the user the session is logged in as (a session made
with `establish` knows no user, and goes by the first alone). Otherwise the error is
`CommittedThenFailed`, and its inner error is a `Protocol` with the text ``the confirmed commit is
live, and the session cannot tell which commit in the device's history is its own: <why>. The last
commit before it: <entry>. The last commit now:
<entry>. Nothing is recorded for it, so the commit that confirms it is not checked against it; a
record an earlier `commit_confirmed` on this session left stays``. The next `commit` is checked
against that record; with none, the commit that confirms is not checked. A history that
cannot be read before the commit, a history past the bound given under `commit_history()` below
among them, fails the call with nothing committed, and a `Protocol` error
from that read says so (0.8.0): its text is ``the commit history could not be read before the
confirmed commit, and nothing was committed: <detail>``, `<detail>` being the read's own, with the
same `received`. Any other error from that read comes as it is. A reply without
`<commit-information>` — only `<ok/>`, or only a warning — is such a history (0.8.0), and
`<detail>` is then `commit information: the reply has no <commit-information> — the device has not
given its commit history`. Only a `<commit-history>` inside `<commit-information>` is an entry,
and an empty `<commit-information/>` is a device that has not committed.
The record is the first `<commit-history>` entry's
fields, `name=value`, each text with its whitespace collapsed — one space for each run, none at
either end — joined with ` · `, with the `junos:seconds` on `<date-time>` as the field
`seconds` after it — `date-time=2026-10-03 10:00:00 UTC · seconds=1791021600`, the commit's time as
a number, read strictly as one; what is not one goes as it stood. The
comparison of the recorded entry with the device's takes it in. A value in CDATA, a field that is there and empty
(`name=`) and text outside every field (`#text=…`) are in it, and an
empty first `<commit-history/>` is an entry with nothing in it, which is no record: the reply is
refused as `Protocol`, as one with no entry is. The `commit` that is to confirm it reads the commit
information again and the candidate's diff before it commits: if the last commit is another one,
or the candidate holds changes, the commit is **withheld** as `ChangedSinceConfirmed`, and the
device rolls the confirmed commit back by itself when its timeout runs out — a confirming commit
would otherwise also commit whatever someone else loaded in between. Unchanged, it confirms and
the record is cleared. The record is the session's: a confirming commit on another session makes
no check. **A commit check confirms it as well**, as Juniper documents: the CLI reference for
`commit` says «To confirm a commit, enter either a commit or commit check command», and the Junos
XML protocol guide has `<check/>` inside `<commit-configuration>` among the requests that commit
it permanently — the rollback is canceled and the candidate is committed at once. So while the
session keeps the record, `commit_check` is refused as `Policy` before anything is sent (0.8.0):
`commit_check: this session keeps the record of a confirmed commit it made, and on Junos a commit
check confirms a pending confirmed commit — commit() is the call that confirms it, with its check
that the device has not changed (denied, fail-closed)`. The refusal stands as long as the record
does. A commit check from another session, or sent with the raw `rpc`, is not stopped by it.
**A new confirmed commit is held to the record as well** (0.8.0). While the session keeps it,
`commit_confirmed` reads the history before the commit as the confirming `commit` reads it, with
a first entry, and makes the last-commit part of that check; the candidate is not checked. If the
last commit is another one, nothing is sent, the record stays, and the commit is **withheld** as
`ChangedSinceConfirmed` with the check `NewConfirmed` (§8), carrying what the confirming commit's
error carries (below). When the last commit is still the recorded one, the call goes on as above.
`confirmed_commit()` reads the record, as the policy lets it through, and asks the device
nothing: it is `None` when the session kept no record, or once its own `commit` that confirms it
has gone through, and still `Some` after the device has rolled the confirmed commit back by
itself, or it was confirmed in another way. If the record cannot be read after
`commit_confirmed`, that is `CommittedThenFailed`, carrying the answer to the commit:
the confirmed commit is live. Both readings are made raw, for the crate's own comparison, and
leave the crate only through the policy's filter.

**What changed goes with the withheld commit**, as data in a `DeviceChanged` (§8): which
check failed, the recorded entry and the device's last entry now, and the diff — so the operator
can decide what to do about it. When the candidate holds changes, the diff is the one the check
read. When another commit came after the confirmed one, the diff is fetched: `<get-configuration
compare="rollback" rollback="N" format="text"/>`, `show | compare rollback N`, where N is the
place the confirmed commit has in the commit history just read — found by every field but
`sequence-number`, which every later commit moves on by one. That is the candidate against the
configuration the confirmed commit made: what was committed after it, and anything loaded in the
candidate besides. When the confirmed commit is no longer in the history, there is nothing to
compare with: `rollback` and `diff` are `None`, and the text says so. The entries and the diff
come as the policy lets them through. When fetching the diff fails, the answer is still
`ChangedSinceConfirmed`: `rollback` names the place, `diff` is `None`, and `diff_error` holds the
error the request came back with, filtered as every error is — the device changed whatever the
fetch did, and the caller sees it.

What each helper sends. *Escaped* means `&`, `<` and `>` become entities — nothing else is touched.

| Helper | RPC body |
|---|---|
| `lock` / `unlock` | `<lock><target><candidate/></target></lock>` / the same with `unlock` |
| `load_configuration`, `Set` | `<load-configuration action="set" format="text"><configuration-set>` payload without its `#` comments, escaped — `format="text"`, and **the `LoadAction` is not used**; when a line renames or copies, first `<get-configuration database="candidate" format="set"/>` |
| `load_configuration`, `Text` | `<load-configuration action="<action>" format="text"><configuration-text>` payload, escaped |
| `load_configuration`, `Xml` | `<load-configuration action="<action>"><configuration>` payload **verbatim** — the caller owns its well-formedness |
| `commit_check` | `<commit-configuration><check/></commit-configuration>` — nothing is sent while the session keeps the record of a confirmed commit (above) |
| `commit` | `<commit-configuration/>`, or with `<log>` comment, escaped — a comment that is not one line of printable ASCII and a tab, or is longer than `MAX_COMMIT_COMMENT`, is refused and nothing is sent (below); with `set_synchronize_commits(true)`, `<synchronize/>` first inside it. When the session keeps the record of a confirmed commit: first `<get-commit-information/>`, then the compare RPC, then the commit; when the last commit is another, no commit, and the compare RPC against rollback N when the confirmed commit is still in the history |
| `commit_confirmed` | `<commit-configuration><confirmed/><confirm-timeout>` minutes, then the optional `<log>` comment, escaped — minutes outside 1 to 65535, and a comment that breaks the rule `commit` holds it to, are refused, and then nothing is sent and the commit history is not read (below); with `set_synchronize_commits(true)`, `<synchronize/>` first inside it; `<get-commit-information/>` before the commit, and again after it. When the session keeps the record of a confirmed commit and the last commit is another, no commit, and the compare RPC against rollback N when the confirmed commit is still in the history |
| `rollback` | `<load-configuration rollback="n"/>` |
| `discard_changes` | `<discard-changes/>` |
| `get_configuration` | `<get-configuration/>`, or the filter inside `<get-configuration>`, serialized from what the read gate parsed |
| `compare` | `<get-configuration compare="rollback" rollback="0" format="text"/>` |
| `command` | `<command format="text">` command, escaped |
| `commit_history` | `<get-commit-information/>` |

**The commit comment is one line of printable ASCII.** `commit` and `commit_confirmed` — and so
`confirm_commit` (§5) — hold the comment to the rule a command is held to: the characters from
U+0020 to U+007E and a tab, and at most `MAX_COMMIT_COMMENT` characters, 512 — Junos takes a
comment of up to 512 bytes on one line, and in printable ASCII a character is a byte. Anything else
is refused as `Policy` before anything is sent for the call — by `commit_confirmed` before the
commit history is read — under every policy, `all_free(Rwd)` included: the rule is how a comment
is written, not what the session may do. The characters are checked first, then the length. A
control character — NUL, ESC, a carriage return, a line feed, DEL and the rest — is refused with
`a control character, U+000A, in the commit comment — a comment is one line of printable ASCII,
and only a tab may appear in it besides (denied, fail-closed)`; any other character outside
printable ASCII, `æ` and U+2028 among them, with `a character outside printable ASCII, U+00E6, in
the commit comment — a comment is one line of printable ASCII, and only a tab may appear in it
besides (denied, fail-closed)`; and a comment that is too long with `the commit comment is 513
characters — a comment is at most 512 (denied, fail-closed)`. The code point is the first refused
character's, the count the comment's; the character itself is not in the text. `&`, `<` and `>`
may be in a comment, and are escaped in `<log>`.

**`commit_history()` is how a consumer finds out whether a commit took effect.** It returns one
`CommitRecord` per `<commit-history>` entry, the newest first: each child of the entry by its
local name, with its text, whitespace collapsed (one space for each run, none at either end), in
the device's order — Junos writes `sequence-number` (`0` is the
newest), `user`, `client`, `date-time` and `log` — and `seconds`, the `junos:seconds` of the
`<date-time>`. `fields()` gives them all; `sequence_number()`, `user()`, `client()`,
`date_time()`, `seconds()` and `log()` give the one named, `None` when the device left it out. It
is a read, refused without a policy; every text comes as the policy lets it through, then made
printable. A reply without a first entry is `Protocol`; when it holds no `<commit-information>`
at all, the text is `commit information: the reply has no <commit-information> — the device has
not given its commit history` (0.8.0), and only a `<commit-history>` inside `<commit-information>`
is an entry. A history that holds more than 1 MiB (1048576 bytes), the text and the names of the
fields of every entry and a fixed cost for each entry and each field, is `Protocol` (0.8.0):
`commit information: the device's commit history exceeds the maximum (1048576 B) one reply may
hold`. The crate reads what the device holds and
judges nothing: a commit that took effect is in it, with the user it was made as, and the
consumer knows what it sent.

`commit` and `commit_confirmed` wait under `Timeouts::per_commit` when it is set, and under
`per_rpc` when it is not; `commit_check` always waits under `per_rpc` (§1).

`commit_confirmed(minutes, …)` gives Junos' auto-rollback: if no confirming `commit` arrives
within the deadline, the device rolls back by itself. It is the safety net under the whole
deploy flow. *(Note the interplay with the session TTL: a sequence that must span a confirmation
window needs `total` set accordingly — the consumer's responsibility.)* `minutes` is 1 to 65535,
the range Juniper documents: any other is refused as `Policy` before anything is sent, and before the
comment is checked, under every policy, `all_free(Rwd)` included: `the confirm timeout is 0
minutes — it is 1 to 65535 (denied, fail-closed)`, the value being the one given.

`compare()` returns the **plain diff text** (the contents of `<configuration-output>`, CDATA
included, trimmed), not the envelope. An empty element — `<configuration-output/>`, or one
holding only whitespace — is `""`, no change. A reply with **no** `<configuration-output>` is
`Protocol`: absent is not empty, and a reply holding only `<ok/>` or only warnings does
not say what the diff is. What the
device sent instead is in `received`.

A diff with **more than 1024 elements open at once** is refused as `Protocol` when the policy
filters (0.8.0): the filter keeps track of no more, and hides the line that passes that and what
follows it (§7), so a change there could not be seen. A `<name>` written as it is counts as one,
also in text and inside quotes, until it is closed: a diff with 1025 lines `description
"<cust-N>";` passes it. The text is `compare: the diff has more than 1024 elements open at once,
the most the secret filter keeps track of: a <name> written as it is in a text counts as one until
it is closed — the diff is refused`, and `received` is the diff as the filter lets it out. The
reply itself was read, so the session goes on. `prepare_change` refuses such a diff the same way,
and so does `confirm_commit` for a change `prepare_change` built; for a change built with
`from_diff` it is drift (§5). A diff whose filtered text would pass 128 MiB, 134217728 bytes, where
the filter stops (§7), is refused in the same way and in the same places (0.8.0), with the text
`compare: the filtered diff passed 134217728 B, the most the secret filter gives out — the diff is
refused`.

**The read gate.** The filter must be well-formed XML whose elements all close inside it
— no declaration, doctype or processing instruction, no `]]>]]>` — or the read is refused as
`Policy` before anything is sent; the same parse gives the gate its targets. Every
element name in a `get_configuration` filter is a target, nested
ones included, with any namespace prefix removed and compared in lowercase; the
`configuration` element itself is not. A filter with no element names counts as the whole
configuration. A target is refused when it **is** a `SENSITIVE_READ_ROOTS` entry that has no
`allow_read` grant. XML element names are never abbreviated, so they are matched exactly. The abbreviation-tolerant
prefix rule belongs to `show configuration <tree>`, where `sys` is refused as `system` — and it
judges the first word after `configuration` alone, since only it names a tree.
Under `logical-systems <name>` or `tenants <name>` it judges the word after the name, and the
tree, or one system whole, is a read of a whole configuration — on the CLI, a prefix such as
`log` included, and in XML a `<logical-systems>` or `<tenants>` with nothing in it but a `<name>`.

Refused, the text is `reading `<tree>` requires an explicit read grant (allow_read) — it carries
device secrets`, or for the whole configuration `reading the FULL configuration includes sensitive
trees without a read grant: [<trees>] — grant with allow_read(...) or read specific subtrees`.
Under `all_deny` a session refuses with its own text (§2), and `all-deny: nothing is permitted —
no read (denied, fail-closed)` comes only from calling `ConfigPolicy::check_config_read` directly.

**The filter is read strictly, and what was read is what is sent**. The filter sent to
the device is serialized from what the gate read, so the two cannot differ. Refused, as `Policy` and with nothing sent: a declaration, doctype,
processing instruction, comment or CDATA; an element left open, or an end tag that closes nothing;
an element or attribute name that is not an ASCII XML name (`[A-Za-z_][A-Za-z0-9_.-]*`, with an
optional prefix); an attribute unquoted, given twice, or holding `<`; an entity other than the five
predefined ones and character references; a control character, written directly or as a character
reference such as `&#12;` — in an attribute value too, where the XML reader turns a tab, a carriage
return or a line feed written directly into a space; and `]]>]]>`. Whitespace between elements is not kept: text that is
all whitespace to `str::trim` is dropped, not refused, the control characters U+000B, U+000C and
U+0085 among it.

**The command gate.** A command is checked for two things, in this order. **How it is written** is
the same for every policy, `all_free(Rwd)` included: one line of printable ASCII and a tab, every
quote closed, not empty, no pipe empty, and no `'` or `#` outside a quoted string before the first
pipe: a set payload refuses a `'` too, and a command carries no comment. **What it may do** is what the policy decides, and what
`all_free(Rwd)` lifts. Every part of the command is checked, pipes included. Strings are read by the set parser's quoting
rule (§6): a `|` inside a double-quoted string does not split the command, `\"` inside one is a
quote that does not close it, and a quote that does not close refuses the command —
`unbalanced quote: «command» (denied, fail-closed)`, the command redacted. A quote belongs in a
pipe's pattern and nowhere else: one in the command itself refuses it — `a quote in the
command itself …`. A command is one line of printable ASCII and a tab: a control
character refuses it — a carriage return reaches the device as a line break, as a newline
does — `a control character, U+000D, in the command …`, and so does any other character outside
printable ASCII, U+2028 and U+2029 among them — `a character outside printable ASCII, U+2028, in
the command …`. A pipe is only valid on `show`, and each must be one of `READ_ONLY_PIPES` —
`compare`, `count`, `display`, `except`, `find`, `last`, `match`, `no-more`, `resolve`, `trim`,
written in full and in lowercase; `save`, `append`, `tee`,
`request` and the rest are refused; a `|` with nothing after it is `an empty pipe — `|` with
nothing after it (denied, fail-closed)`. `| compare` may name a rollback and nothing else — `| compare`
or `| compare rollback <n>`; a file on the device is not read through it. The first word
must be `show` in full and in lowercase; `sh` is refused, and `SHOW` is
refused with `keywords are lowercase, as the device reads them: `SHOW` is not `show` …`. When the
second word is a prefix of `configuration` — `conf`, even `c` — the rest is a read and goes through
the read gate, and no tree means the whole configuration; the prefix in another case is refused the
same way. `show system rollback <n>` shows a previous configuration whole and is a read of the whole
configuration, the two keywords matched as prefixes on the refusal side like
`configuration` — `show sys rollback 1` too — and refused the same way in another case, the
refusal naming the first of the two that is not lowercase: `keywords are lowercase, as the device
reads them: `SYSTEM` is not `system` …`. `show system configuration …`, `show system configuration
rescue` among them, is held to the same rule, `configuration` matched and refused as `rollback`
is. `show ephemeral-configuration [instance
<name>] [merge] [<tree>]` is a configuration read and judged as `show configuration <tree>` is,
`ephemeral-configuration`, `instance` and `merge` matched as prefixes; each of the three in
another case, a prefix too, is refused the same way. Any other command needs an `allow_command` grant whose words are the
command's first words, compared as written, or `all_free(Rwd)`;
`read_only` and `all_free(Ro)` refuse it whatever is granted; a blank grant grants nothing. An
empty command is refused.

The other refusals read: `operational command outside the rule set: only `show ...` is allowed by
default (got `<word>`) …`; `read-only: only `show ...` is permitted — `<word>` is refused whatever is
granted (denied, fail-closed)`; `a pipe (`|`) is only valid on `show` — `<word>` takes none (denied,
fail-closed)`; `the pipe `| <name>` is not a read-only filter …` — in these four, `<word>` and
`<name>` are redacted as the set parser redacts an unknown verb, so they read as written unless
they look like a secret; `a single quote in the command itself — only " quotes, as in a set
payload (denied, fail-closed)`; `a # in the command itself — a command carries no
comment (denied, fail-closed)`; `keywords are lowercase, as the
device reads them: `<word>` is not `<keyword>` (denied, fail-closed)`, the keyword being `show`,
`configuration`, `ephemeral-configuration`, `instance`, `merge`, `system` or `rollback`; and
`empty operational
command`. Under `all_deny` a session refuses with its own text (§2), and `all-deny: nothing is
permitted — no command (denied, fail-closed)` comes only from calling `ConfigPolicy::check_command`
directly.

An ordinary `show` runs under the device user's own login class on the
box, which this crate does not try to reproduce.

---

## 5. Compare-then-commit

Two phases with **operator approval in between** — the mechanism the deploy flow rests on.

```rust
pub struct PreparedChange {
 pub diff: String,
 pub replies: Vec<(&'static str, String)>, // the answers to the lock and the load, by RPC name
 /* raw: Option<String>, private — the diff as the device wrote it */
}

impl PreparedChange {
 pub fn from_diff(diff: String) -> Self; // from a diff carried across a restart; compared with a fresh diff filtered under the session's policy
 pub fn redacted_diff(&self) -> String; // equals diff on ordinary text unless the policy lets secrets through
 pub fn has_secrets(&self) -> bool;
 pub fn fingerprint(&self) -> u64; // FNV-1a 64-bit, stable across processes — for log/audit, not security
}

impl<T: NetconfTransport> NetconfSession<T> {
 pub async fn prepare_change(&mut self, payload: &str, format: Format,
 action: LoadAction) // the session's policy
 -> Result<PreparedChange, NetconfError>;
 pub async fn confirm_commit(&mut self, approved: &PreparedChange, comment: &str)
 -> Result<Vec<(&'static str, String)>, NetconfError>; // the answers to the commit and the unlock
 pub async fn abort_change(&mut self) -> Result<Vec<(&'static str, String)>, NetconfError>; // discard + unlock, their answers; every failure reported
}
```

**Phase 1** checks the payload against the rules of the **session's** policy (`set_policy`;
fail-fast, *before* anything is sent, before lock too), locks, loads the payload and fetches the
`show | compare` diff. `load_configuration` re-enforces the same policy as defence in depth, and
checks a `rename` or `copy` target there, after the lock, on a read of the candidate. The
candidate stays loaded and locked until phase 2 or `abort_change`. The device's answers to the
lock and the load are in `PreparedChange::replies`, as `("lock", reply)` and
`("load-configuration", reply)`; empty for a change built with `from_diff`. If the load or the
compare fails — a diff with more elements open at once than the filter keeps track of, or with
more filtered text than it gives out (§4), is such a failure (0.8.0) — the candidate is discarded and unlocked before the error is returned; if that
cleanup fails too, the error is `CleanupFailed`, carrying the failure and each cleanup step that
failed. A request that got no answer is the exception, as in phase 2: no cleanup goes out.

**An answer that came does not get lost with a failure.** The operations here send several
requests, and when one fails after others went through, the device's answers to the lock, the
load, the discard and the unlock among those — before the failure, and from the cleanup after it
— go with the error in `WithReplies { replies, error }` (§8), by RPC name, in the order sent; the
answers to the reads, such as the compare and the candidate read of a `rename` or `copy` load, are
not carried; `error` is the failure, or the `CleanupFailed`
that carries it. When none of those four went through, the error comes as it is, also when a read
did. So a drift caught in phase 2
is `WithReplies { replies: [discard-changes, unlock], error: Drift { .. } }`.

**Phase 2** commits — but only if the device still shows the same diff, compared **byte for byte**
**as the device wrote it**: a change built by `prepare_change` keeps the raw diff in a
private field for this comparison alone, so a change inside a value the policy redacts is drift
too. A change built with `from_diff`, from a diff the consumer stored at approval, has no
raw text and is compared with the fresh diff filtered under the session's policy. Under a policy
that lets secrets through, the stored diff matches when it equals the fresh diff as it is, or the
fresh diff filtered, the latter only when the fresh diff has no line the filter does not read, no
more elements open at once than it keeps track of and no more filtered text than it gives out, and
does not end inside a public key block in RFC 4716 form or a PEM block whose body is hidden (§7)
(0.8.0); for a stored `redacted_diff()` a
change inside a redacted value is then not seen. Under a policy that filters, `diff` is
the text to store: `redacted_diff()` is that text filtered a second time, which on unusual input
hides more (§7) and then ends as drift too. Under a policy that filters, a fresh diff
with a line the filter does not read, or with more elements open at once than it keeps track of,
or with more filtered text than it gives out,
or that ends inside a public key block in RFC 4716 form or a PEM block whose body is hidden, whose
lines after its BEGIN line are all hidden (§7), is drift for such a change, whatever the texts are
(0.8.0). If anything changed in between, the consumer gets `NetconfError::Drift { fresh }`,
carrying the fresh diff as the policy lets it through — redacted as `diff` is. For a change
`prepare_change` built, a fresh diff that changed and has more elements open at once than the
filter keeps track of, or more filtered text than it gives out, is refused as `compare()` refuses
it (§4), in place of the drift (0.8.0).
That is the drift guard. A failure in phase 2 before the commit goes in — drift, a refusal from
the device — discards the candidate and unlocks before the error is returned, so the device is not
left locked with an unreviewed candidate. A request that got no answer — a timeout, a broken
connection, a call given up while it waits — is the exception: the session sends nothing more (§2),
so no cleanup goes out, and closing the session is what ends the lock. On a session that keeps the
record of a confirmed commit (§4), the commit is withheld as `ChangedSinceConfirmed` when the
approved change changes the candidate, and, as after any failure before the commit, the candidate
is discarded and the lock released. A change whose diff is empty is committed while the device's last
commit is still the session's own, and that commit confirms the pending one.

**The lock is the session's own.** The candidate is shared by everyone on the device, and a
discard empties it whole. The session remembers whether it holds the lock — `lock` sets it,
`unlock` clears it, a lock taken with the raw `rpc` is not seen — and the cleanup discards and
unlocks only then. `confirm_commit` and `abort_change` without the lock are refused as `Policy`
and send nothing: `confirm_commit: this session does not hold the lock on the candidate, so the
compare and the commit would not be one step — prepare_change() takes the lock, or lock() and load
first (denied, fail-closed)`, and `abort_change: this session does not hold the lock on the
candidate, so what is in it may be someone else's — nothing is discarded (denied, fail-closed)`. A
change from `from_diff` is confirmed on a session that has locked, and loaded, first.

**The comment is checked before anything is sent.** `confirm_commit` checks it right after the
check that the session holds the lock, by the rule in §4: one line of printable ASCII and a tab, at
most `MAX_COMMIT_COMMENT` characters. A refusal is `Policy`, with the texts in §4, and comes as it
is, not in `WithReplies`: nothing was sent, so nothing is discarded — the lock and the loaded
change are kept, and `confirm_commit` can be called again with a comment that can be sent.

Everything that comes back is reported. Phase 2 returns the device's answers to the
commit and the unlock, `[("commit-configuration", reply), ("unlock", reply)]`. A commit
the device answered without an error, followed by an unlock that failed, is `CommittedThenFailed`
— the change is live, nothing is discarded, and the unlock's error is inside, with the device's
answer to the commit in `reply`. A commit that got no readable answer is
`CommitUnanswered`, carrying what happened instead, and comes as it is: no cleanup goes out after
it. A cleanup that fails after any failure makes
the error `CleanupFailed`, carrying both. It comes inside `WithReplies` when a request of the
cleanup went through. `abort_change` attempts both discard and unlock and
reports every failure; it returns their answers, `[("discard-changes", reply), ("unlock", reply)]`,
and when one of them fails the other's answer goes with its error in `WithReplies`. When both
fail, the error is `CleanupFailed`: the discard's error, with `[("unlock", <error>)]`, and no
`WithReplies` around it.


`fingerprint()` is **not** what the drift check uses. A consumer that wants to carry an approval
across a restart hashes `diff` with something it trusts.

> **`diff` is the diff as the policy let it through**: the device's secrets redacted,
> each replaced by `REDACTED` (§7), unless the policy has `allow_secrets` or is `all_free`
> (`all_deny` redacts even then). The
> drift comparison runs on the raw diff behind it. Only under a policy that lets
> secrets through is `redacted_diff()` a different string — then it is the one to **store and
> show**, and `has_secrets()` is true. `PreparedChange` has a
> private field, so it is built by `prepare_change` or `from_diff`, not as a struct literal;
> `Debug` shows `diff` alone.

---

## 6. `ConfigPolicy` — the write filter

The model is **WHAT × WHERE**: every rule says "in this place, these operations are allowed".
Everything else is refused — **default-deny**. Plus a **floor** no rule goes past, and `all_free`
has none: the protected top-level trees — under `new` the caller's own list, where an empty one
protects none — and a whole logical system or tenant.
Four kinds of policy: the ordinary one (`new`, `with_default_floor`), `read_only`,
`all_free` and `all_deny` — see below.

```rust
pub enum Op { Set, Delete }
pub enum Match { Node, Subtree }
pub enum Access { Ro, Rw, Rwd }
pub enum Scope { LogicalUnits, InterfaceDescriptions, Protocols } // #[non_exhaustive]

pub struct Change { pub op: Op, pub path: Vec<String> }
pub struct Violation { pub change: Change, pub reason: String }
// Rule, SENSITIVE_READ_ROOTS, READ_ONLY_PIPES, DEFAULT_PROTECTED_ROOTS, KNOWN_TOP_LEVEL_HIERARCHIES,
// is_known_top_level, verb_class and parse_set_payload are in netconf::policy, not re-exported at
// the root.
pub struct Rule; // readable: see below
impl Rule {
 pub fn pattern(&self) -> String; // e.g. "interfaces * unit *"
 pub fn match_kind(&self) -> Match;
 pub fn ops(&self) -> &[Op];
}

impl Access { pub fn permits(self, op: Op) -> bool; } // Ro→none · Rw→Set · Rwd→Set+Delete

pub struct ConfigPolicy;
impl ConfigPolicy {
 pub fn new(protected_roots: &[&str]) -> Self; // a floor of the caller's own: the list is the floor's trees, and an empty one protects none; a whole logical system or tenant stays protected (see the floor, below); the rest of the filter holds
 pub fn with_default_floor() -> Self; // the ordinary policy: sensitive trees need allow_read
 pub fn read_only() -> Self; // show and reads as the ordinary policy; no command and no change, whatever is granted
 pub fn all_free(access: Access) -> Self;
 pub const fn all_deny() -> Self; // nothing — what a session without a policy has
 pub fn grant(self, scope: Scope, access: Access) -> Self;
 pub fn allow(self, pattern: &str, m: Match, ops: &[Op]) -> Self; // a blank pattern records no rule
 pub fn check(&self, changes: &[Change]) -> Result<(), Violation>; // first violation; sees paths, not verbs
 pub fn check_set_payload(&self, payload: &str) -> Result<(), String>; // a whole set payload, as the session judges it
 // Introspection: netconf ANSWERS what a filter permits —
 // a consumer can build a dynamic rule system and still show what applies.
 pub fn rules(&self) -> &[Rule];
 pub fn protected_roots(&self) -> &[String];
 pub fn all_free_access(&self) -> Option<Access>;
 pub fn is_all_free_rwd(&self) -> bool; // the session's Text/Xml gate
 pub fn is_all_deny(&self) -> bool;
 pub fn is_read_only(&self) -> bool;
 pub fn describe(&self) -> String; // human-readable summary
 // Reads + commands:
 pub fn allow_read(self, root: &str) -> Self; // grant: read a sensitive tree
 pub fn allow_command(self, prefix: &str) -> Self; // grant: op command beyond show; blank grants nothing
 pub fn allow_secrets(self) -> Self; // grant: the device's secrets come through unredacted, but for what it wrote on stderr (§8)
 pub fn secrets_allowed(&self) -> bool; // always true under all_free
 pub fn read_allows(&self) -> &[String];
 pub fn command_allows(&self) -> &[String];
 pub fn check_config_read(&self, targets: &[String]) -> Result<(), String>; // [] = the whole configuration
 pub fn check_command(&self, cmd: &str) -> Result<(), String>;
}

pub const SENSITIVE_READ_ROOTS: &[&str]; // system · security · access · groups · apply-groups · event-options
pub const READ_ONLY_PIPES: &[&str]; // the pipes a `show` may carry

pub const DEFAULT_PROTECTED_ROOTS: &[&str];
pub const KNOWN_TOP_LEVEL_HIERARCHIES: &[&str];
pub fn is_known_top_level(token: &str) -> bool;
pub fn verb_class(verb: &str) -> Option<Op>; // None = unknown → deny
pub fn parse_set_payload(payload: &str) -> Result<Vec<Change>, ParseError>;
pub enum ParseError { UnknownVerb(String), EmptyPath(String), UnbalancedQuote(String), Comment(String), SingleQuote(String), Hash(String), Target(String), ControlCharacter { line: usize, character: char } } // #[non_exhaustive]
```

### Parsing a set payload

`parse_set_payload` reads one statement per line, `<verb> <path> [value]`, and rejects the
**whole** payload on an unknown verb (`edit` included), an empty path, an unbalanced quote, a
single quote or a `/*` comment outside a string, a `#` inside a word, a `rename` or `copy` target
that cannot be read, or a control character other than a tab. We never silently skip a statement we do not understand — it would otherwise reach the
device unchecked, and that is the bypass surface itself.

| Class | Verbs |
|---|---|
| `Op::Set` | `set` · `insert` · `copy` · `annotate` · `activate` · `protect` |
| `Op::Delete` | `delete` · `deactivate` · `unprotect` · `wildcard delete` · `rename` · `replace` |

- **A `Change` is an operation and a path**, and does not say which verb wrote it. The rules that
  hang on the verb — `wildcard delete`, `replace`, `rename`, `copy` — are judged on the line, by
  `check_set_payload`, which is what the session runs before a load. `check` on the changes sees
  the paths alone.
- **`wildcard delete` and `replace` take a pattern**, and the filter cannot read what a pattern
  matches. A line with either is refused under every policy but `all_free(Rwd)`: what is to be
  deleted is named, path by path. `replace` removes what its pattern matched, so its class is
  `Delete`.

- **Lines** end with `\n` or `\r\n`: where `str::lines` ends a line, and the two that XML turns
  into a newline before the device reads the payload. Any other control character — a carriage return that does not end a
  line, NUL, vertical tab, form feed, DEL, C1 — is `ControlCharacter`, and so are the
  Unicode line and paragraph separators U+2028 and U+2029, inside a string or
  out, checked on every line before any line is parsed: a lone `\r` is a line break to the device
  and none to the parser, so `#\rdelete protocols` was a skipped `#` line here and a
  `delete protocols` on the device. A tab is whitespace, and passes.
- **Tokens** are split on whitespace. A `"…"` sequence is one token, without the quotes. Inside
  it, `\` makes the next character literal and is itself dropped — `\"` is a quote that does not
  close the string, `\\` is one backslash — and a `\` that ends the string is an unbalanced
  quote. `""` is a token of its own — an empty value, not a missing one.
- **Only `"` quotes a value.** A `'` outside a string is `SingleQuote`; inside `"…"` it
  is an ordinary character.
- **Comments:** a line that begins with `#` is skipped whole. A `#` outside a quoted
  string makes the rest of its line a comment, and the line is judged without it: `delete
  protocols # x` is `delete protocols`, and the floor refuses it. Inside `"…"`, `#` is text. A `#` begins a comment at
  the start of a line or after whitespace; one inside a word — `description Uplink#2` — is `Hash`,
  and the value goes in a quoted string. `load_configuration` sends a set payload without
  its `#` comments, so the device reads what the policy judged. A `/*` that begins a
  token outside a quoted string is `Comment`: a comment is not sent to a device, it goes
  in a quoted string. Inside `"…"`, or inside a token (`a/*b`), it is ordinary text.
- **`rename` and `copy`** have a filter of their own: `<path> to <tail>`, both sides there, or the line is `EmptyPath`. The words after
  `to` replace as many words at the end of the path, as Junos names the new identifier on the
  same level — `rename interfaces ge-0/0/0 unit 10 to unit 20` writes `interfaces ge-0/0/0 unit
  20`. The target is a name on the path's own level: the words after `to` are fewer than the
  path's, and all but the last are the path's own. Anything else, and more than one `to`, is
  `Target`; a quoted `"to"` is a name, not the keyword. `rename` is a `Delete`
  of the path and a `Set` of the target; `copy` a `Set` of the target, its source untouched. The
  floor and the rules judge both, and since both write everything under the target, a `Subtree`
  rule for `Set` must cover everything under it: a `Node` rule for the target alone is not
  enough. `load_configuration` then reads the candidate configuration in
  set format, and when a target is there already, or a line before it writes it, the payload is
  refused as `Policy` and nothing is sent: a rename or a copy creates, it does not overwrite. A
  reply without `<configuration-set>` is `Protocol`, and a candidate line the filter cannot read
  refuses the payload: a candidate that was not read is no empty candidate.
- **`edit` is not a verb**: it makes later lines relative to a new context, and the
  filter reads every line as a full path. It is `UnknownVerb`, with a message saying so.
- **Case:** verbs are lowercase only — `SET` is `UnknownVerb`. `logical-systems` and `tenants`
  are keywords, lowercase only too: in another case a policy with rules refuses the change with
  `keywords are lowercase, as the device reads them: «LOGICAL-SYSTEMS» is not «logical-systems»`;
  under `all_free` only the access level applies, as to every line.

A line-carrying `ParseError` (`EmptyPath`, `UnbalancedQuote`, `Comment`, `SingleQuote`, `Hash`, `Target`) holds the line
**already redacted** with `redact_secrets`, because the text ends up in `NetconfError::Policy`
and from there in the consumer's log. `UnknownVerb` holds the unrecognised word, redacted the same
way: `$9$hunter2 x` is `unknown verb «$9$[SENSITIVE: …]» (denied, fail-closed)`. For a line that
begins with `wildcard` and does not go on with `delete`, it holds two words, `wildcard` and the
next, or `wildcard` and a space when there is no next. A word with nothing to redact —
`edit`, `SET`, `frobnicate` — comes through as written.
`ControlCharacter` holds no text at all: `line` is the line number, counted from 1 as
`str::lines` counts, and `character` the character.

`ParseError` is `#[non_exhaustive]`: a match on it needs a wildcard arm.

`Display`:

| Variant | Text |
|---|---|
| `UnknownVerb` | `unknown verb «v» (denied, fail-closed)` — and when the lowercase of the word is a one-word verb, so not for `wildcard`, `unknown verb «SET» — verbs are lowercase, and «SET» is not «set» (denied, fail-closed)` |
| `EmptyPath` | `line without a path: «line»` |
| `UnbalancedQuote` | `unbalanced quote: «line»` |
| `UnknownVerb` for `edit`, `top`, `up`, `exit` | `«edit» moves the context later lines are read in, and the filter cannot follow it — write every line with its full path (denied, fail-closed)` |
| `Comment` | `a /* comment cannot be sent to a device — a comment goes in a quoted string (denied, fail-closed): «line»` |
| `SingleQuote` | `single quote outside a string — only " quotes a value (denied, fail-closed): «line»` |
| `Hash` | `a # inside a word — a comment begins at the start of a line or after a space, and a value with # in it goes in a quoted string (denied, fail-closed): «line»` |
| `Target` | ``the target of a rename or a copy cannot be read — one `to`, then the new name on the same level as the old, as in `unit 0 to unit 1` (denied, fail-closed): «line»`` |
| `ControlCharacter` | `a control character or line separator, U+<hex>, on line <n> — a line ends with a newline or CRLF, and only a tab may appear in it besides printable text (denied, fail-closed)` |

### Rules and matching

A pattern is space-separated tokens; `*` matches any one token, and every other token matches
**exactly, case included** — Junos names are case-sensitive, and `policy-statement EXPORT` is not
`export`. `Match::Node` matches a path of the same length; `Match::Subtree` a path **strictly
longer** than the pattern, with the same prefix. A blank pattern, empty or only whitespace, records
no rule: as `Match::Subtree`, a pattern with no tokens would match every path, and a blank value is
what a missing setting becomes. The keywords the filter knows — the verbs,
`logical-systems` and `tenants`, and a command's keywords — are lowercase; names are compared as
written. When no rule allows a change and a rule for its operation would match it with case
ignored — the path as written, or the path under a logical system or a tenant — the refusal names
the first word that differs in the first such rule: `«export» is not «EXPORT», which a rule
allows`. A rule is passed over when the path with that word as the rule has it would get the
keyword refusal, and no word is named when the path or the rule holds what the redaction would
hide. The hint approves nothing.

`grant` adds these rules. The ops are `[Set]` for `Rw` and `[Set, Delete]` for `Rwd`; `Ro` adds
nothing.

| Scope | Rules |
|---|---|
| `LogicalUnits` | `interfaces * unit *` Subtree (ops) · `interfaces * unit *` Node `[Set]` — creating the unit · with `Rwd` also Node `[Delete]` — deleting the whole unit |
| `InterfaceDescriptions` | `interfaces * description` and `interfaces * unit * description`, each as Subtree and as Node (ops) |
| `Protocols` | `protocols *` Subtree (ops) — below a protocol, never the protocol node itself |

In the rules of `LogicalUnits` and `InterfaceDescriptions`, the `*` in the place of the interface
name matches neither `interface-range` nor `interface-set`, nor a prefix of either in any case: a
range's name is the caller's own word, and a range named `unit` or `description` would be taken for
a unit or a description. `Rule::pattern` shows that place as `*`; a rule written with `allow` reads
its `*` as any token.

`Scope` is `#[non_exhaustive]`: a match on it needs a wildcard arm.

### The floor

`Op::Delete` of a whole protected top-level tree is refused under every policy except `all_free`,
before any rule is consulted: a change of the `Delete` class — `delete`, `deactivate`,
`unprotect`, `rename`, `replace` or `wildcard delete` — on the one-token path `<tree>` itself, or
on `<tree> *` with a literal `*`. A `rename` of a one-token path does not reach the floor: the
words after `to` must be fewer than the path's, so the parser refuses it under every policy, as
`ParseError::Target`, or as `ParseError::EmptyPath` when nothing follows the path or the `to`.
`logical-systems <name>` and `tenants <name>` hold a configuration of the same kind as the top
level: the system itself is not deleted, nor emptied with `*`, and what is under it is
judged as it would be at the top level, by the floor and by the rules — a rule matches the path
under the system, or the path as written. The floor holds at every nesting depth: under each
`logical-systems <name>` or `tenants <name>` the path goes into, a tenant inside a logical system
included, a protected tree named next is refused as it is at the top level. A system that stands
inside another system is held by the floor as one at the top level is, whatever the list holds:
`delete logical-systems LS1 tenants T1`, also with a trailing `*`, is refused as `absolute floor:
cannot delete the top-level tree «tenants T1» of «logical-systems LS1»`.
A bare `delete <tree>` rips
out something that makes the device unreachable or unmanageable. The floor compares **case-insensitively**: it is the one
rule meant to hold on its own, not because default-deny also happens to catch `System`. It also
takes a word that is a prefix of a protected name, in any case, as that name — at the top level,
for `logical-systems` and `tenants`, and for the tree under a logical system or tenant, at every
nesting depth — since the device may read the shorter word as the tree; of several names, the
first in the list's order. A word that is itself a name in `KNOWN_TOP_LEVEL_HIERARCHIES` is never
taken as a prefix:
`delete routing` is judged by the rules, not as `routing-options`. The rules that allow compare as
written.

The floor's top-level trees are the list given to `new`, and an empty list protects none of them.
One refusal does not come from the list: a change of the `Delete` class on a whole logical system
or tenant — `delete logical-systems <name>` or `delete tenants <name>`, also with a trailing `*` —
is refused as `absolute floor: cannot delete the top-level tree «logical-systems <name>»` (or
`tenants`) whatever the list holds, an empty one included. So is one on all of them at once, the
one-token path `logical-systems` or `tenants`, as `absolute floor: cannot delete the top-level
tree «logical-systems»` (or `tenants`). `with_default_floor` and `read_only`
use `DEFAULT_PROTECTED_ROOTS` — verified
against the Juniper hierarchies for MX/PTX/ACX/SRX:
`system` · `interfaces` · `chassis` · `vmhost` · `protocols` · `routing-options` ·
`routing-instances` · `security` · `groups` · `apply-groups` · `class-of-service` ·
`policy-options` · `firewall` · `snmp` · `services` · `forwarding-options` · `vlans` ·
`bridge-domains` · `access` · and `logical-systems` · `tenants` · `virtual-chassis` ·
`multi-chassis` · `fabric` · `dynamic-profiles` · `accounting-options`.

`KNOWN_TOP_LEVEL_HIERARCHIES` is **consulted by the policy for one thing only**: the floor never
takes one of its names as a prefix of another (above). Default-deny refuses an unknown top-level
token because no rule allows it. The list lets a consumer tell «a tree I did not grant»
apart from «a tree that does not exist», and it is the list to show when someone asks which
hierarchies exist, and to build filters from. `is_known_top_level(token)` looks a token up in it,
exactly. It is the union across classic Junos and Evo, and the real set varies per device and
release:
`system` · `interfaces` · `chassis` · `routing-options` · `routing-instances` · `protocols` ·
`policy-options` · `firewall` · `firewall-options` · `class-of-service` · `forwarding-options` ·
`snmp` · `accounting-options` · `access` · `groups` · `apply-groups` · `apply-groups-except` ·
`apply-flags` · `apply-path` · `security` · `event-options` · `dynamic-profiles` · `applications` ·
`services` · `logical-systems` · `tenants` · `bridge-domains` · `vlans` · `switch-options` · `poe` ·
`virtual-chassis` · `fabric` · `multi-chassis` · `vmhost` · `diameter` · `jsrc` · `unified-edge` ·
`smtp` · `provider` · `schedulers` · `security-intelligence` · `health-monitor` ·
`protection-group` · `routing`.

### Refusals

`check` returns the first `Violation`; its `reason` is one of:

- `keywords are lowercase, as the device reads them: «<word>» is not «logical-systems»` (or
  `tenants`) — when the path, the path under a logical system or a tenant, or the target of a
  `rename` or `copy`, begins with one of the two in another case; before the floor and the rules
- `absolute floor: cannot delete the top-level tree «<tree>»`, or `«<tree> *»` for the path with
  the literal `*` — for a nested system itself, `«logical-systems <name>»`
- `absolute floor: cannot delete the top-level tree «<tree>» of «logical-systems <name>»` (or
  `tenants`); deeper down, the «…» holds every nested system from the top, as in `«system» of
  «logical-systems LS1 tenants T1»`
- either of the two floor refusals above followed by `— «<word>» is taken as a prefix of «<tree>»,
  since the device may read the shorter word as the tree` when the floor took a word as a prefix;
  with a second such word, `…, and «<word>» as a prefix of «<tree>», …`. The floor refusal's own
  «…» then holds the words of the path as written, not the protected name: `delete sys` gives
  `absolute floor: cannot delete the top-level tree «sys» — «sys» is taken as a prefix of
  «system», since the device may read the shorter word as the tree`
- `default-deny: no rule allows this (op, path)` — followed by `— paths are case-sensitive:
  «<word>» is not «<literal>», which a rule allows` when a rule would allow the path in another
  case, unless the path or the rule holds what the redaction would hide; `<word>` is the path's
  word, `<literal>` the rule's. The hint approves nothing.
- `all-free: <access> does not allow <op>`
- `all-deny: nothing is permitted`
- `read-only: no change is permitted, whatever is granted`

`check_set_payload` returns the reason alone, and besides those above:

- `could not parse payload: <ParseError>`
- `` `wildcard delete` deletes what its pattern matches, and the policy cannot read a pattern — name
  each path to delete, or bind the deliberate ConfigPolicy::all_free(Rwd) (denied, fail-closed)``
- `` `replace` rewrites what its pattern matches, and the policy cannot read a pattern — it requires
  the deliberate ConfigPolicy::all_free(Rwd) (denied, fail-closed)``
- `a rename or a copy writes everything under its target «<path>», and no rule lets everything
  under it be set — a rule for the node alone is not enough (denied, fail-closed)`

A line with a pattern is judged as any line first, so the floor and the policy's own refusals
answer before these two.

In the session these arrive as `NetconfError::Policy`, as do `could not parse payload: <ParseError>`
and the refusals for a missing policy, for a policy that permits no change, for
`rollback(n > 0)` without `all_free(Rwd)`, for `Text`/`Xml` without `all_free(Rwd)` — `policy
enforcement is only implemented for Format::Set (got <format>); raw Text/Xml loads require the
deliberate ConfigPolicy::all_free(Rwd)` — and for a `rename` or `copy` whose target is there
already: `the target «<path>» of a rename or copy is there already in the candidate configuration
— a rename or a copy creates, it does not overwrite (denied, fail-closed)`, or `…, written by a
line before it — …`; and when the candidate holds a line the filter cannot read: `a line of the
candidate configuration cannot be read as a set line, so whether the target «<path>» of a rename
or copy is there already is not known (denied, fail-closed)`.
The session's own gate comes first, so `read-only: no change is permitted …`,
`all-free: Ro does not allow …` and the policy's `all-deny: nothing is permitted` are reached
only through `check`, `check_set_payload` and `check_command` directly; through a helper the
session's texts are what arrive: `no policy bound to the session …`, `all-deny: nothing is
permitted — the policy bound to this session denies every read, command and change`, `the policy
bound to this session permits no change …`.

### `all_free`

`all_free(access)` enforces **only the access level**, on any path — no scope rules and **no
floor**. For reading, every `all_free` level opens every tree, `Ro` included; for commands beyond
`show`, only `all_free(Rwd)` does: what the command does is then not checked, how it is written
still is (§4) — `all_free` is the access, not the format. `all_free(Ro)` runs no command beyond
`show` whatever is granted, as `read_only`; under `all_free(Rw)` one needs its `allow_command` grant. Nothing is
redacted under it but what the device wrote on stderr (§8). **It turns the filter off:** netconf
then runs without the feature it exists for. Every other policy holds the read gate and its floor
— for `new`, the caller's own list, which may be empty — and the redaction where `allow_secrets`
does not lift it (§7).
It exists for consumers that need "read/write/delete everything", and must be chosen deliberately.
Fail-closed parsing still applies.

### `read_only` and `all_deny`

`read_only()` is the ordinary policy's reading side and nothing else: `show` with its read-only
pipes, configuration reads with the sensitive trees behind `allow_read`, the device's secrets
redacted unless `allow_secrets` — and no command beyond `show` and no change, **whatever is
granted**: `allow_command`, `grant` and `allow` added to it have no effect.
`all_free_access()` is `None` for it.

`all_deny()` permits nothing — no read, no `show`, no command, no change — whatever is granted. It
is what a session without a bound policy has; bind it to say so out loud. It is a `const fn`, so a
`static` can hold it.

**The crate delivers the mechanism, not the policy.** Which modes exist is the consumer's
business — consumers compose theirs as `grant`/`allow` chains. *(The rules told in prose:
`docs/Filter.md`; examples: `docs/Usage.md`.)*

---

## 7. `redact` — the read filter

`ConfigPolicy` is the *write* side. This is the *read* side: what we fetch **from** the device
can carry the **device's** secrets. The session applies it to every reply, and to the device's
text in an error, the hello and what the device said over SSH — unless the policy has
`allow_secrets` or is `all_free` (what the device wrote on stderr is redacted whatever the policy,
§8) — and `all_deny` redacts even with `allow_secrets`; the functions here are the same filter,
for text the consumer holds itself.

```rust
pub const REDACTED: &str = "[SENSITIVE: hidden by netconf — allow_secrets() on the policy shows it]";

pub struct Redactor {} // #[derive(Debug, Clone, Default)] #[non_exhaustive]
impl Redactor {
 pub fn redact(&self, text: &str) -> String;
}

pub fn redact_secrets(text: &str) -> String; // Redactor::default() — the SNMP v2c community stays visible
pub fn contains_secrets(text: &str) -> bool; // would redact_secrets change it? Warn WITHOUT logging the content
```

`redact` preserves the **line structure exactly** — line count, indentation, line breaks,
CRLF — as long as no line is longer than it reads, no more elements are open at once than it
keeps track of and the filtered text stays within the most it gives out (below). A redacted diff
therefore still reads
as a diff. On ordinary text it is **idempotent**: a second
pass over its own output changes nothing. Each line is read until the rules find nothing more to
redact in it, and the secret elements a line leaves open are read on the line as it goes out. On
unusual input a second pass can hide more than the first.

**A line longer than 256 KiB**, 262144 bytes, is not read (0.8.0): the filter holds many times a
line in memory while it reads it. That line and everything after it in the text are replaced by
one marker, `[SENSITIVE: a line of N B is over the 262144 B netconf's filter reads in one line; it
and what follows are hidden — allow_secrets() on the policy shows them]`, where `N` is the length
of the line in bytes; a line is what stands between two line breaks (`\n`). Inside a secret
element left open, a PEM block whose body is redacted or a public key block in RFC 4716 form, the
marker is `REDACTED`, as for any line there, so a second pass leaves it. What stands before the
line goes out as it would without it. The filter carries what it reads from one line to the next
— the secret elements left open, the elements open, a PEM block — and cannot know what an unread line opened or closed, so hiding
only the line could hide less than the filter does; the rest of the text goes with it. This holds
wherever the filter runs, and `contains_secrets` is `true` for such a text. A session whose
policy filters refuses a reply that holds such a line (§2); the hello is not refused for one, and
`hello()` under such a policy hands it over with the marker in its place. A certificate written
on one line grows with the signature it carries: one with ML-DSA-65 is about 8 kB in base64, and
a chain of larger post-quantum certificates on one line can come near this bound. A line past it
is not read, so future certificates can become a problem here: the bound is this one number.

**More than 1024 elements open at once** are not kept track of (0.8.0): a line with the closing
tag of an element deep among them searches them, so with no bound the time could grow with the
square of the text. A `<name>` written as it is counts as one open element, also in text that is
not XML and inside quotes, until it is closed; one written with entities, `&lt;name&gt;`, does not
count. The count is taken at each tag, so a line that opens 1025 elements and closes them again
passes it. The line that takes the number past 1024, and everything after it in the text, are replaced
by one marker, `[SENSITIVE: more than 1024 elements are open at once, the most netconf's filter
keeps track of; this line and what follows are hidden — allow_secrets() on the policy shows
them]`; where that line begins inside a secret element left open, a PEM block whose body is
redacted or a public key block in RFC 4716 form, the marker is `REDACTED`, as for a line past the
length bound. What stands before the line goes out as it would without it, a second pass leaves
the marker, and `contains_secrets` is
`true` for such a text. This holds wherever the filter runs. A session whose policy filters
refuses a reply (§2) and a diff (§4, §5) the filter stopped in; the hello is not refused for it,
and `hello()` under such a policy hands it over with the marker in its place.

**The filter stops at 128 MiB of filtered text**, 134217728 bytes (0.8.0): inside a secret
element or block every line becomes a marker, so the filtered text can be many times the text
read. The line whose output would take the filtered text past that, and everything after it, are
replaced by one marker, `[SENSITIVE: the filtered text passed 134217728 B, the most netconf's
filter gives out; this line and what follows are hidden — allow_secrets() on the policy shows
them]`, or by `REDACTED` where that line begins inside something secret, as for the other two
bounds; a session whose policy filters refuses a reply (§2) and a diff (§4, §5) the filter stopped
in.


**How a line is read**. Each line is read with its XML entities as the characters they
stand for — the five predefined ones and character references, however many digits one has, with
an upper-case `X` and with a `+` before the digits too — so
`&#x24;9&#x24;` is a `$9$`, `&#x0000000024;` a `$`,
and `authentication-&#107;ey` a statement name, in an XML reply as in a diff; what is not redacted
goes out as it came in, entities and all. Whitespace and the ASCII control characters separate
tokens, which the names that are a secret wherever they stand are read from. The names that need
their context — `key`, `password`, `value`, `ascii-text` and `hexadecimal` — are read from words
split where the line has whitespace written as it is, and a second time from words split at every
whitespace or ASCII control character, written or from a character reference; both readings
redact: `authentication md5 1 key\u{7}hunter2` and `authentication md5 1 key&#32;hunter2` lose
`hunter2` as `authentication md5 1 key hunter2` does. Every rule reads the line as it stands, and what any of them finds is redacted. The statement rule reads markup only as XML
writes it — a tag whose `<`, `>`, `=` and quotes are in the line as written; a comment, a CDATA
section, a processing instruction, a tag that is not well formed and text that came from
`&lt;…&gt;` are text like any other to it. The element rule redacts in these cases too: it reads
a tag both as written and as the entities decode it, takes a tag that is not well formed too, and
reads inside a comment as anywhere else. The marker gets no treatment of its own: text that looks
like it is redacted like any other — a value beginning with it, and a `SECRET-DATA` line holding
it, too.

What is redacted:

- **By statement**. A statement from the list of those Junos keeps a secret in, by its exact name — the list, with
  where each is from, is in `docs/Filter.md`:
  `encrypted-password`, `plain-text-password-value`, `authentication-key`,
  `hello-authentication-key`, `authentication-password`, `privacy-key`, `privacy-password`,
  `simple-password`, `pre-shared-key`, `cak`, `secret`, `chap-secret`, `default-chap-secret`,
  `shared-secret`, `pap-password`, `local-password`, `default-pap-password`, `passphrase`,
  `challenge-password`, and the tokens `token`, `api-token`, `bearer-token`, `access-token`,
  `auth-token`, `authentication-token`, `refresh-token` and `oauth-token`;
  and in their context: `key` after `md5 N`, `authentication` or `encryption`; `ascii-text` and
  `hexadecimal` after `pre-shared-key` or `key`; `password` after `firewall-user`,
  `admin-search`, `authentication`, `proxy`, `client [<name>]`, `archive-sites <url>` or
  `url <url>`;
  `value` after `authentication-key N [type T]`. The context is the words before the name on the
  line, those of the text-format blocks it is in, or the `[edit …]` banner of a diff; in XML, the
  parent element. A word that merely holds one of these is none of them, and a word in a
  community's name place is a name, not a statement (see the communities bullet below).
  The **first** such statement on a line wins, and everything after it becomes `REDACTED` — the
  trailing `;` `{` `}` `]` `)` and a `## …` or `/* … */` annotation are kept, unless a `\"`
  stands before them on the line (the `\"` bullet below), and a list value
  keeps its own closing bracket: `secret [ "$9$a" "$9$b" ];` → `secret [SENSITIVE: …];`;
  the punctuation, the annotation and the whitespace between them are kept as they stood.
  Closing tags at the end of the value are kept too, where the statement has ended before them
  with a `;` or a `}` and every quote is closed: `secret "abc";</configuration-text>` →
  `secret [SENSITIVE: …];</configuration-text>`. A value that runs up to the tag, `secret abc</x>`,
  is redacted with it.
 An annotation is a word of its own, as Junos writes it; one glued to the value or
  inside a quoted value is part of the value, and past an annotation the line is read on.
 The whole line is scanned: `description`, `annotate`
  and `comment` do not end the scan, since they are also names in a path. A quoted
  free-text value is one token; it matches a statement only when the quoted word is itself one of
  these names. A name that says it alone is also read out of whatever is glued to it that cannot
  be part of a name — a control character, punctuation — and what follows the name is the value:
  `\u{7}secret x` and `x(secret y` are caught. No name is read out of the element's
  name in a tag as XML writes it; the element rule reads the tag. A name with a tag
  straight after it, `secret<x>`, is an element's text and has no value.
- **SNMP communities are not secrets.** They are useful information and not sensitive: whoever can
  read the configuration on the device can read them there too. No rule redacts one for being a
  secret, so `community`, and `community-name` in SNMPv3, are left as they are. A value the device
  writes as `$9$…`, or on a line marked `SECRET-DATA`, is still redacted, as every such value is. A
  BGP community under `policy-options` is a name, not a secret, and no rule redacts it for being
  one. Where `community` begins a statement, the word right after it on the same line is a name, not
  a statement, when the statement ends or opens its block there or goes on as a community's does
  (`members`, `invert-match`, `authorization`, `clients`, `client-list-name`, `view`,
  `routing-instance`, `logical-system`), and so is the name after `community add`, `set`, `delete`
  or `=`, or each name of a `[ … ]` list, when the statement ends right after it; a community named
  `secret` or `token` is then shown with what follows it, and anything else is read as before.
  **SNMPv3 keys and passwords are always redacted.**
- **Hash and obfuscation literals** anywhere — `$<tag>$…` for any tag of one to four letters or
  digits: `$9$`, `$8$`, `$6$`, `$5$`, `$1$`, `$0$`, `$2a$`, `$sha1$` and the rest — become
  `$<tag>$` followed by `REDACTED`; the tag stays, so the operator can see which form it was.

- **The password in a URL** anywhere — `scp://user:password@host/path`, an archive site — becomes
  `REDACTED`, also one that holds a `;`, a `,` or a `'` (0.8.0); the user, the host and the path
  stay, and the passwords it misses are under Known limits.
- **SSH key blobs** anywhere, by their base64 key-type prefix. The prefixes are those of public
  keys, so a public key under `system login user … authentication ssh-rsa` loses its blob; the
  statement name and the comment stay. A public key block in RFC 4716 form is hidden whole:
  every line between its `---- BEGIN SSH2 PUBLIC KEY ----` and `---- END SSH2 PUBLIC KEY ----`
  lines goes, header lines included, as a line of a key's PEM block does, and to the end of the
  text when it has no END line; the two marker lines stay.
- **PEM blocks**, on one line or across lines; the `BEGIN`/`END` markers stay. **The private key
  is the secret, and a certificate is not:** the body of a block labelled `CERTIFICATE`, `X509
  CERTIFICATE` or `TRUSTED CERTIFICATE` is left as it is, and the body of every other block is
  redacted — a private key, a public key on its own (it cannot be told from an SSH key in PEM
  form, and SSH public keys are redacted), and a label that is not known. Body text on a
  marker's own line goes too, any number of blocks may end and begin on one line, each read by
  its own label, and a BEGIN marker without its closing hyphens fails closed: only a plain label
  is kept, and the block is redacted whatever the label says. Where a line leaves a block is read
  on the line as the device wrote it, so a statement or a `SECRET-DATA` mark that takes the
  `BEGIN` marker with its value does not end the block. A line Junos marks `SECRET-DATA`, and the
  value of a secret statement, is redacted whatever it holds, a certificate included: when either
  has taken a certificate's `BEGIN` marker, the rest of that block is redacted with it. What
  stands outside a block on such a line is read by the other rules.
- **XML leaves** `<name …>value</name>` whose local name is a secret statement — under its
  parent, where the list says one — attributes and all, and a `/>` inside a quoted attribute value
  does not close the element (0.8.0); and a value on the lines after such an element is opened, until the closing tag
  that names the **same** local name — including any value already on
  the opening tag's own line, and with attributes on the opening tag
  (`<authentication-key junos:changed="changed">`, the value on the next line, or the tag itself
  cut by the line end). Several elements can be open at once, each until its own closing tag; one whose
  opening tag went with a statement's value on the same line is carried all the same, and on the
  line that closes them, what follows the closing tag is read like any line. The tags stay as they were, but for the closing tag of an element whose opening
  tag went with a value.
- **The `SECRET-DATA` net.** Unless a secret statement on it is written as a word of its own with
  a value after it, a line Junos itself marks `SECRET-DATA` is redacted anyway from its second
  word on — the third on a diff line whose `+`/`-`/`!` marker is a word of its own — whatever
  that word is, up to an annotation, which stays unless a `\"` stands before it (the next
  bullet): in set format, the path goes with the value. It
  fires on what the line holds, not on whether another rule changed it.
- **The rest of a line after a `\"`** (0.8.0): on a line that holds a `\` directly followed by a
  `"`, read with its entities as the characters they stand for (`\&#34;` too), everything from the
  first such `\` to the end of the line becomes `REDACTED`, whatever another rule keeps there
  (`;`, an annotation, a tag, a name); only the closing tags written at the end of the line stay.
  The lines after it are read as they would be without this.


**The SNMP v2c community stays readable.**

---

## 8. Error model — what the consumer tells apart programmatically

The error has three main branches — `Transport` (the connection: the network failed, or the options
for it were refused before anything was sent), `Protocol` and `Device` — and beside them the
outcomes that are variants of their own: a time limit that ran out (`Timeout`), a request the
session refused (`Policy`), the outcomes around a commit (`Drift`, `ChangedSinceConfirmed`,
`CommittedThenFailed`, `CommitUnanswered`), an operation that failed after some of its requests
went through or whose cleanup failed too (`WithReplies`, `CleanupFailed`), a failed close
(`CloseFailed`), and an error of the hello exchange with what the device wrote on stderr around it
(`WithStderr`).

```rust
pub enum NetconfError { // #[non_exhaustive]
 Transport(TransportError), // the connection: the network failed, or its options were refused before anything was sent
 Protocol { detail: String, received: Option<String> }, // we spoke wrongly; received = what the device sent
 Device(Box<DeviceError>), // Junos said no — boxed
 Timeout { op: &'static str, limit: Duration, during: String, partial: String, stderr: String }, // op: "ssh-connect" · "ssh-subsystem" · "rpc-recv" · "rpc-send" · "session-ttl"; limit = the time limit that ran out; during = what was going on, and through a session which request, empty when nothing said; partial = the incomplete message; stderr = what the device wrote on stderr, empty when nothing
 Policy(String), // the session refused the request and did not send it — the policy, or a rule that holds under every policy
 Drift { fresh: String }, // the diff changed between approval and commit; fresh = the fresh diff
 ChangedSinceConfirmed(Box<DeviceChanged>), // the device changed after a confirmed commit; the confirming commit, or a new confirmed commit, was withheld
 CommittedThenFailed { reply: String, error: Box<NetconfError> }, // the commit succeeded, then a later step failed; reply = the answer to the commit
 CommitUnanswered(Box<NetconfError>), // a commit got no readable answer; inner = what happened
 CleanupFailed { error: Box<NetconfError>, cleanup: Vec<(&'static str, NetconfError)> }, // steps "discard-changes", "unlock"; "close", "disconnect"
 WithReplies { replies: Vec<(&'static str, String)>, error: Box<NetconfError> }, // the answers to the lock, the load, the discard and the unlock that went through around a failure
 CloseFailed { error: Box<NetconfError>, end: Box<SessionEnd> }, // close() failed; end = what the session held
 WithStderr { stderr: String, error: Box<NetconfError> }, // the hello exchange failed with an error that has no place for stderr, and the device wrote there (0.8.0); stderr = what it wrote
}

pub enum TransportError { // #[non_exhaustive]
 Io(String),
 Negotiation { offered: Vec<String>, detail: String }, // what the peer actually offered
 HostKey { observed: Option<String>, detail: String }, // the key the device presented
 SubsystemUnavailable { stderr: String, ssh: Box<SshMessages> }, // the device did not open the netconf subsystem; ssh = what it said over SSH
 AuthRejected { username: String, remaining_methods: Vec<String>, partial_success: bool }, // the login was not let through
 Closed { detail: String, partial: String, ssh: Box<SshMessages> }, // the device ended the channel or the connection
 InvalidOptions(String), // the options cannot be used; refused before anything was sent
}

// DeviceChanged, ConfirmedCheck, SshMessages, ExitSignal and SshDisconnect are in netconf::error,
// not re-exported at the root.
pub struct DeviceChanged { // what withheld a confirming commit, or a new confirmed commit
 pub check: ConfirmedCheck,
 pub confirmed: String, // the recorded entry: name=value, joined with " · "
 pub now: String, // the device's last entry now, written the same way
 pub rollback: Option<u32>, // what the diff is taken against; None = the confirmed commit is no longer in the history
 pub diff: Option<String>, // None when rollback is, and when fetching it failed
 pub diff_error: Option<Box<NetconfError>>, // why the diff could not be fetched
}
pub enum ConfirmedCheck { LastCommit, Candidate, NewConfirmed } // NewConfirmed: a new confirmed commit withheld before it was sent (0.8.0)

pub struct SshMessages { // what the device said over SSH; Default = nothing
 pub stderr: Option<String>, // what the device wrote on the subsystem's stderr, not handed over before; redacted and printable
 pub banner: Option<String>, // RFC 4252 §5.4; several joined by a line break; at most 4096 bytes kept, then a cut note (§9)
 pub exit_status: Option<u32>, // RFC 4254 §6.10
 pub exit_signal: Option<ExitSignal>, // RFC 4254 §6.10
 pub disconnect: Option<SshDisconnect>, // RFC 4253 §11.1
}
pub struct ExitSignal { pub name: String, pub core_dumped: bool, pub message: String, pub language: String }
pub struct SshDisconnect { pub code: u32, pub description: String, pub language: String }

pub struct DeviceError { // the fields are Option — Junos omits some — and the lists empty when there is nothing
 pub error_type: Option<String>, pub tag: Option<String>, pub severity: Option<String>,
 pub path: Option<String>, pub message: Option<String>,
 pub app_tag: Option<String>, pub info: Option<String>, // info keeps the element names
 pub other: Vec<(String, String)>, // every other child of the <rpc-error>, by name; loose text as "#text"; a comment or PI as "#comment" or "#pi"; a field sent again, by name
 pub also: Vec<DeviceError>, // every other <rpc-error> of the reply, errors and warnings
 pub rest: Option<String>, // the reply with every <rpc-error> cut out, when that is more than <ok/>
}
impl DeviceError { pub fn explanation(&self) -> Option<&'static str>; }
```

**`error-tag` is translated for some tags**. The tags are standard — RFC 6241,
Appendix A, the reference for all of them. `explanation()` gives the meaning for `lock-denied`,
`in-use`, `access-denied`, `invalid-value`, `data-exists`, `data-missing`, `unknown-element`,
`bad-element` and `operation-not-supported`, and the error text reads
`<tag> — <meaning> (RFC 6241, Appendix A): <the device's message>`. The device's own words are
always kept; any other tag reads `<tag>: <message>`.

The point of separate variants is that the consumer can act correctly **without parsing text**.
`Negotiation` carries `offered` deliberately: against an old device "negotiation failed" is
useless, while "it offered these four algorithms" is immediately actionable.

`HostKey` carries `observed` for the same reason: the key the device actually presented is
known already in `check_server_key`, that is **before** the error is built. Without it the consumer
had to connect a second time to tell the operator what answered — and then the evidence was "what
answered when we asked again", not "what was presented in the handshake that broke". `None` means
`check_server_key` never saw a key: the key exchange did not get that far, or russh refused the key
or its signature first.

`SubsystemUnavailable` means the login went through — address, host key and credentials
are fine — and the device did not open the `netconf` subsystem: it answered the request with a
failure, or sent EOF or closed the channel before it answered, whatever it did to the connection
after. That is a device without NETCONF over SSH (on
Junos, `set system services netconf ssh`). A connection that ends before the answer, with no EOF
or close of the channel first, is not this: it is reported as the connection ending (§9) (0.8.0).
`stderr` is what the device wrote there first, trimmed, with
the device's secrets redacted (`redact_secrets`, whatever the policy) and made printable; usually empty.
Its `ssh.stderr` is `None`: the text is in `stderr`.

**What the device writes on the subsystem's stderr** is the explanation Junos gives when something
is wrong with the subsystem itself, and often the only text that says why. It is handed to whoever
it concerns, each piece once:

| When | Where the text is |
|---|---|
| the device refused the subsystem | `SubsystemUnavailable::stderr` |
| the device closed the channel or the connection, or a send found it gone | `Closed`, in `ssh.stderr` |
| a request ran out of time | `Timeout::stderr` |
| the hello exchange of `connect` or `establish` failed with an error that has no place for it — a hello that cannot be used (0.8.0) | `WithStderr::stderr`, around the error |
| the request went well | `NetconfSession::take_stderr()` |
| the session closes, also when the device ends it without answering `<close-session/>` (0.8.0) | `SessionEnd::ssh.stderr`, in `CloseFailed` too, or `ssh.stderr` of the `Closed` a failed close gives |
| `check_device` ran to its end | `DeviceCheck::stderr()`; when it stopped, the error of `stopped()` as above, and `DeviceCheck::stderr()` what that error has no place for: a hello it cannot use (0.8.0) |

What is not taken with `take_stderr` goes with the next error that carries it — a `Timeout`, a
transport error that finds the channel or the connection gone, or the `WithStderr` around an error
of the hello exchange that has no place for it (0.8.0) — or with the close; a `Device`, `Protocol`
or `Policy` error carries none. A line is handed
over when the device has ended it; one it has not ended waits for the end of the session — a
refusal, a closed connection, a hello that does not come or cannot be used (0.8.0), the close —
where nothing more can come. The text reaches no one in two cases: a session dropped without
`close()`; and a `check_device` whose own clock runs out while the transport is being closed, after
the device ended the session without answering `<close-session/>`.

It is free text from the device, and it is treated as sensitive:

- **redacted** with `redact_secrets`, whatever the policy — the transport has none — and redacted
  together with what the device wrote before it, so a private key written a line at a time is one;
- **made printable**, after the redaction;
- **never logged**: the `netconf_subsystem_stderr` event says that the device wrote, and how much;
- **capped**: 4096 bytes are kept in a session. What comes after is dropped unread, and the first
  text handed over after the cut ends in `[cut: the device wrote more than 4096 bytes on stderr in
  this session, and the rest was not kept]`, once; a line the device had not ended can come after
  it, at the end of the session. The line the cut falls in is replaced whole by `REDACTED`
  (0.8.0), since what makes a word on it a secret may be in what was dropped;
- **wiped** from memory when the transport is dropped.

**The redaction takes what it knows the shape of** (§7). A secret the device writes there in a form
the filter does not know passes, to the caller the text is handed to. Treat the text as you treat
the device's replies.

`AuthRejected` means the device did not let the login through with the password. It
carries what the device said: `remaining_methods`, the methods it accepts, in its order and by their
SSH names (russh keeps only the names it knows) — if it wants `publickey` or `keyboard-interactive`,
the password was never the problem; and `partial_success`, which means the device **accepted** the
password and requires further authentication. `username` is the one the login was attempted as.
A device that rejects the password naming no method, or only methods russh does not know, is
`AuthRejected` with an empty `remaining_methods`; russh ends the connection itself after such an
answer. A connection that ends during the login for any other reason is not `AuthRejected`:
russh then answers with the same empty failure, and `connect` tells the two apart by why russh's
session ended, and reports the connection ending (§9) (0.8.0).

`Timeout { op: "session-ttl", .. }` means the session's hard lifetime was reached —
routing, not a network failure: open a new session for the next task. **A timeout says what ran
out, and what was going on** (0.7.0). `limit` is the time limit that ran out: `Timeouts::total` for
`session-ttl`; `connect` for `ssh-connect` and `ssh-subsystem`, and for the two `rpc-recv` of
`check_device`, which runs under it; the per-read limit — `per_rpc`, or `per_commit` during a
commit — for `rpc-recv` and `rpc-send`. `during` is what the transport said was going on — `while
connecting` (the TCP connection, the handshake, the login, opening the channel), `while waiting for
the netconf subsystem`, `before the request was sent — nothing was sent`, `while the request was
being sent` or `while waiting for an answer`, and in `check_device` `while waiting for the device's
hello` or `while closing the session` — and empty when it said nothing. Through a session, a request
sent for a call that times out has ` — request <message-id> (<element>)` put after it, or `request
<message-id> (<element>)` alone when it is empty, the same number and name `unanswered()` gives;
the `<close-session/>` that `close()` sends is not named. The lifetime running out before request 4
was sent reads `timeout: session-ttl after 180s, before the request was sent — nothing was sent —
request 4 (<lock>)`. Error texts are English.

**The device's content is data, beside the words**. `Protocol::received`,
`Timeout::partial`, `Closed::partial`, `Drift::fresh`, `CommittedThenFailed::reply`,
`WithReplies::replies`, `DeviceError::rest`, the diff of `DeviceChanged` and the texts of
`SshMessages` hold what the device sent, as it sent it but for the chunk framing (below) — through
a session, filtered as §2 says
(`Timeout::stderr`, `WithStderr::stderr` and `SshMessages::stderr` are redacted and printable where
they stand, whatever the policy);
the entries of `DeviceChanged` and `DeviceError::other` are filtered as the device wrote them and
then made printable. In chunked framing, the `partial` of a message cut off, and
`Protocol::received` for a framing violation, a message past the cap among them, or for data no
request asked for, hold the content without the chunk framing (0.8.0). Whole messages in it are on lines of their own, and when none of
the content has come, the bytes stand as they came. The error's `Display` takes it along, made printable, so the text stands on its own:
`; the device sent: …`, `; the fresh diff: …` and `; the diff against rollback N: …`, with
`(empty)` for an empty one, and `; the incomplete message so far: …` when it is not empty.
`DeviceChanged::rollback` and `diff` are
`None` together when the confirmed commit is no longer in the device's commit history; `diff` is
`None` with `rollback` set when fetching it failed, and `diff_error` then holds the error.
`ConfirmedCheck` is `Copy + Eq`; `DeviceChanged` is not `Clone`, since it can hold an error;
`SshMessages`, `ExitSignal` and `SshDisconnect` are `Clone + Eq`, and `SshMessages` is `Default`.

`Closed` means the device ended the channel or the connection: before a message was
complete — `partial` is what had arrived of it — or with something said on the way out; from
`RusshTransport::close`, also that the device sent data after the session was over, which is then
in `partial` (§9). `ssh` is
what the device said over SSH, what it wrote on the subsystem's stderr included (`ssh.stderr`; it
was part of `detail` before 0.7.0); empty when it said nothing. `SubsystemUnavailable::ssh` is the same
for a subsystem the device would not open.

**`DeviceError`** is filled from the first `<rpc-error>` that is not `severity=warning` (a warning is
**not** fatal — R14 often emits commit warnings), and every other `<rpc-error>`
of the reply is in `also`. A self-closing `<rpc-error/>` is still an error. `info` is the text of `<error-info>` — Junos names the
statement it objected to in `<bad-element>` there — with the names of the elements in it
kept: each is `name: text`, nested names joined by `/`, an empty one `name:`, and the
parts joined with ` · `, so `<error-info><bad-element>unit</bad-element></error-info>` reads
`bad-element: unit` and a lock's `<session-id>7</session-id>` reads `session-id: 7`; a
`<bad-element>` or `<bad-attribute>` straight under `<rpc-error>` reads the same. Markup inside
any other field stays part of its text, and a field name nested inside an open field does not
start a new one. A field is closed by its own end tag only, so an element of the field's own name
nested in it does not end it (0.8.0):
 `bad <bad-element>unit</bad-element> here` reads as `bad unit here`.

**Nothing in an `<rpc-error>` is dropped**. A child that is none of the fields —
Junos's `<source-daemon>`, among others — is in `other` as its local name and its text, an empty
one with empty text, and text outside every element as `#text`, in the device's order; made
printable like the fields; a comment or processing instruction inside it is there as `#comment` or
`#pi`, and one outside the errors makes the rest of the reply worth carrying. **Nothing
is overwritten**: a field the device sends more than once
keeps the first in its place, and each later one goes into `other` by its name. An empty field — `<error-message/>` — is present and empty, `Some("")`,
where it read as absent; an empty `<bad-element/>` makes `info` `bad-element:`. **The rest of the reply goes with the first error** in `rest`:
the reply with every `<rpc-error>` cut out, as the device sent it, when what is left is more than
`<ok/>` — text, or an element with no child that is not `ok` or the root. A commit's
`<commit-results>` naming the routing engine is more; `<load-configuration-results><ok/>` around the
errors is not. `None` on the entries in `also`. Through a session, `other` and `rest` come with the
device's secrets redacted unless the policy lets them through, on the error and on every warning
`take_warnings` hands over. **Every field follows the policy too**: Junos echoes the
offending configuration line in `path`, `message` and `info`, and nothing makes it keep
`error-type`, `-tag`, `-severity` and `-app-tag` to fixed values; each comes with the device's
secrets redacted unless the policy lets them through — redacted as the device wrote it, then made
printable. `rpc::parse_rpc_reply`, with no policy bound, redacts every field,
`other` and `rest` with `redact_secrets`. Where the errors are redacted, the text that stood inside
an element the filter takes for a secret one — by its name, or by its name and the element it
stands in — is hidden as well, beside what the filter hides in the text (0.8.0). Every field is
made printable:
a control character, or U+2028/U+2029, is written out as an escape (`\n`, `\r`, `\t`,
`\u{XXXX}`), so the device's text stays on its line and shows what it holds.

`Display`:

| Type | Text |
|---|---|
| `NetconfError` | `transport: …` · `protocol: <detail>`, then `; the device sent: <received>` when it is `Some` · `device: <DeviceError>` · `timeout: <op> after <limit>`, with `<limit>` written as `Duration` writes itself (`180s`, `1.5s`, `500ms`), then `, <during>`, made printable, when it is not empty, then `; the incomplete message so far: <partial>` when it is not empty, then `; the device wrote on stderr: <stderr>` when it is not empty · `policy: …` · `drift: a fresh show\|compare deviates from the approved one; the fresh diff: <fresh>` · `changed since the confirmed commit: <DeviceChanged>` · `committed: the commit succeeded, then this failed: <error>`, then `; the device's answer to the commit: <reply>` · `commit unanswered: a commit was sent and no readable answer came back: <error>` · `<error>; the cleanup after it failed too: <step>: <error>; …` (`CleanupFailed`, 0.5.7) · `<error>`, then `; the device's answer to <step>: <reply>` for each in `replies` (`WithReplies`, 0.5.13) · `close: <error>`, then `; the session held this <severity>: <DeviceError>` for each warning, `<severity>` being `warning` when the entry has none, then what the device said over SSH as for `Closed` (`CloseFailed`, 0.5.13) · `<error>`, then `; the device wrote on stderr: <stderr>` when it is not empty (`WithStderr`, 0.8.0) |
| `DeviceChanged` | `the device's last commit is no longer the confirmed one — it was «<confirmed>», it is «<now>»; the confirming commit is withheld, and the device rolls the confirmed commit back by itself when its timeout runs out`, or `the candidate holds <n> line(s) of changes that are not the confirmed commit's; …`, or (`NewConfirmed`, 0.8.0) `the device's last commit is no longer the confirmed one — it was «<confirmed>», it is «<now>»: someone else has committed on the device, or it has rolled the confirmed commit back. The new confirmed commit is withheld and nothing was sent; the device is in use — wait a little, read its state, and try again on a new session`; then `; the diff against rollback <N>: <diff>`, `; the diff against rollback <N> could not be fetched: <error>`, or `; the confirmed commit is no longer in the device's commit history, so there is no rollback to compare with` |
| `DeviceError` | `<tag>: <message> [path: <path>]` (`unknown` / `(no message)` when absent); for a translated tag `<tag> — <meaning> (RFC 6241, Appendix A): <message> …`; then ` [info: <info>]`, ` [app-tag: <app_tag>]` and ` [type: <error_type>]` for each that is present, and ` [<name>: <text>]` for each entry in `other`; then `; also <severity>: <DeviceError>` for each entry in `also`, `<severity>` being `error` when the entry has none; then `; the reply besides its errors: <rest>` when `rest` is present |
| `TransportError` | `io: …` · `invalid options: …` · `negotiation (<detail>); peer offered: <a, b>` · `host key: <detail>; device presented: <fingerprint>`, or without the second part when `observed` is `None` · ``the device did not offer the NETCONF subsystem — NETCONF over SSH is not enabled on the device (Junos: `set system services netconf ssh`)``, then `; the device said: <stderr>` when `stderr` is not empty · `SSH password authentication rejected by the device — <methods>`, or `the device ACCEPTED the password but requires further authentication — <methods>` under `partial_success`, where `<methods>` is `the device says it accepts: <a, b>` or `the device named no other method` · `closed: <detail>`, then the incomplete message as for `Timeout`. `SubsystemUnavailable` and `Closed` then add what the device said over SSH, each part present: `; the device wrote on stderr: <stderr>`, `; the subsystem's exit status: <n>`, `; the subsystem's exit signal: <name>[, core dumped][, the device said: <message>]`, `; the device disconnected, reason code <n>[, and said: <description>]`, `; the device's login banner: <banner>` |

## Logging — the tracing facade

The crate emits structured events via `tracing` and never decides where they end up — the
consumer attaches a subscriber (without one, the facade is near-free). The events are part of
the contract:

| Event | Level | When |
|---|---|---|
| `ssh_connect_refused` / `ssh_host_key_probe_refused` | warn | `connect` / `observe_host_key` refused before connecting: `reason`, the refusal text, with host and port — and username for `connect` — unless the host, the username or the port is what was refused. No start event precedes it |
| `ssh_connect` / `ssh_connect_failed` | info/warn | `ssh_connect`: the attempt (host, port, username, `ssh_policy`, `host_key = "pinned"`), warn the first time per device under a legacy policy — `LegacyJunos`, or a `Custom` that holds a name `is_legacy` knows. `ssh_connect_failed` (host, port, `ssh_policy`, `error`): the connect failed in any way but a rejected login — the TCP connection or the SSH handshake failed, a wait while connecting ran out, or the login, the channel or the subsystem failed otherwise, the device's refusal of the subsystem included (0.8.0). Where the TCP connection or the handshake failed, `error` is the error's text; for a timeout and for a failure after the handshake it is the error's own explanation without anything the device wrote: what timed out and its limit, or what happened to the connection or the subsystem (0.8.0). Every `ssh_connect` is followed by exactly one of `ssh_connect_failed`, `ssh_auth_failed` and `ssh_session_established` (0.8.0) |
| `ssh_auth_failed` | warn | authentication rejected (the methods the device named, `partial_success`); not for a connection that ended during the login (0.8.0) |
| `ssh_session_established` / `ssh_session_closed` | info | session lifecycle; established only once the device has opened the subsystem |
| `ssh_session_failed` | warn | russh ended an established connection on an error — `error` is russh's text, redacted |
| `ssh_host_key_verified` / `ssh_host_key_mismatch` | debug/warn | pinned key matched / mismatch (rejected). A host certificate, and a key that does not match the negotiated algorithm, are refused by russh before this and give `ssh_connect_failed` only (0.8.0) |
| `ssh_host_key_enrollment` / `ssh_host_key_observed` | info | no pin — fingerprint observed |
| `ssh_host_key_probe` / `ssh_host_key_probe_failed` | info/warn | the `observe_host_key` run; `ssh_host_key_probe` only for a probe that goes on the wire |
| `netconf_subsystem_stderr` | warn | the netconf subsystem wrote to stderr: `ext`, the SSH extended data type (1 is stderr), `bytes`, how much, and `cut`, whether the cap was reached. Not the text. Of the empty messages, only the first is logged, with `bytes = 0`, once per transport (0.8.0) |
| `ssh_empty_data` | warn | the device sent an empty SSH data message: skipped, and not read as a close; once per transport |
| `secrets_in_diff` | warn | the compare diff `prepare_change` fetched carries device secrets (only a fingerprint is logged); `compare()` on its own emits nothing |

**The rules:** no event carries passwords, keys or unredacted config/diff content —
`secrets_in_diff` logs only a fingerprint, and fires only under a policy that lets secrets through.
 What the device writes on the subsystem's stderr is not logged: `netconf_subsystem_stderr` says
that it wrote, and how much, and the text goes to the caller it concerns (§8). Once the 4096 bytes
the transport keeps are full, the event is logged a last time with `cut = true`, and no more; an
empty message keeps nothing, and only the first is logged (0.8.0). A legacy SSH policy is warned once per device; after
that its `ssh_connect` event still carries `legacy = true`, and `ssh_connect_failed` and
`ssh_session_established` name the policy in `ssh_policy`. The tag follows the policy, not the
negotiated algorithm; for `custom`, it follows the names the policy holds. Error messages can be logged as they are: the device's text in them is
made printable where it is taken in — stderr, the fields of an `rpc-error`, a `message-id`, an
entity's name, the algorithm names a device announces (`Negotiation.offered`) and the
tag names quick-xml quotes in a parse error. A `message-id` and what the parser quotes
of the document — an end tag, an entity's name — are filtered as the reply is before they are
made printable: in a session under its policy, in the `rpc` parsing functions with
`redact_secrets`. The device's content an error carries is
made printable in its text as well; under a policy that lets secrets through it holds
them, as the reply would, and `redact_secrets` is the filter for such a log line. russh's text is
redacted where the transport takes it in, in the errors and in the events. The
`ssh_connect` event is logged
after the refusals for a missing or wrongly formed pin, for a `Custom` policy that breaks its rules and for `Timeouts` outside their frames, so a
refused connect does not spend the device's one legacy warning.

---

## 9. `russh_transport` — real SSH *(feature `russh-transport`)*

```rust
pub struct RusshTransport;
impl RusshTransport { pub fn observed_host_key(&self) -> Option<String>; }

pub async fn observe_host_key(host: &str, port: u16, ssh_policy: &SshPolicy, timeouts: &Timeouts)
 -> Result<String, NetconfError>;

pub async fn check_device(opts: &ConnectOptions) -> Result<DeviceCheck, NetconfError>; // a connection, step by step; Err only for what connect refuses before connecting
pub struct DeviceCheck; // what check_device found; Display writes all of it
impl DeviceCheck {
 pub fn verdict(&self) -> Verdict; // one word
 pub fn summary(&self) -> String; // one line
 pub fn elapsed(&self) -> Duration; // the time the whole check took
 pub fn limit(&self) -> Duration; // the time it was given: Timeouts::connect
 pub fn steps(&self) -> &[(CheckStep, Duration)]; // the steps that answered, in order, with their time
 pub fn stopped(&self) -> Option<(CheckStep, &NetconfError)>; // the step that did not, and why
 pub fn fingerprint(&self) -> Option<&str>; // the host key the device presented
 pub fn capabilities(&self) -> &[String]; // of its hello
 pub fn session_id(&self) -> Option<u64>; // of its hello
 pub fn banner(&self) -> Option<&str>; // shown before the login, redacted
 pub fn stderr(&self) -> Option<&str>; // what the device wrote on the subsystem's stderr and the error of stopped() does not carry (§8)
}
pub enum CheckStep { Tcp, Ssh, Login, Netconf, Hello, Request } // #[non_exhaustive]
pub enum Verdict { Ok, Slow, VerySlow, Dead, NoContact } // #[non_exhaustive]
```

NETCONF runs as the **`netconf` subsystem** on the SSH session (RFC 6242); `port` is SSH's own.
`connect` returns only once the device has **answered** the subsystem request with a yes, or sent
data, which only a running subsystem does.
russh 0.66 returns from the request as soon as it is queued, so the transport reads the answer
itself, under `Timeouts::connect` and the session deadline (`Timeout { op: "ssh-subsystem" }`).

**The fingerprint format** is `SHA256:<base64 without padding>` — the form the `ssh` client shows.
A pinned key is compared by exact byte equality, with no normalisation. A pinned key of another
form is refused before connecting.
No host certificate algorithm (`*-cert-v01@openssh.com`) is offered under any policy, and a device
that presents a host certificate all the same is refused, pinned or not, by `connect` and by
`observe_host_key`, even when the key it carries is the pinned one: russh refuses it during the
key exchange, before netconf sees the key, so there is no `observed` (0.8.0).

The transport enforces the session TTL (§1): the frame is validated before anything connects, the
deadline is set at connection start, and `send`/`recv` refuse after the deadline. Each single
`send`/`recv` waits under `per_rpc`, or under `per_commit` while the session has a commit in flight.
The limit is one clock for the whole call: what the device sends that is no data — stderr, an exit
status — does not start it again, in `recv` or in the wait `close` does.
 Before anything
connects, `connect` refuses — as `Transport(InvalidOptions)` — a missing `host_key`, a `host_key`
that is not a fingerprint, with
`the pinned host key is not a fingerprint — it is SHA256: followed by 43 base64 characters, the form observe_host_key() returns. Refused before anything is sent.`,
a `SshPolicy::Custom` that breaks its rules (§1), `Timeouts` outside their frames, an empty host or username or one holding a
control character — a host may not hold whitespace either — and port 0, with `port is 0 — refused
before anything is sent`; `observe_host_key` checks the host and the port the
same way. Authentication therefore always has a pinned key; observation has
its own path. The password is taken out of the `SecretString` right before authentication, into a
copy that is zeroed on drop; russh makes its own copy internally, which is outside this crate's
control.

What a failure becomes (classified by russh's error types, not its message text):

| | Error |
|---|---|
| the key is not the pinned one, the device presented a host certificate, the key or the signature does not match the negotiated algorithm, or the signature does not hold | `HostKey { observed }`; `observed` is `None` in all but the first, where russh refuses before netconf sees the key |
| no common algorithm | `Negotiation { offered }` — what the device announced |
| key exchange failed otherwise | `Negotiation { offered: [] }` |
| the password was not accepted — also when the device named no method, or only methods russh does not know, and russh then ended the connection (0.8.0) | `AuthRejected { username, remaining_methods, partial_success }`, `remaining_methods` empty in the second case |
| the connection ended during the login for another reason — a reset, a disconnect message from the device, russh ending it on another error — once russh had taken the login request, or before the device answered the subsystem request with no EOF or close of the channel first (0.8.0) | `Closed { detail: "the SSH connection failed: <russh's text>", ssh, .. }` when russh ended it on an error; otherwise `Closed { ssh, .. }` with `detail` `the SSH connection ended during the login` or `the SSH connection ended while waiting for the netconf subsystem`, or `Io` with that text when the device said nothing. `ssh` carries what the device said — its disconnect message, and at the subsystem what it wrote on stderr. It is logged as `ssh_connect_failed`, without what the device said (0.8.0). A connection that ended before russh could take the login request is a login that failed, below: russh's own text, in `Closed` when the device had said something and in `Io` when it had not |
| the device refused the `netconf` subsystem, or sent EOF or closed the channel before answering, whatever it did to the connection after | `SubsystemUnavailable { stderr, ssh }` |
| the device closed the subsystem after writing to stderr, or after saying something over SSH | `Closed { detail, ssh, .. }`, `ssh.stderr` carrying the stderr text, redacted |
| the device closed the subsystem and said nothing | an empty read; the session makes it `Closed` *(§2)* |
| russh ended the connection on an error — a line that broke, a key re-exchange that failed | `Closed { detail: "the SSH connection failed: <russh's text>", ssh, .. }`, from the read or the send that found it gone |
| the login, the channel, the subsystem request or a send failed, after the device said something over SSH | `Closed { detail, ssh, .. }`, `detail` carrying russh's text |
| anything else | `Io` with russh's text |

russh's text — in `Io`, in the `detail` of `HostKey`, `Negotiation` and of a `Closed` a failure
becomes — goes through the filter where the transport takes it in, and so does the
`ssh_connect_failed` and `ssh_host_key_probe_failed` event built from it: the transport
has no policy to let anything through, and while connecting none is bound, so it is redacted.

**What the device says over SSH goes with the error a closed channel or connection brings**,
 in `ssh` (§8). The transport keeps the device's login banner (`SSH_MSG_USERAUTH_BANNER`,
several joined by a line break) and its disconnect message (`SSH_MSG_DISCONNECT`: reason code,
description, language), which russh hands to the client handler and its default dropped, and the
subsystem's `exit-status` and `exit-signal` from the channel. Of the banner, at most 4096 bytes
are kept, the cap on stderr, the line breaks between banners counted (0.8.0): what comes after is
dropped, and the text then ends, after a space, in `[cut: the login banner came to more than 4096
bytes, counting the line breaks between banners, and the rest was not kept]`. Where the banner is
redacted, the line the cut falls in is replaced whole by `REDACTED`, before the note (0.8.0), since
what makes a word on it a secret may be in what was dropped. After the
device's EOF, `recv` reads on as before it: data that comes all the same is handed on, the exit
status and signal are kept, and the close — or a wait that runs out after the EOF — ends in the
close outcome. What arrives after `recv`
or `send` has returned comes with the next error, not the one before it; russh hands the
disconnect message to the handler as the connection ends, so it is there when the device sent it
before the channel closed. A key the device presented is recorded and read through a poisoned lock.


**`close`** sends EOF on the channel, reads what the device sends until it closes the
channel — the subsystem's exit status or signal come as it ends — and disconnects, and returns
what the device said over SSH; the EOF, the wait and the disconnect run on one clock, bounded by
`per_rpc` and the session's deadline as a read is, and a device that keeps the channel open past
it is disconnected all the same. russh puts the EOF and the disconnect on a queue its own task
takes them from, and that task takes nothing while it waits to write to a device that does not
read: what the queue has not taken when the clock runs out is given up, as the wait is, and
`close` returns as it does when the wait runs out (0.8.0). Once the clock has run out, they still
go when the queue takes them at once.
Data the device sends after the session is over is no answer to anything and comes back as
`Closed { detail: "the device sent data after the session was closed", partial, ssh }`. At most
`DEFAULT_MAX_MESSAGE` bytes of it are kept; when more came, `detail` says how much came and how
much is kept: `…: <n> B, more than is kept — the first <m> B are here, and the rest was dropped`. russh fails
the EOF and the disconnect with `SendError` only when the SSH connection has already ended — after
`<close-session/>` the device may end it first — and that is the close having happened, not a
failure; any other failure is returned, carrying what the device said (`"disconnect"` in
`CleanupFailed` when it follows data after the close).

**`check_device` is the tool for after a timeout.** A request that timed out says the device has
a problem, and not which. `connect` does not say it either: the TCP connection, the handshake, the
login and the channel share `Timeouts::connect` and the name `ssh-connect`. `check_device` takes
the steps of a connection one by one and reports on each. The crate never runs it by itself and
decides nothing from it.

| `CheckStep` | What it is | `Display` |
|---|---|---|
| `Tcp` | the TCP connection: the device is reachable | `the TCP connection` |
| `Ssh` | the SSH handshake and the host key check: it is the pinned device | `the SSH handshake and host key` |
| `Login` | the password login | `the login` |
| `Netconf` | the channel and the `netconf` subsystem | `the NETCONF subsystem` |
| `Hello` | the hello exchange: the NETCONF service answers | `the hello` |
| `Request` | one request and its reply: `<close-session/>`, answered without an error or ended by the device without a word | `the request` |

- **What it costs the device:** one connection, one login and one NETCONF session, opened and
  closed. No configuration is read, no command is run, and no policy is needed. `observe_host_key`
  is lighter still: it stops before the login.
- **One clock:** the whole check runs within `Timeouts::connect`, counted from its start, and
  never past `total`. A step that runs out of it is the step the check stopped at: up to
  `Netconf` with the `Timeout` `connect` would have returned; at `Hello` and `Request` with a
  `Timeout` the check builds itself, `rpc-recv` with `Timeouts::connect` as its `limit` (§8). A
  `Timeout` the session returns there first is the step's error as it came.
- **Always a report:** once the connection is started, the result is `Ok(DeviceCheck)`, whether
  every step answered or one stopped. `Err` is only what `connect` refuses before anything is
  connected, as `Transport(InvalidOptions)` — a missing `host_key` or one that is not a
  fingerprint, a `SshPolicy::Custom` that breaks its rules, `Timeouts` outside their frames, a
  host or username that cannot be right, port 0. Then nothing was checked.
- **Nothing is left behind:** the connection is ended when the check is over, however it ended.
- **What it holds:** `steps()` are the steps that answered, each with the time it took;
  `stopped()` is the step that did not, with the error — the device's own words in it, redacted,
  since no policy is bound. `fingerprint()` is there once the handshake has shown the key, also
  when the check stopped on it; `capabilities()` and `session_id()` once the hello has come;
  `banner()` when the check ran to its end, and `stderr()` then, when the device wrote on the
  subsystem's stderr; when the check stopped, that text is in the error where the error carries
  it (§8), and in `stderr()` where it does not: at a hello the check cannot use, the line the
  device had not ended included (0.8.0). A `Timeout` the check builds itself at `Hello` or
  `Request`, or one the session returns at `Hello` (0.8.0), carries it in `stderr`, a line the
  device has not ended included, since the check ends there (0.7.0).

The report is always whole, and is read at three levels:

| Level | How | What |
|---|---|---|
| One word | `verdict()` | `Verdict`, below |
| One line | `summary()` | `<verdict> — every step answered, in <elapsed> of <limit>`, or `<verdict> — stopped at <step> after <elapsed> of <limit>: <error>`; times as seconds with three decimals, `1.204s` |
| Everything | `Display`, or the accessors | the summary, then one line for each step that answered (`<step>: <time>`), the step that stopped (`<step>: stopped after <time>`), and `host key`, `session id`, `capabilities`, `banner` and `stderr` when they are there |

| `Verdict` | When | `Display` |
|---|---|---|
| `Ok` | every step answered, in less than a tenth of `limit()` | `ok` |
| `Slow` | every step answered, in less than half of it | `a bit slow` |
| `VerySlow` | every step answered, in half of it or more | `very slow` |
| `Dead` | the TCP connection came up, and a later step did not answer or was refused — the summary says which, and why | `dead` |
| `NoContact` | no TCP connection | `no contact` |

The bounds follow the limit the check was given, not fixed seconds: with `connect` at 30 seconds,
`Ok` is under 3 and `Slow` under 15. A wrong password is `Dead` too — the device did not let the
check through — and `stopped()` holds the `AuthRejected` that says so.

**`observe_host_key` solves a real ordering trap.** A consumer must not send a password
to a device it has not verified — but cannot verify the device without having seen its host key.
SSH solves this itself: **the host key is presented during key exchange, before
authentication.** The function runs KEX, reads the fingerprint and disconnects. **It takes no
credential parameter at all** — that a password cannot leak from here is a property of the
signature, not a rule anyone must remember. It runs under `timeouts` as `connect` does:
 they are validated the same way, and the TCP connection and key exchange end within
`connect`, counted from the start, and never past `total`. Running out is `Timeout { op: "ssh-connect" }`,
or `Timeout { op: "session-ttl" }` when `total` is what ran out. Before anything connects it
refuses, as `Transport(InvalidOptions)`, what `connect` refuses of what it uses: a
`SshPolicy::Custom` that breaks its rules and `Timeouts` outside their frames. A host key of a type
the policy does not allow is refused here too.

It **pins nothing**. The transition observed → approved belongs to the consumer and requires a
human.

---

## 10. Low level and test tools

### `netconf::rpc` — message building and parsing

```rust
pub const BASE_1_0: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
pub const BASE_1_1: &str = "urn:ietf:params:xml:ns:netconf:base:1.1";
pub fn client_hello(offer_1_1: bool) -> String;
pub fn wrap_rpc(message_id: u64, inner: &str) -> String;
pub fn parse_hello_capabilities(xml: &str) -> Result<Vec<String>, NetconfError>; // the document must be a <hello>, and the capabilities those of its <capabilities>; a hello whose elements and capabilities hold more than 1 MiB is Protocol (§2); a Protocol error carries the document in received, redacted, and what it quotes of it redacted
pub fn parse_rpc_reply(xml: &str) -> Result<Vec<DeviceError>, NetconfError>; // the checks in §2 but the message-id, UTF-8 and the three bounds of the secret filter (a line, the open elements, the filtered text), which are the session's; a Protocol error carrying the reply; Ok = the warnings; the device's text in an error, and what a Protocol error quotes and carries of the reply, redacted with redact_secrets; in an error the text inside a secret element is hidden as well (0.8.0)
pub fn reply_message_id(xml: &str) -> Option<u64>; // digits, no leading zero, any u64 — the session itself compares the text, never this number
pub fn hello_session_id(xml: &str) -> Option<u64>; // read as RFC 6241's unsignedInt — digits, no leading zero, at most 4294967295
pub fn extract_compare_diff(xml: &str) -> Result<String, NetconfError>; // no <configuration-output> = Protocol; a Protocol error carries the reply in received, redacted, and what it quotes of it redacted
```

The parser is **lenient on purpose**: it matches on local element names and ignores prefixes and
namespaces, so both Junos' classic non-RFC replies and `rfc-compliant` mode parse. It never
panics on malformed input.

### `netconf::mock` — hardware-free protocol tests

```rust
pub type SentLog = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;
pub struct MockTransport;
impl MockTransport {
 pub fn new(chunks: Vec<Vec<u8>>) -> Self;
 pub fn recording(chunks: Vec<Vec<u8>>) -> (Self, SentLog);
}
```

By splitting a reply into many small pieces you can verify that `Decoder` tolerates arbitrary
TCP boundaries. `recording()` gives a shared handle that can be inspected **after** the
transport has been moved into a session. `MockTransport::connect` connects to nothing and yields an
empty mock — use `new` with `NetconfSession::establish`. `recv` hands out the pieces in order, and
an empty `Bytes` — the peer closed — once they run out; `send` appends to the log and never fails.
Its `close` returns an empty `SshMessages`. The mock keeps no clock.

§10 is public surface like the rest: a change to it moves the floor.

---

## Known limits

- `SshPolicy::Custom` chooses among the names `Modern` and `LegacyJunos` offer; it cannot add
  another.
- `platform_hint`/`Platform` is reserved and not read.
- There is no keepalive.
- Policy enforcement reads set payloads only: a `Text` or `Xml` load — and `prepare_change` with
  either — requires `all_free(Rwd)`.
- russh 0.66 has no `hmac-md5`: a device that offers only that cannot be reached through
  `RusshTransport`.
- What a device writes on the subsystem's stderr is free text, and the redaction takes what it
  knows the shape of (§7). A secret written there in a form the filter does not know reaches the
  caller the text is handed to (§8). The text is kept out of the log, capped at 4096 bytes a
  session and wiped from memory for that reason.
- A name of your own that is one of the statement names of §7 that are a secret wherever they
  stand (`secret`, `token`, …) is not supported, a community's name excepted: in set format and
  in text on one line it is read as that statement, and what follows it on the line is redacted.
- A secret XML element is read as a leaf. One that holds another element on the same line —
  `<authentication-key><x>a</x>b</authentication-key>` — is redacted up to the first closing tag on
  the line, and the text after it is not.
- In a device's error, a comment or a processing instruction inside a secret element —
  `<authentication-key><!-- … --></authentication-key>` — is kept in `other` as `#comment` or `#pi`
  and redacted as text: the element it stands in does not hide it there, as it does in a reply.
- A password in a URL is not redacted when it holds an `@` together with a `;`, a `,` or a `'`, or
  a character that cannot stand unencoded in that part of a URL: a space, an ASCII control
  character, `/`, `?`, `#`, `"`, `<`, `>`, `{` or `}`.
- A secret statement whose value runs straight into closing tags, with no `;` or `}` before them —
  `<x>secret "abc"</x>` — is redacted together with those tags, so a reply that holds one can come
  out as XML that is not well formed.

