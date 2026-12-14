# netconf — a narrow NETCONF client for Junos

[![docs.rs](https://docs.rs/netconf/badge.svg)](https://docs.rs/netconf)

> **This repository is a mirror.** Development happens elsewhere and is pushed here;
> every sync overwrites what is here, so a pull request cannot be merged and a commit
> made here is lost. Issues are read — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
> form a change has to arrive in, and [SECURITY.md](SECURITY.md) for vulnerabilities.

An asynchronous NETCONF client (RFC 6241/6242) built for one job: letting a program
change network equipment **without being trusted to do it responsibly.**

- **Type:** Rust library
- **License:** MIT or Apache-2.0, at your choice
- **Transport:** pluggable. A mock transport is built in; real SSH lives behind the
  `russh-transport` feature
- **Secrets:** the device password is taken *only* as a `krypto` secret type. The SSH layer
  needs it as text for the login: one transient copy is made there and wiped after use, and
  the SSH library holds its own while it logs in
- **Safety:** `#![forbid(unsafe_code)]`

## Status

**Pre-release — beta.** netconf is not yet in a release state. It is in beta testing, and not
ready for uncritical use in production.

## Why this crate exists

We had to talk to the network, and for that we needed a gateway — something we actually
trusted to stand between software and live equipment.

The obvious approach is to let the application that has the intent also hold the
connection. That is exactly what we did not want. An application grows, gets new
callers, gets a bug, gets an operator in a hurry. Whatever is wrong up there ends up
pointed at the network, and the network does not get a second chance.

So the connection was pulled out into a small, generic module that does nothing but
speak the protocol — and that carries a set of filters for what is allowed to pass.

**The filter is not configuration. It is the product.** A consumer of this crate is
expected to hardcode the policy it wants, in its own source, and hand it to the session.
From then on the session enforces the policy it holds: no read, command or change made
through the crate's functions — not through a bug, not through a caller it did not
anticipate, not through input that got further than it should have — reaches the
equipment unless that policy allows it. The protection sits *below* the thing that might
be wrong.

Two things stand outside this, and both are choices the consumer makes on purpose, in its
own source. Binding another policy replaces the one the session holds, at any time: the
session enforces the policy it was last given, whatever that is. And one call goes
without a policy, by name: `session.rpc(xml)` sends a request the caller wrote itself.
netconf cannot read what such a request does, so no policy is asked. It checks that the
text is one request, and it redacts the reply as it does any other. Use it for what the
crate has no function for, and keep input you do not control away from it.

That is the whole idea. Everything else here exists to make it hold.

## How the protection is shaped

- **Default-deny.** A session without a policy permits nothing — no read, no `show`,
  no command, no write. Not a warning, not a default-permit with a log line — it
  refuses, as `ConfigPolicy::all_deny()` does. The consumer defines the policy it uses.
  The raw `session.rpc` is the one call outside the policy, as said above.
- **An absolute floor.** Some things cannot be permitted at all, no matter what rules a
  consumer writes: under the ordinary policy, rules add to what default-deny allows,
  and none of them reaches past the floor. Two choices set the floor aside, and both are
  made out loud, in the consumer's own source: `ConfigPolicy::new` takes a floor of the
  consumer's own, and `all_free` turns the filter off. Under a floor of its own the rest
  of the filter holds as before.
- **Fail-closed parsing.** If a request cannot be understood well enough to judge it,
  it is refused. An unparsed request is never an allowed request.
- **Reads are gated too.** Configuration is not only dangerous to write. Sensitive
  subtrees are gated, and what does come back has the device's secrets redacted before
  it reaches the consumer, unless the policy says otherwise.
- **Commits can be compared first.** `prepare_change` and `confirm_commit` are a
  compare-then-commit sequence with a drift check, so a change is not applied on top of a
  device that moved underneath it; a bare `commit` compares nothing.
- **The host key is verified**, with a credential-free path for first enrollment so that
  learning a device's identity does not require handing over a password first.

## Getting started

```toml
[dependencies]
netconf = "0.8"
```

Real SSH against a device is behind a feature. Without it the crate builds without russh or
tokio, which is what the offline tests use:

```toml
[dependencies]
netconf = { version = "0.8", features = ["russh-transport"] }
krypto  = "=0.10.0" # for the password
```

Connect over SSH with a pinned host key, bind a policy, read, and close:

```rust
use netconf::russh_transport::RusshTransport;
use netconf::{Auth, ConfigPolicy, ConnectOptions, NetconfSession, SshPolicy, Timeouts};

let opts = ConnectOptions {
    host: "pe1.example.net".into(),
    port: 830,
    username: "netops".into(),
    auth: Auth::Password(krypto::SecretString::from_string(password)?),
    ssh_policy: SshPolicy::Modern,
    timeouts: Timeouts::default(),
    platform_hint: None,
    host_key: Some(approved_fingerprint), // "SHA256:…", approved by a person
};

let mut session = NetconfSession::<RusshTransport>::connect(&opts).await?;
session.set_policy(ConfigPolicy::with_default_floor());
let interfaces = session
    .get_configuration(Some("<configuration><interfaces/></configuration>"))
    .await?;
session.close().await?;
```

On a session opened the same way, this loads configuration in text format, which only
`all_free(Access::Rwd)` permits:

```rust
use netconf::{Access, ConfigPolicy, Format, LoadAction};

// `all_free` takes the filter off. Make that choice on purpose.
session.set_policy(ConfigPolicy::all_free(Access::Rwd));
session.lock().await?;
session
    .load_configuration("system { host-name pe1; }", LoadAction::Merge, Format::Text)
    .await?;
let diff = session.compare().await?;
session.discard_changes().await?;
session.unlock().await?;
```

The full public surface is in [`docs/API.md`](docs/API.md), and a test checks that the
public names in the code are in the document; it cannot tell whether a sentence there is true.
[`docs/Usage.md`](docs/Usage.md) is the guide, with the rest of the examples;
[`docs/Filter.md`](docs/Filter.md) documents the filter rules.
[`DEVELOPMENT.md`](DEVELOPMENT.md) says how the code is laid out and the rules a change follows.
[`spec/`](spec/README.md) says what the crate is for, how it is built and why: the specification.

## What the crate does not do

These are not gaps waiting to be filled. They are the reason the crate is small enough
to reason about.

- **No YANG model layer.** Requests go out as XML and replies come back as XML. What the
  content means is the caller's business.
- **No multi-vendor abstraction.** Junos is what is built today, alongside the mock
  transport. Everything above the wire is written against a transport trait, so that the
  protocol logic runs without a device and another SSH implementation can be put in. No
  layer here pretends the vendors are the same: with one vendor that layer costs more
  than it gives.
- **No SSH keys.** Device authentication is a transient password, taken as a secret type
  and wiped. Key-based auth is a different trust model and is not offered.
- **No connection pooling, no retry policy, no scheduler.** A session is a session.

## Test

```bash
cargo test                                  # the whole suite, mock transport, no hardware
cargo test --features russh-transport       # also compiles and tests the SSH transport
cargo clippy --all-targets -- -D warnings
```

## Reviews

Reviewed independently by Fable, Opus, Gemini, MiMo and Mistral Vibe. The reviews are listed in
[docs/Reviews.md](docs/Reviews.md).

## Author

**Roger Jorgensen** — rogerj@gmail.com

Design, architecture and structure; the decision to put the filter below the consumer
rather than inside it, and what that has to guarantee to be worth anything; the contracts
the crate presents outwards; and the decisions about what it does and deliberately does
not do.

The code is written by Claude AI (Opus and Fable).

## License

MIT **or** Apache-2.0, at the recipient's choice.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Both permit the same use. They differ on patents, and that is the reason for offering both:
MIT is silent on them, Apache-2.0 grants one explicitly and withdraws it from anyone who sues
over it (§3). Organisations differ on which of the two their own rules already accept.
Offering both means you take the one you are already cleared for, without having to ask.

### Contributions

**Reports are what is wanted here — not patches.** If something behaves differently from what
the documentation says, or a guarantee does not hold, say so and show how to see it. That is
the most useful thing anyone outside can send. The crate is deliberately narrow, with one
canonical way of doing each thing, so a fix has to fit that canon — and it is quicker and safer
for the fix to be made here than for a patch to be reviewed and reshaped into it.

Code is not refused. It is simply not what is being asked for, and it is not prioritised.
**If you do send it, it is accepted only under the same terms as the crate.** By submitting
code for inclusion you license it as MIT **or** Apache-2.0, at the recipient's choice, with no
additional conditions. Code offered on other terms cannot be merged — not as a judgement on it,
but because the choice this crate gives its users only holds if it holds for every line in it.
A single file on other terms breaks that promise for everyone downstream.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to file a report. [SECURITY.md](SECURITY.md) covers
vulnerabilities, which do not go in the issue tracker.
