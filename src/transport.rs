// SPDX-License-Identifier: MIT OR Apache-2.0
//! The transport abstraction. The NETCONF layer is written against
//! [`NetconfTransport`], never against russh directly, so a different SSH
//! implementation can slot in without touching anything above it.
//!
//! Implementations: [`mock::MockTransport`](crate::mock), always available and used
//! by the protocol tests, and `russh_transport::RusshTransport` for real SSH, behind
//! the `russh-transport` feature.

use async_trait::async_trait;
use bytes::Bytes;
use krypto::SecretString;
use std::time::Duration;

use crate::error::{NetconfError, SshMessages};
use crate::wire::printable;

/// A byte transport beneath the NETCONF layer — typically the SSH subsystem
/// `netconf`.
///
/// [`recv`](Self::recv) returns *arbitrary* pieces; they do not necessarily make up
/// a whole NETCONF message. [`Decoder`](crate::framing::Decoder) puts them back
/// together.
///
/// The time limits in [`Timeouts`] are the transport's to keep. The session has no
/// clock, so a transport that does not bound its [`send`](Self::send) and
/// [`recv`](Self::recv) by them can wait forever.
#[async_trait]
pub trait NetconfTransport: Send + Sized {
    /// Connect according to `opts`.
    async fn connect(opts: &ConnectOptions) -> Result<Self, NetconfError>;
    /// Send raw bytes, already framed by the caller.
    async fn send(&mut self, bytes: &[u8]) -> Result<(), NetconfError>;
    /// Receive the next piece of bytes. An empty `Bytes` means the peer closed.
    /// `RusshTransport` skips an empty SSH data message and logs it as
    /// `ssh_empty_data`: it is not read as a close (0.7.0).
    async fn recv(&mut self) -> Result<Bytes, NetconfError>;
    /// Close the transport, and return what the device said over SSH, beside the
    /// NETCONF stream — empty for a transport that is not SSH (0.5.13; `()`
    /// before). It is what the session's [`close`](crate::NetconfSession::close)
    /// hands over in [`SessionEnd::ssh`](crate::session::SessionEnd::ssh).
    async fn close(self) -> Result<SshMessages, NetconfError>;

    /// What the device has written on the subsystem's stderr and this transport
    /// has not handed over yet — in an error, or here (0.7.0). `None` when there is
    /// nothing, and for a transport that has no such channel, which is the
    /// default. The session's
    /// [`take_stderr`](crate::NetconfSession::take_stderr) is what a consumer
    /// calls; see [`SshMessages::stderr`] for what the text is.
    ///
    /// The session hands the text on as it gets it, here and in the errors: a
    /// transport that has such text redacts it and makes it printable itself, as
    /// `RusshTransport` does. Where the session joins two such texts — at a close
    /// the device ended without answering `<close-session/>`, and at a hello that
    /// did not come — it puts a line break written out as `\n` between them
    /// (0.8.0).
    fn take_stderr(&mut self) -> Option<String> {
        None
    }

    /// **Crate-internal, and sealed.** The session saying which time budget the
    /// request it is about to send, and the reply to it, run under (0.5.7).
    ///
    /// The argument's type lives in a private module and cannot be named outside
    /// this crate, so outside it this method can be neither called nor overridden:
    /// it is not part of the surface. The default ignores it. `RusshTransport`
    /// overrides it to apply [`Timeouts::per_commit`] to the commit RPCs.
    #[doc(hidden)]
    fn reply_budget(&mut self, _budget: sealed::ReplyBudget) {}

    /// **Crate-internal, and sealed.** All that the device has written on stderr
    /// and this transport has not handed over yet, for a session that ends before
    /// it began: the session asks for it when the hello exchange times out, to put
    /// it in that `Timeout`, and when the exchange fails with an error that has no
    /// place of its own for it, such as a hello that cannot be used, to put it around that
    /// error in [`WithStderr`](NetconfError::WithStderr) when there is any (0.8.0).
    /// It does no I/O.
    ///
    /// Sealed as [`reply_budget`](Self::reply_budget) is, by its argument's type,
    /// so it is not part of the surface. The default hands over what
    /// [`take_stderr`](Self::take_stderr) does. `RusshTransport` overrides it to
    /// hand over the line the device has not ended as well.
    #[doc(hidden)]
    fn take_stderr_at_end(&mut self, _ending: sealed::Ending) -> Option<String> {
        self.take_stderr()
    }

    /// **Crate-internal, and sealed.** The data the device has sent that has
    /// arrived and has not been read yet, taken without waiting (0.8.0). The
    /// session asks for it just before a request goes out, when every request has
    /// been answered, and does not send the request when data is there. Data that
    /// arrives after this look, while the request is on its way, is read as that
    /// request's answer.
    ///
    /// Sealed as [`reply_budget`](Self::reply_budget) is, by its argument's type,
    /// so it is not part of the surface. The default returns nothing, so the
    /// session sees only what it has read. `RusshTransport` overrides it to take
    /// the messages its channel hands over at once.
    #[doc(hidden)]
    fn take_arrived(&mut self, _before: sealed::BeforeRequest) -> Vec<u8> {
        Vec::new()
    }
}

/// The session's hooks into the transport, kept off the public surface.
///
/// [`ReplyBudget`](sealed::ReplyBudget), [`Ending`](sealed::Ending) and
/// [`BeforeRequest`](sealed::BeforeRequest) are `pub` so that the public trait may
/// take them, but they sit in a private module, so no code outside the crate can
/// name them. That is what seals [`NetconfTransport::reply_budget`],
/// [`NetconfTransport::take_stderr_at_end`] and [`NetconfTransport::take_arrived`]
/// (0.8.0).
mod sealed {
    /// Which of the session's time budgets a request and its reply run under. The
    /// session names it; the transport turns it into a duration with
    /// `Timeouts::per_read`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReplyBudget {
        /// `Timeouts::per_rpc`: the hello, `close-session` and every RPC that is not
        /// a commit — `commit_check` included.
        PerRpc,
        /// `Timeouts::per_commit`, or `per_rpc` when that is `None`: `commit` and
        /// `commit_confirmed`, and so the commit inside `confirm_commit`.
        PerCommit,
    }

    /// The session saying that it ends here (0.8.0): what seals
    /// `NetconfTransport::take_stderr_at_end`.
    #[derive(Debug, Clone, Copy)]
    pub struct Ending;

    /// The session saying that a request is about to go out (0.8.0): what seals
    /// `NetconfTransport::take_arrived`.
    #[derive(Debug, Clone, Copy)]
    pub struct BeforeRequest;
}

pub(crate) use sealed::{BeforeRequest, Ending, ReplyBudget};

/// Authentication. **Password only**, per user, against RADIUS or TACACS+. SSH keys
/// are deliberately *not* used. The password is accepted solely as a
/// [`SecretString`] — never as a `String`, a `&str` or an owned `Vec<u8>`. The
/// username is in [`ConnectOptions::username`].
pub enum Auth {
    /// The network password: transient, used during SSH authentication and zeroized
    /// afterwards.
    Password(SecretString),
}

/// A platform hint: the key into the small table of quirks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Classic Junos, from the older releases through the newer FreeBSD-based ones.
    Junos,
    /// Junos Evo.
    JunosEvo,
}

/// SSH algorithms that are **outside today's recommendations**. They are not
/// forbidden — the span of releases we target needs them — but they must be
/// **visible**. The choice is always made per device, never globally, and use is
/// meant to be audited.
///
/// The transport marks a connection `legacy` by its **policy**, not by what was
/// negotiated: a device on `LegacyJunos` gets `legacy = true` on its `ssh_connect`
/// event even when the modern algorithms win, because the transport does not learn
/// which ones did.
///
/// A consumer can use [`is_legacy`] to mark its own audit events.
pub const LEGACY_ALGORITHMS: &[&str] = &[
    // SHA-1 based key exchange. group1 is additionally exposed to Logjam, being
    // 1024-bit MODP.
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    // RSA with a SHA-1 signature, and DSA.
    "ssh-rsa",
    "ssh-dss",
    // 64-bit block ciphers (Sweet32), and CBC in SSH (MAC-then-encrypt weaknesses).
    "3des-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    // SHA-1-MAC.
    "hmac-sha1",
    "hmac-sha1-etm@openssh.com",
];

/// Is this algorithm name outside today's recommendations? For a consumer that marks
/// its own events `legacy` in logs and audit trails by algorithm name. The transport's
/// own `legacy` tag follows the policy instead — see [`LEGACY_ALGORITHMS`].
pub fn is_legacy(algorithm: &str) -> bool {
    LEGACY_ALGORITHMS.contains(&algorithm)
}

/// The SSH policy — **always per device, never global**. `LegacyJunos` is a superset
/// of `Modern`: the modern algorithms are still negotiated first, and legacy ones are
/// *permitted*, not *preferred*.
///
/// Every policy genuinely affects the negotiation: its lists are what is offered to
/// the device. `Modern` is today's recommendation; `LegacyJunos` appends, among
/// others, SHA-1 key exchange, `ssh-rsa`, `ssh-dss`, CBC and `hmac-sha1` as a tail,
/// so that older releases remain reachable. No policy offers 3DES (removed in
/// 0.3.2). The exact lists are in `docs/API.md`.
///
/// `Modern`, and so `LegacyJunos`, offers the post-quantum hybrid key exchanges
/// first (0.8.0): they keep the session keys safe from someone who records the
/// traffic now and has a quantum computer later, and a device that has none of
/// them negotiates as before, since SSH takes the first name in the client's list
/// that the device also has.
///
/// `Custom` is the caller's own lists, chosen from the names `Modern` and
/// `LegacyJunos` offer and in the caller's order — to leave out an algorithm the
/// caller does not accept. The transport checks them with
/// [`validate`](Self::validate) before connecting, and [`without`](Self::without)
/// makes one from another policy.
///
/// Every policy asks for strict key exchange, the countermeasure to the Terrapin
/// attack, which takes effect only where the device supports it.
pub enum SshPolicy {
    /// The post-quantum hybrid key exchanges first (0.8.0), ML-KEM and sntrup761
    /// each joined with a classical one, then curve25519, ecdh-nistp and SHA-2
    /// Diffie-Hellman; ed25519, ecdsa and rsa-sha2 host keys; chacha20, aes-gcm and
    /// aes-ctr; hmac-sha2, encrypt-then-MAC first. Newer releases. A hybrid keeps the
    /// session keys safe from someone who records the traffic now and has a quantum
    /// computer later, and a device that has none negotiates as before, since SSH
    /// takes the first name in the client's list that the device also has.
    Modern,
    /// Modern plus group 18 and group exchange Diffie-Hellman at full strength, then
    /// SHA-1 key exchange — group14-sha1, group-exchange-sha1 and the 1024-bit
    /// group1-sha1; ssh-rsa with SHA-1 signatures and ssh-dss host keys; aes-cbc as a
    /// last resort; hmac-sha1, encrypt-then-MAC first. For older releases.
    LegacyJunos,
    /// The caller's own algorithm lists (0.7.0), each in order of preference: only
    /// names `Modern` or `LegacyJunos` offers in that list, at least one in each,
    /// none twice. Strict key exchange is asked for after the key exchanges, as
    /// under the other policies. A list that breaks the rules is refused before
    /// connecting — by `connect`, `observe_host_key` and `check_device` alike — as
    /// [`TransportError::InvalidOptions`](crate::TransportError::InvalidOptions)
    /// with the text of [`validate`](Self::validate).
    Custom {
        /// Key exchange algorithms.
        kex: Vec<String>,
        /// Host key algorithms.
        hostkey: Vec<String>,
        /// Ciphers.
        cipher: Vec<String>,
        /// MAC algorithms.
        mac: Vec<String>,
    },
}

/// The key exchanges `SshPolicy::Modern` offers, in order of preference. The five
/// post-quantum hybrids come first (0.8.0): they keep the session keys safe from
/// someone who records the traffic now and has a quantum computer later, and a
/// device that has none of them negotiates as before, since SSH takes the first
/// name in the client's list that the device also has.
pub(crate) const MODERN_KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem1024nistp384-sha384",
    "mlkem768nistp256-sha256",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group14-sha256",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
];

/// The key exchanges `SshPolicy::LegacyJunos` offers after those of `Modern`: group
/// 18 and group exchange at full strength, then the SHA-1 ones.
pub(crate) const LEGACY_KEX_TAIL: &[&str] = &[
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
];

/// The host key algorithms `SshPolicy::Modern` offers, in order of preference.
pub(crate) const MODERN_HOSTKEY: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
];

/// The host key algorithms `SshPolicy::LegacyJunos` offers after those of `Modern`.
pub(crate) const LEGACY_HOSTKEY_TAIL: &[&str] = &["ssh-rsa", "ssh-dss"];

/// The ciphers `SshPolicy::Modern` offers, in order of preference.
pub(crate) const MODERN_CIPHER: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
];

/// The ciphers `SshPolicy::LegacyJunos` offers after those of `Modern`; `3des-cbc` is
/// left out on purpose, as no device surveyed needed it.
pub(crate) const LEGACY_CIPHER_TAIL: &[&str] = &["aes256-cbc", "aes192-cbc", "aes128-cbc"];

/// The MACs `SshPolicy::Modern` offers, in order of preference.
pub(crate) const MODERN_MAC: &[&str] = &[
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512",
    "hmac-sha2-256",
];

/// The MACs `SshPolicy::LegacyJunos` offers after those of `Modern`.
pub(crate) const LEGACY_MAC_TAIL: &[&str] = &["hmac-sha1-etm@openssh.com", "hmac-sha1"];

/// The four lists of algorithm names a policy offers, each in order of preference.
pub(crate) struct AlgorithmNames<'a> {
    /// Key exchange algorithms, without the strict key exchange marker.
    pub(crate) kex: Vec<&'a str>,
    /// Host key algorithms.
    pub(crate) hostkey: Vec<&'a str>,
    /// Ciphers.
    pub(crate) cipher: Vec<&'a str>,
    /// MAC algorithms.
    pub(crate) mac: Vec<&'a str>,
}

impl SshPolicy {
    /// Check the lists of a `Custom` policy, fail-closed (0.7.0); `Modern` and
    /// `LegacyJunos` are always `Ok`. The transport calls it before connecting.
    ///
    /// Each list must hold at least one name, only names `Modern` or `LegacyJunos`
    /// offers in that list, and none twice. The lists are checked key exchange,
    /// host key, cipher, MAC, and the message names the list and the name.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            SshPolicy::Modern | SshPolicy::LegacyJunos => Ok(()),
            SshPolicy::Custom {
                kex,
                hostkey,
                cipher,
                mac,
            } => {
                check_custom_list("key exchanges", kex, MODERN_KEX, LEGACY_KEX_TAIL)?;
                check_custom_list(
                    "host key algorithms",
                    hostkey,
                    MODERN_HOSTKEY,
                    LEGACY_HOSTKEY_TAIL,
                )?;
                check_custom_list("ciphers", cipher, MODERN_CIPHER, LEGACY_CIPHER_TAIL)?;
                check_custom_list("MACs", mac, MODERN_MAC, LEGACY_MAC_TAIL)
            }
        }
    }

    /// This policy's lists without `names`, in the same order, as a `Custom` policy
    /// (0.7.0): the way to leave out an algorithm the caller does not accept.
    ///
    /// A name that is in none of this policy's lists is an error, so a mistyped
    /// name cannot pass as left out. A list left empty is returned as it is, and
    /// [`validate`](Self::validate) refuses it.
    pub fn without(&self, names: &[&str]) -> Result<SshPolicy, String> {
        let lists = self.algorithm_names();
        for name in names {
            let listed = [&lists.kex, &lists.hostkey, &lists.cipher, &lists.mac]
                .iter()
                .any(|list| list.contains(name));
            if !listed {
                return Err(format!(
                    "SshPolicy::without: «{}» is in none of this policy's lists, so there is \
                     nothing to leave out",
                    printable(name)
                ));
            }
        }
        let keep = |list: &[&str]| -> Vec<String> {
            list.iter()
                .filter(|name| !names.contains(*name))
                .map(|name| name.to_string())
                .collect()
        };
        Ok(SshPolicy::Custom {
            kex: keep(&lists.kex),
            hostkey: keep(&lists.hostkey),
            cipher: keep(&lists.cipher),
            mac: keep(&lists.mac),
        })
    }

    /// The policy's four lists of names: the built-in lists for `Modern` and
    /// `LegacyJunos`, and the caller's own for `Custom`, unchecked.
    pub(crate) fn algorithm_names(&self) -> AlgorithmNames<'_> {
        let legacy = |modern: &[&'static str], tail: &[&'static str]| -> Vec<&'static str> {
            modern.iter().chain(tail).copied().collect()
        };
        match self {
            SshPolicy::Modern => AlgorithmNames {
                kex: MODERN_KEX.to_vec(),
                hostkey: MODERN_HOSTKEY.to_vec(),
                cipher: MODERN_CIPHER.to_vec(),
                mac: MODERN_MAC.to_vec(),
            },
            SshPolicy::LegacyJunos => AlgorithmNames {
                kex: legacy(MODERN_KEX, LEGACY_KEX_TAIL),
                hostkey: legacy(MODERN_HOSTKEY, LEGACY_HOSTKEY_TAIL),
                cipher: legacy(MODERN_CIPHER, LEGACY_CIPHER_TAIL),
                mac: legacy(MODERN_MAC, LEGACY_MAC_TAIL),
            },
            SshPolicy::Custom {
                kex,
                hostkey,
                cipher,
                mac,
            } => AlgorithmNames {
                kex: kex.iter().map(String::as_str).collect(),
                hostkey: hostkey.iter().map(String::as_str).collect(),
                cipher: cipher.iter().map(String::as_str).collect(),
                mac: mac.iter().map(String::as_str).collect(),
            },
        }
    }

    /// Whether any of the policy's names is one [`is_legacy`] knows: what makes a
    /// `Custom` connection `legacy` in the log. Only the SSH transport logs that,
    /// so it exists with its feature.
    #[cfg(feature = "russh-transport")]
    pub(crate) fn holds_legacy_name(&self) -> bool {
        let names = self.algorithm_names();
        [names.kex, names.hostkey, names.cipher, names.mac]
            .iter()
            .flatten()
            .any(|name| is_legacy(name))
    }
}

/// Check one list of a `Custom` policy: not empty, and each name, in order, one
/// netconf offers in this list — `Modern`'s or the `LegacyJunos` tail — and not
/// one already in it. `kinds` names the list in the message.
fn check_custom_list(
    kinds: &str,
    list: &[String],
    modern: &[&str],
    legacy_tail: &[&str],
) -> Result<(), String> {
    if list.is_empty() {
        return Err(format!(
            "SshPolicy::Custom: the list of {kinds} is empty — each list needs at least one name"
        ));
    }
    for (at, name) in list.iter().enumerate() {
        let name = name.as_str();
        if !modern.contains(&name) && !legacy_tail.contains(&name) {
            return Err(format!(
                "SshPolicy::Custom: «{}» is not one of the {kinds} netconf offers — the names \
                 are those of Modern and LegacyJunos",
                printable(name)
            ));
        }
        if list[..at].iter().any(|before| before == name) {
            return Err(format!(
                "SshPolicy::Custom: «{}» is in the list of {kinds} twice",
                printable(name)
            ));
        }
    }
    Ok(())
}

/// Time limits for a session, at TWO levels:
///
/// 1. **`max_total` — the absolute ceiling.** A setting the consumer chooses ONCE,
///    when it adopts this crate (5 minutes by default; the permitted range is
///    [`Timeouts::MIN_CEILING`]..=[`Timeouts::MAX_CEILING`], 1 to 10 minutes). Once
///    a session's deadline is reached, every further send and read is refused as
///    `session-ttl`, whatever the activity, so no request is sent or answered after
///    it; in `RusshTransport`, a read after the device's EOF gives the close outcome
///    instead, and `close` still sends its EOF and disconnect when they go at once.
///    The connection ends when `close` sends its disconnect. For a session that is
///    dropped it ends at once, without a disconnect message, as the SSH layer stops
///    and shuts it down. For one dropped while a key exchange is running or data is
///    waiting to go out, after a disconnect that could not be sent in time, and for
///    a session held and left unused, the SSH layer ends it once `total` has passed
///    without traffic.
/// 2. **`total` — THIS session's TTL.** The consumer saying how long this particular
///    task may live. Many small tasks need very little; seconds are allowed. It must
///    fall within the ceiling.
///
/// Both are validated fail-closed at connection time. Nothing is silently clamped.
///
/// The transport keeps these limits (see [`NetconfTransport`]). In `RusshTransport`,
/// every single read and send waits no longer than its budget: `per_rpc`, or
/// `per_commit` for a commit RPC when that is set — and never past the session's
/// deadline. The budget is one clock for the whole read (0.7.0): what the device
/// sends that is no data does not start it again.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// The maximum time to establish the transport, counted from when the connection
    /// is started — the same moment the TTL clock starts — and never past the
    /// session's deadline. For `RusshTransport` it covers every wait before `connect`
    /// returns: the TCP connection, the SSH handshake and host key check,
    /// authentication, opening the channel and the device's answer to the subsystem
    /// request. The hello is not part of it: it is ordinary sends and reads, each
    /// under [`Timeouts::per_rpc`]. `russh_transport::observe_host_key` runs under
    /// the same bound: its TCP connection and key exchange end within it, and never
    /// past `total`.
    pub connect: Duration,
    /// The maximum time for each single read and each single send of an RPC. Commit
    /// RPCs use [`Timeouts::per_commit`] instead, when it is set.
    pub per_rpc: Duration,
    /// **The budget for commit RPCs** (0.5.7). It takes the place of
    /// [`Timeouts::per_rpc`] for `commit` and `commit_confirmed` — and so for the
    /// commit inside `confirm_commit`. `commit_check` stays on `per_rpc`. A commit
    /// on a device can take far longer than an ordinary RPC.
    ///
    /// `None` means the same as `per_rpc`. When it is set it must be at least one
    /// second and no more than [`Timeouts::max_total`]; it need not fit inside
    /// `total`, and like every wait it never runs past the session's deadline.
    pub per_commit: Option<Duration>,
    /// **This session's TTL.** The clock starts when the connection is opened, and
    /// once the deadline is reached the transport refuses further operations with
    /// [`crate::NetconfError::Timeout`] with `op` `"session-ttl"` — regardless of activity;
    /// in `RusshTransport`, a read after the device's EOF gives the close outcome
    /// instead, and `close` still sends its EOF and disconnect when they go at once.
    /// Set per task: at least one second, and no more than
    /// [`Timeouts::max_total`].
    pub total: Duration,
    /// **The absolute ceiling** on any session TTL — the consumer's adoption choice,
    /// five minutes by default within a range of one to ten. `total` can never be set
    /// above it.
    pub max_total: Duration,
}

impl Timeouts {
    /// The lower bound on the ceiling [`Timeouts::max_total`] — one minute.
    pub const MIN_CEILING: Duration = Duration::from_secs(60);
    /// The upper bound on the ceiling [`Timeouts::max_total`] — ten minutes.
    pub const MAX_CEILING: Duration = Duration::from_secs(600);

    /// Validate both levels, fail-closed. The transport calls this when connecting,
    /// and `russh_transport::observe_host_key` before it probes:
    /// the ceiling must lie in `MIN_CEILING..=MAX_CEILING`, and the session TTL must
    /// be at least one second and no more than the ceiling. The message says what was
    /// given and what the range is, each duration as `Duration` writes itself, so it
    /// reads as the value given, `500ms` (0.8.0); nothing is silently clamped.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_total < Self::MIN_CEILING || self.max_total > Self::MAX_CEILING {
            return Err(format!(
                "Timeouts::max_total is {:?} — the absolute ceiling must be between {:?} and \
                 {:?} (the consumer sets it once, when adopting netconf; nothing is silently \
                 clamped)",
                self.max_total,
                Self::MIN_CEILING,
                Self::MAX_CEILING
            ));
        }
        if self.total < Duration::from_secs(1) || self.total > self.max_total {
            return Err(format!(
                "Timeouts::total is {:?} — this session's TTL must be at least 1s and at most \
                 max_total ({:?}); small tasks get small TTLs, nothing is silently clamped",
                self.total, self.max_total
            ));
        }
        // The two smaller limits were never checked, and a zero in either is not a
        // strict setting — it is a session that can never do anything. `per_rpc` of
        // zero makes every read time out before it starts; `connect` of zero makes
        // the connection itself impossible. Both fail in a way that looks like the
        // device is at fault.
        if self.connect.is_zero() {
            return Err(
                "Timeouts::connect is 0s — a connection cannot be established in no time"
                    .to_string(),
            );
        }
        if self.per_rpc.is_zero() {
            return Err(
                "Timeouts::per_rpc is 0s — every read would time out before it began".to_string(),
            );
        }
        // `None` runs commits under `per_rpc`, which is checked above. A commit budget
        // that is set is held to the ceiling: a commit allowed to wait longer than any
        // session can live is a mistake, not a setting.
        if let Some(per_commit) = self.per_commit
            && (per_commit < Duration::from_secs(1) || per_commit > self.max_total)
        {
            return Err(format!(
                "Timeouts::per_commit is {:?} — a commit's budget must be at least 1s and \
                     at most max_total ({:?}), or None to use per_rpc; nothing is silently clamped",
                per_commit, self.max_total
            ));
        }
        // Deliberately NOT checked: that `per_rpc`, `per_commit` or `connect` fits
        // inside `total`. A short-lived task keeps the default per-read limit, and
        // `recv_budget` already waits for the smaller of the two. Refusing that
        // combination would reject the ordinary case — small tasks with small TTLs —
        // for no gain.
        Ok(())
    }

    /// The limit on each single read and send under `budget`: `per_commit` for a
    /// commit when it is set, and `per_rpc` otherwise. The transport bounds it by
    /// what is left of the session.
    // Only `RusshTransport` enforces time, so without its feature this is used by
    // the tests alone.
    #[cfg_attr(not(feature = "russh-transport"), allow(dead_code))]
    pub(crate) fn per_read(&self, budget: ReplyBudget) -> Duration {
        match budget {
            ReplyBudget::PerRpc => self.per_rpc,
            ReplyBudget::PerCommit => self.per_commit.unwrap_or(self.per_rpc),
        }
    }
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(30),
            per_rpc: Duration::from_secs(60),
            // Commits run under `per_rpc` unless the consumer gives them their own.
            per_commit: None,
            // The ceiling defaults to five minutes — the consumer's adoption choice,
            // within one to ten. The TTL equals the ceiling unless something says
            // otherwise; a consumer sets its own per task, and small tasks can be
            // very short.
            total: Duration::from_secs(300),
            max_total: Duration::from_secs(300),
        }
    }
}

/// Everything a transport needs in order to connect to one device.
pub struct ConnectOptions {
    /// Hostname or address.
    pub host: String,
    /// Port. 830 is the NETCONF default; 22 is supported and is where the subsystem
    /// usually answers.
    pub port: u16,
    /// Username.
    pub username: String,
    /// Authentication. Password only; SSH keys are not used.
    pub auth: Auth,
    /// The SSH policy for *this* device.
    pub ssh_policy: SshPolicy,
    /// Time limits.
    pub timeouts: Timeouts,
    /// **Reserved — not read today.** A placeholder for a future table of quirks:
    /// differences between Junos generations, and in time between vendors. Only
    /// `None`, the default, is in use; setting anything else has no effect yet. It is
    /// kept deliberately, so the field exists on the day a platform difference forces
    /// it.
    pub platform_hint: Option<Platform>,
    /// **The pinned host key fingerprint**, and it is required.
    ///
    /// It is `SHA256:` followed by 43 base64 characters, the form
    /// `russh_transport::observe_host_key` returns; one of another form is refused
    /// before connecting (0.7.0).
    ///
    /// The transport MUST verify that the device's host key matches, and REFUSE on
    /// any difference — never a silent accept, never trust-on-first-use.
    ///
    /// `None` is **refused** by `connect()`. It used to mean «accept whatever the
    /// device presents and report it», but `connect()` authenticates: it sends the
    /// network password. Handing a password to a device we have not verified is the
    /// thing pinning exists to prevent, so enrollment cannot happen on this path.
    ///
    /// Learning a device's key is a separate operation with its own function,
    /// `russh_transport::observe_host_key`, which runs the key exchange and
    /// disconnects without authenticating. It takes no credential parameter at all.
    pub host_key: Option<String>,
}

#[cfg(all(test, feature = "russh-transport"))]
mod legacy_name_tests {
    use super::SshPolicy;

    /// **A `Custom` policy is legacy by what it holds** (0.7.0): with only modern
    /// names it is not, with `ssh-rsa` it is. `Modern` holds no legacy name, and
    /// `LegacyJunos` does.
    #[test]
    fn a_custom_policy_is_legacy_by_its_names() {
        let custom = |hostkey: &str| SshPolicy::Custom {
            kex: vec!["curve25519-sha256".into()],
            hostkey: vec!["ssh-ed25519".into(), hostkey.into()],
            cipher: vec!["aes256-gcm@openssh.com".into()],
            mac: vec!["hmac-sha2-256-etm@openssh.com".into()],
        };
        assert!(!custom("rsa-sha2-512").holds_legacy_name());
        assert!(custom("ssh-rsa").holds_legacy_name());
        assert!(!SshPolicy::Modern.holds_legacy_name());
        assert!(SshPolicy::LegacyJunos.holds_legacy_name());
    }
}
