// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real SSH transport for NETCONF over russh (feature `russh-transport`).
//!
//! It opens an SSH connection, authenticates with a **password** — never a key —
//! and asks for the subsystem `netconf` on that session. **SSH is the transport**:
//! netconf is a subsystem on the session (RFC 6242), not a separate port we connect
//! to. The raw byte stream is exposed as [`NetconfTransport`]; framing, whether
//! `]]>]]>` or chunked, is handled by the layer above.
//!
//! **The fingerprint format is `ssh-key`'s, not ours.** russh 0.66 builds on
//! `ssh-key`, whose `Fingerprint` renders as `SHA256:<base64 without padding>` —
//! the same string an operator sees in the `ssh` client. The source is the
//! `ssh-key` documentation. Note that russh 0.45 produced bare base64, so values
//! pinned against that version do not match.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::time::timeout;

use crate::error::{ExitSignal, NetconfError, SshDisconnect, SshMessages, TransportError};
use crate::framing::DEFAULT_MAX_MESSAGE;
use crate::session::BANNER_CUT;
use crate::transport::{
    Auth, BeforeRequest, ConnectOptions, Ending, NetconfTransport, ReplyBudget, SshPolicy, Timeouts,
};
use crate::wire::printable;

/// russh's text for an error, through the filter: the transport has no policy to
/// let anything through, and while connecting none is bound, so it is redacted, as
/// the hello is (0.5.13). It carries nothing of the device's in practice; the rule
/// is that every text leaving netconf has passed the filter.
fn russh_text(e: impl std::fmt::Display) -> String {
    crate::redact::redact_secrets(&e.to_string())
}

fn io_err(e: impl std::fmt::Display) -> NetconfError {
    NetconfError::Transport(TransportError::Io(russh_text(e)))
}

/// What the device has said over SSH so far, shared between the handler, which
/// russh runs in its own task, and the transport.
type Said = Arc<StdMutex<SshMessages>>;

/// A copy of what the device has said over SSH.
fn said_now(said: &StdMutex<SshMessages>) -> SshMessages {
    said.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Add to what the device has said over SSH.
fn note(said: &StdMutex<SshMessages>, add: impl FnOnce(&mut SshMessages)) {
    add(&mut said.lock().unwrap_or_else(|p| p.into_inner()));
}

/// A failure where the connection or the channel may be gone: `Closed`, carrying
/// what the device said over SSH, when it said anything (0.5.13); otherwise `Io`
/// with the text, as before.
fn ended(detail: impl std::fmt::Display, ssh: SshMessages) -> NetconfError {
    if ssh.is_empty() {
        return io_err(detail);
    }
    NetconfError::Transport(TransportError::Closed {
        detail: russh_text(detail),
        partial: String::new(),
        ssh: Box::new(ssh),
    })
}

/// Keep `msg` when it is the subsystem's exit status or exit signal (0.5.13). The
/// device sends them as the subsystem ends, and they used to be skipped like the
/// channel's housekeeping.
fn note_exit(said: &StdMutex<SshMessages>, msg: &russh::ChannelMsg) {
    match msg {
        russh::ChannelMsg::ExitStatus { exit_status } => {
            let code = *exit_status;
            note(said, |s| s.exit_status = Some(code));
        }
        russh::ChannelMsg::ExitSignal {
            signal_name,
            core_dumped,
            error_message,
            lang_tag,
        } => {
            // A known signal's `Debug` is its name; a custom one is the device's.
            let name = match signal_name {
                russh::Sig::Custom(name) => name.clone(),
                known => format!("{known:?}"),
            };
            let signal = ExitSignal {
                name,
                core_dumped: *core_dumped,
                message: error_message.clone(),
                language: lang_tag.clone(),
            };
            note(said, |s| s.exit_signal = Some(signal));
        }
        _ => {}
    }
}

/// Why russh ended the connection, when it ended it on an error (0.7.0): a line
/// that broke, a key re-exchange that failed. Shared between the handler, which
/// russh tells, and the transport, which reports it. The text has passed
/// `russh_text`.
type Failed = Arc<StdMutex<Option<String>>>;

/// The russh client handler. It verifies the host key against a pinned fingerprint,
/// when one is set, and captures the observed one for enrollment. It keeps what the
/// device says over SSH outside the channel: its login banner and its disconnect
/// message (0.5.13).
struct ClientHandler {
    /// The pinned fingerprint, from the consumer. `None` means enrollment mode.
    pinned: Option<String>,
    /// The policy's host key algorithms (0.7.0). A key of a type none of them
    /// allows is refused. russh also refuses a key or a signature that does not
    /// match the negotiated algorithm, before the key reaches this handler (0.8.0).
    host_key_algorithms: Vec<russh::keys::Algorithm>,
    /// The observed fingerprint, filled in while connecting.
    observed: Arc<StdMutex<Option<String>>>,
    /// What the device has said over SSH.
    said: Said,
    /// Why russh ended the connection, if it did on an error.
    failed: Failed,
    /// What is kept of the login banner has reached its cap (0.8.0).
    banner_cut: bool,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    /// The device's login banner (RFC 4252 §5.4), kept for the error a connection
    /// that ends brings (0.5.13). russh's default drops it.
    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        note(&self.said, |s| {
            keep_banner(&mut s.banner, banner, &mut self.banner_cut)
        });
        Ok(())
    }

    /// The device's disconnect message (RFC 4253 §11.1), kept for the error the
    /// ended connection brings (0.5.13). russh's default drops it.
    ///
    /// An error russh ends the connection on is kept too (0.7.0), and passed on as
    /// russh's default passes it. It used to be passed on only: the channel then
    /// just ended, and the caller was told that the peer had closed, not why.
    async fn disconnected(
        &mut self,
        reason: russh::client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            russh::client::DisconnectReason::ReceivedDisconnect(info) => {
                let disconnect = SshDisconnect {
                    code: info.reason_code as u32,
                    description: info.message,
                    language: info.lang_tag,
                };
                note(&self.said, |s| s.disconnect = Some(disconnect));
                Ok(())
            }
            russh::client::DisconnectReason::Error(e) => {
                let why = russh_text(&e);
                *self.failed.lock().unwrap_or_else(|p| p.into_inner()) = Some(why);
                Err(e)
            }
        }
    }

    async fn check_server_key(
        &mut self,
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // `SHA256:<base64 without padding>` — `ssh-key`'s `Fingerprint` `Display`,
        // which is the form the `ssh` client shows. Source: the `ssh-key` docs. For
        // a certificate it is the fingerprint of the key the certificate carries
        // (0.6.1).
        let fp = server_key
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        // Recorded even if the lock was poisoned: the key is what the device
        // presented, and the error that follows needs it (0.5.13).
        *self.observed.lock().unwrap_or_else(|p| p.into_inner()) = Some(fp.clone());
        // A host certificate is refused, pinned or not (0.6.1). The pin is a key,
        // and nothing here knows which authorities to trust, so a certificate
        // proves nothing the pin can check. `preferred_for` advertises no
        // certificate algorithm, so a device has no way to present one; this is
        // the floor beneath that.
        if server_key.certificate().is_some() {
            tracing::warn!(
                event = "ssh_host_key_mismatch",
                observed = %fp,
                "the device presented a host certificate, which is not accepted — connection rejected"
            );
            return Ok(false);
        }
        // A key of a type the policy does not allow is refused, pinned or not
        // (0.7.0), so leaving an algorithm out of the policy leaves its keys out.
        let key = server_key.public_key();
        if !self
            .host_key_algorithms
            .iter()
            .any(|algorithm| allows_host_key(algorithm, key.key_data()))
        {
            tracing::warn!(
                event = "ssh_host_key_mismatch",
                observed = %fp,
                "the device presented a host key of a type the policy does not allow — connection rejected"
            );
            return Ok(false);
        }
        match &self.pinned {
            // Pinned: accept ONLY on an exact match — never a silent accept, never
            // trust-on-first-use.
            //
            // Both sides use `ssh-key`'s format (see the module header), which is
            // settled from documentation. The comparison is therefore strict byte
            // equality with no normalisation: if a device presents anything other
            // than what was pinned, that IS a discrepancy.
            //
            // Constant-time, through krypto's `ct_eq`. A host key fingerprint is not
            // a secret, so this avoids no real oracle — but it is the right habit,
            // and the portfolio's one implementation of it.
            Some(expected) => {
                let ok = krypto::ct_eq(expected.as_bytes(), fp.as_bytes());
                if ok {
                    tracing::debug!(
                        event = "ssh_host_key_verified",
                        fingerprint = %fp,
                        "host key matches the pinned fingerprint"
                    );
                } else {
                    // A security event: this may be the wrong device, or a
                    // machine-in-the-middle.
                    tracing::warn!(
                        event = "ssh_host_key_mismatch",
                        observed = %fp,
                        "host key does NOT match the pinned fingerprint — connection rejected"
                    );
                }
                Ok(ok)
            }
            // Enrollment: accept, and let the consumer pin `observed_host_key`.
            None => {
                tracing::info!(
                    event = "ssh_host_key_enrollment",
                    fingerprint = %fp,
                    "no pinned host key — enrollment, fingerprint observed"
                );
                Ok(true)
            }
        }
    }
}

/// Whether the host key algorithm `algorithm` allows a key of the type of `key`:
/// `ssh-ed25519` an Ed25519 key, `ecdsa-sha2-nistpNNN` an ECDSA key on that curve,
/// every RSA algorithm an RSA key, and `ssh-dss` a DSA key. Any other key is
/// allowed by none.
fn allows_host_key(
    algorithm: &russh::keys::Algorithm,
    key: &russh::keys::ssh_key::public::KeyData,
) -> bool {
    use russh::keys::Algorithm;
    use russh::keys::ssh_key::public::KeyData;

    match (algorithm, key) {
        (Algorithm::Ed25519, KeyData::Ed25519(_))
        | (Algorithm::Rsa { .. }, KeyData::Rsa(_))
        | (Algorithm::Dsa, KeyData::Dsa(_)) => true,
        (Algorithm::Ecdsa { curve }, KeyData::Ecdsa(ecdsa)) => ecdsa.curve() == *curve,
        _ => false,
    }
}

/// Refuse a host or username that cannot be right, before either is logged or
/// sent anywhere. The error is the refusal text, which the caller logs and
/// returns as `InvalidOptions`.
///
/// Both go into log events verbatim, so a control character in either — a
/// newline above all — could forge a log line of its own. Neither can legitimately
/// hold one, a host cannot hold whitespace, and an empty value is a configuration
/// fault that would otherwise surface as a baffling connection or authentication
/// error. The value itself is not echoed: it is the thing that cannot be trusted
/// in a log line.
///
/// `username` is `None` for the host-key probe, which authenticates as no one.
fn check_target(host: &str, username: Option<&str>) -> Result<(), String> {
    let problem = if host.is_empty() {
        Some("host is empty")
    } else if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Some("host contains whitespace or a control character")
    } else {
        match username {
            Some("") => Some("username is empty"),
            Some(u) if u.chars().any(char::is_control) => {
                Some("username contains a control character")
            }
            _ => None,
        }
    };
    match problem {
        Some(p) => Err(format!("{p} — refused before anything is sent")),
        None => Ok(()),
    }
}

/// Refuse port 0 (0.8.0), where [`check_target`] refuses a host or username, and
/// in the same form: no device answers on it.
fn check_port(port: u16) -> Result<(), String> {
    if port == 0 {
        Err("port is 0 — refused before anything is sent".to_string())
    } else {
        Ok(())
    }
}

/// Whether `pin` has the form of a fingerprint (0.7.0): `SHA256:` followed by
/// exactly 43 characters from `A–Z a–z 0–9 + /`, the base64 of 32 bytes without
/// padding. The last character carries only four bits, so it is one of
/// `A E I M Q U Y c g k o s w 0 4 8`.
fn is_fingerprint(pin: &str) -> bool {
    pin.strip_prefix("SHA256:").is_some_and(|b64| {
        b64.len() == 43
            && b64
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            && b64.ends_with(|c: char| "AEIMQUYcgkosw048".contains(c))
    })
}

/// A cap on how much of the subsystem's stderr we keep in a session. Enough to
/// carry an explanation, too little for a device that floods it to fill our memory.
const MAX_STDERR: usize = 4096;

/// What a text handed over says when the device wrote more than is kept.
const STDERR_CUT: &str = "[cut: the device wrote more than 4096 bytes on stderr in this session, \
                          and the rest was not kept]";

/// Append `text` to the kept stderr, never letting it grow past `cap` bytes.
/// Whether all of it was kept.
///
/// The cut lands on a character boundary. `String::truncate` panics when the
/// length it is given falls inside a character, and `from_utf8_lossy` turns every
/// invalid byte into U+FFFD, three bytes long — so a device writing more than
/// `cap` bytes of non-ASCII text or binary noise to stderr hit that boundary and
/// took the reading thread down. Nothing a device sends may be able to do that.
///
/// A separate function so the cut can be unit-tested without SSH, like
/// `close_outcome`.
fn append_capped(buf: &mut String, text: &str, cap: usize) -> bool {
    let mut end = cap.saturating_sub(buf.len()).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    buf.push_str(&text[..end]);
    end == text.len()
}

/// Add `banner` to the login banners in `kept`, joined by a line break, keeping at
/// most `MAX_STDERR` bytes, the cap on stderr, of the joined text, its line breaks
/// counted (0.8.0). When more came, the text ends in `BANNER_CUT` after a space, as
/// the stderr handed over does, and `cut` records that nothing more is added.
fn keep_banner(kept: &mut Option<String>, banner: &str, cut: &mut bool) {
    if *cut {
        return;
    }
    let joined;
    let piece = match kept {
        Some(_) => {
            joined = format!("\n{banner}");
            joined.as_str()
        }
        None => banner,
    };
    let text = kept.get_or_insert_with(String::new);
    if !append_capped(text, piece, MAX_STDERR) {
        *cut = true;
        text.push(' ');
        text.push_str(BANNER_CUT);
    }
}

/// What the subsystem has written on stderr in this session, and how much of it
/// has been handed over (0.7.0).
///
/// Junos puts its explanation there when something is wrong with the subsystem
/// itself, and that explanation is often the only thing that says WHY. We do not
/// INTERPRET it: it is kept, and handed to whoever it concerns — in the error of
/// the request that failed, to the session when it asks, and what is left when
/// the transport closes. Each piece is handed over once.
///
/// It is free text from the device, and it is treated as sensitive:
///
/// - **Capped.** At most `MAX_STDERR` bytes are kept in a session. What comes after
///   is dropped, unread; the text handed over says so, once, and so does the log.
///   The line the cut falls in is hidden whole (0.8.0): what makes a word on it a
///   secret may be in what was dropped.
/// - **Redacted, whatever the policy.** The transport has no policy to ask, so the
///   redaction is the one a reply passes where none is bound. The text is kept as
///   the device wrote it and redacted whole each time some of it is handed over:
///   it comes in pieces, and a piece alone can not be redacted — the name of a
///   secret statement may be in the piece before it, and so may the `-----BEGIN`
///   line of a private key. That is also why nothing is removed when it is handed
///   over; `given` says how far that has come.
/// - **In ended lines.** What makes a word a secret may come after it on its line,
///   so a line is handed over when the device has ended it. One it has not ended
///   waits for the end of the session, where nothing more can come.
/// - **Printable**, after the redaction: a control character the device wrote stays
///   visible instead of acting on a terminal or a log.
/// - **Not logged.** The redaction takes what it knows the shape of, and a secret
///   in a form it does not know would pass. The event says that the device wrote,
///   and how much.
/// - **Wiped** when the last handle to it is dropped: the transport's, or the one
///   `check_device` keeps. The copies the redaction works on are not.
struct Stderr {
    kept: zeroize::Zeroizing<String>,
    /// How far into `kept` has been handed over: always where a line begins, or
    /// the end.
    given: usize,
    /// The device wrote more than is kept.
    cut: bool,
    /// A text handed over has said so.
    cut_told: bool,
    /// An empty message from the device has been logged (0.8.0).
    empty_logged: bool,
}

impl Stderr {
    fn new() -> Self {
        Stderr {
            // All it will hold, so it is never moved, and never left behind unwiped.
            kept: zeroize::Zeroizing::new(String::with_capacity(MAX_STDERR)),
            given: 0,
            cut: false,
            cut_told: false,
            empty_logged: false,
        }
    }

    /// Keep what the subsystem wrote, up to the cap, and log that it wrote.
    /// `ext == 1` is stderr (RFC 4254 §5.2); other codes do not occur in practice,
    /// but we take them the same way rather than filtering them out.
    ///
    /// Past the cap nothing is done with what comes: no copy, no redaction, no
    /// event. An empty message keeps nothing, and only the first is logged, as
    /// `skip_empty_data` logs an empty data message (0.8.0). A device that floods
    /// stderr costs us the cap, one last event, and one for an empty message.
    fn keep(&mut self, data: &[u8], ext: u32) {
        if self.cut {
            return;
        }
        if data.is_empty() {
            if !self.empty_logged {
                self.empty_logged = true;
                tracing::warn!(
                    event = "netconf_subsystem_stderr",
                    ext,
                    bytes = data.len(),
                    cut = self.cut,
                    "the netconf subsystem sent an empty message on stderr"
                );
            }
            return;
        }
        self.cut = !append_capped(&mut self.kept, &String::from_utf8_lossy(data), MAX_STDERR);
        tracing::warn!(
            event = "netconf_subsystem_stderr",
            ext,
            bytes = data.len(),
            cut = self.cut,
            "the netconf subsystem wrote to stderr"
        );
    }

    /// Hand over what has not been handed over yet: the lines the device has
    /// ended, and at the `end` of the session the line it has not ended as well.
    /// `None` when there is nothing, or nothing but whitespace.
    fn take(&mut self, end: bool) -> Option<String> {
        let upto = if end {
            self.kept.len()
        } else {
            self.kept.rfind('\n').map_or(0, |n| n + 1)
        };
        let mut text = String::new();
        if upto > self.given {
            // The lines `given..upto` is made of, out of the whole text redacted:
            // the redaction keeps every line a line.
            let first = self.kept[..self.given].matches('\n').count();
            let new = &self.kept[self.given..upto];
            let count = new.matches('\n').count() + usize::from(!new.ends_with('\n'));
            // When the cap cut the text, the line the cut falls in, from the last line
            // break kept to the cut, is hidden whole as well (0.8.0). An empty one
            // hides nothing.
            let redacted = if self.cut {
                let cut_line = self.kept.rfind('\n').map_or(0, |n| n + 1)..self.kept.len();
                crate::redact::redact_secrets_hiding(&self.kept, &[cut_line])
            } else {
                crate::redact::redact_secrets(&self.kept)
            };
            let lines: Vec<&str> = redacted.split('\n').skip(first).take(count).collect();
            text = printable(lines.join("\n").trim());
            self.given = upto;
        }
        if self.cut && !self.cut_told {
            self.cut_told = true;
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(STDERR_CUT);
        }
        (!text.is_empty()).then_some(text)
    }
}

/// Wait for the device's answer to the subsystem request. `Ok` means the subsystem
/// is open, with any data that came before the answer.
///
/// **russh 0.66's `request_subsystem` does not wait for the answer.** With
/// `want_reply` set it queues the request and returns `Ok` at once; the device's
/// `SSH_MSG_CHANNEL_SUCCESS` or `SSH_MSG_CHANNEL_FAILURE` (RFC 4254 §5.4) arrives
/// later, on the channel, as `ChannelMsg::Success` or `ChannelMsg::Failure`. The
/// transport used to take the `Ok` for the answer. A device without NETCONF over
/// SSH refuses the subsystem and leaves the channel open, so the session was logged
/// as established, and the hello then waited out `per_rpc` for a reply that was
/// never coming — and ended as a timeout that named neither the cause nor the fix.
///
/// A failure, or the channel's EOF or close before the answer, is
/// `SubsystemUnavailable` with what the device wrote on stderr, whatever happens to
/// the connection after. A channel whose stream ends with neither before it has
/// lost the connection beneath it, which says nothing of the subsystem: that is what
/// `connection_ended` makes of it, with the text in `ssh.stderr` (0.8.0). The answer
/// is what the wait read, not what russh has learnt by then.
/// Data before the answer can only come from a subsystem that runs, so it counts as
/// open and is kept for the first `recv`; an empty data message does not count, and
/// is skipped (0.7.0).
/// The wait is bounded by the caller, as one step of the connection phase — see
/// `in_connect_phase`.
///
/// The refusal carries what the device said over SSH (0.5.13): an exit status or
/// signal that came before it, its banner, its disconnect message.
async fn await_subsystem(
    channel: &mut russh::Channel<russh::client::Msg>,
    stderr: &mut Stderr,
    said: &StdMutex<SshMessages>,
    failed: &StdMutex<Option<String>>,
    empty_data_logged: &mut bool,
) -> Result<Option<Bytes>, NetconfError> {
    // The connection ends here, so all the device wrote goes.
    let unavailable = |stderr: &mut Stderr| {
        NetconfError::Transport(TransportError::SubsystemUnavailable {
            stderr: stderr.take(true).unwrap_or_default(),
            ssh: Box::new(said_now(said)),
        })
    };
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Success) => return Ok(None),
            Some(russh::ChannelMsg::Data { data }) => {
                // An empty one is no answer, and the wait goes on.
                if !skip_empty_data(&data, empty_data_logged) {
                    return Ok(Some(Bytes::copy_from_slice(&data)));
                }
            }
            Some(russh::ChannelMsg::ExtendedData { data, ext }) => {
                stderr.keep(&data, ext);
            }
            Some(russh::ChannelMsg::Failure)
            | Some(russh::ChannelMsg::Eof)
            | Some(russh::ChannelMsg::Close) => return Err(unavailable(stderr)),
            None => {
                let mut ssh = said_now(said);
                ssh.stderr = stderr.take(true);
                return Err(connection_ended(failed, ENDED_BEFORE_SUBSYSTEM, ssh));
            }
            Some(other) => note_exit(said, &other),
        }
    }
}

/// Whether a data message from the device is skipped rather than handed on
/// (0.7.0): one with no bytes, which SSH allows. An empty read is what says the
/// peer closed, so handed on it would be read as a close. The first one a
/// transport skips is logged, and `logged` records that it was.
///
/// A separate function so the decision can be unit-tested without SSH: russh
/// sends no empty data message, so the loopback device cannot send one.
fn skip_empty_data(data: &[u8], logged: &mut bool) -> bool {
    if !data.is_empty() {
        return false;
    }
    if !*logged {
        *logged = true;
        tracing::warn!(
            event = "ssh_empty_data",
            "the device sent an empty data message — skipped"
        );
    }
    true
}

/// The next message when the channel hands one over at once — `Some` of what
/// `Channel::wait` returns, which is `None` when the channel has ended — and `None`
/// when it has none to hand over (0.8.0).
///
/// It does not wait: the receive is polled once, with a waker that does nothing,
/// and given up when it is not ready. tokio's receive takes a message off its queue
/// only in the poll that returns it, so giving it up takes nothing. tokio also
/// answers not ready when the task has used up its cooperative budget for this
/// turn; the message is then left for the read.
fn ready_message(
    channel: &mut russh::Channel<russh::client::Msg>,
) -> Option<Option<russh::ChannelMsg>> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(channel.wait()).poll(&mut cx) {
        std::task::Poll::Ready(msg) => Some(msg),
        std::task::Poll::Pending => None,
    }
}

/// The most messages `take_arrived` holds for the next read or the close (0.8.0).
/// It bounds what a device that keeps sending can put there while requests are
/// refused before they are sent: what is not taken stays on the channel, where
/// russh's own queue holds the device back.
const MAX_HELD: usize = 256;

/// The loop of `take_arrived` over the messages `next` hands over (0.8.0): the
/// data with bytes in it goes to `arrived` and every other message to `held`,
/// until `next` has none to hand over, the channel has ended, or `held` holds
/// `MAX_HELD`.
fn take_ready(
    held: &mut VecDeque<russh::ChannelMsg>,
    arrived: &mut Vec<u8>,
    mut next: impl FnMut() -> Option<Option<russh::ChannelMsg>>,
) {
    while held.len() < MAX_HELD {
        let Some(msg) = next() else {
            break;
        };
        match msg {
            Some(russh::ChannelMsg::Data { data }) if !data.is_empty() => {
                arrived.extend_from_slice(&data);
            }
            Some(other) => held.push_back(other),
            // The channel has ended, and the next read finds it so.
            None => break,
        }
    }
}

/// What a closed channel means. **If the device said something — on stderr, or over
/// SSH — THAT is the answer**: `Closed`, carrying it in `ssh` (0.5.13; `Io` with the
/// stderr before, and what it said over SSH was dropped. The stderr was part of
/// `detail` until 0.7.0). Otherwise an empty read is the signal the layer above
/// uses for «the peer hung up».
///
/// A separate function so the decision can be unit-tested without SSH, like
/// `recv_budget`.
fn close_outcome(ssh: SshMessages, failed: Option<String>) -> Result<Bytes, NetconfError> {
    if let Some(why) = failed {
        return Err(connection_failed(&why, ssh));
    }
    if ssh.is_empty() {
        return Ok(Bytes::new());
    }
    Err(NetconfError::Transport(TransportError::Closed {
        detail: "the device closed the netconf subsystem".into(),
        partial: String::new(),
        ssh: Box::new(ssh),
    }))
}

/// The `Closed` for a connection russh ended on an error (0.7.0): what russh says
/// went wrong, and what the device had said over SSH. It was reported as the peer
/// having closed, with russh's reason left behind.
fn connection_failed(why: &str, ssh: SshMessages) -> NetconfError {
    NetconfError::Transport(TransportError::Closed {
        detail: format!("the SSH connection failed: {}", printable(why)),
        partial: String::new(),
        ssh: Box::new(ssh),
    })
}

/// What `connect` says of a connection that ended during the login, when russh
/// recorded no reason (0.8.0).
const ENDED_DURING_LOGIN: &str = "the SSH connection ended during the login";
/// What `connect` says of a connection that ended before the device answered the
/// subsystem request, when russh recorded no reason (0.8.0).
const ENDED_BEFORE_SUBSYSTEM: &str =
    "the SSH connection ended while waiting for the netconf subsystem";

/// What `connect` returns for a connection that has ended (0.8.0): the
/// `connection_failed` of a read or a send when russh recorded why it ended it, and
/// otherwise `ended` with `detail`. Both carry what the device said over SSH, its
/// disconnect message among it.
fn connection_ended(
    failed: &StdMutex<Option<String>>,
    detail: &str,
    ssh: SshMessages,
) -> NetconfError {
    match failed.lock().unwrap_or_else(|p| p.into_inner()).take() {
        Some(why) => connection_failed(&why, ssh),
        None => ended(detail, ssh),
    }
}

/// Keep `data`, sent after the session was closed, up to `cap` bytes in all
/// (0.7.0). How many bytes of it were not kept. What the device sends after the
/// close used to be kept without limit.
fn keep_late(after: &mut Vec<u8>, data: &[u8], cap: usize) -> usize {
    let room = cap.saturating_sub(after.len()).min(data.len());
    after.extend_from_slice(&data[..room]);
    data.len() - room
}

/// What the `Closed` for data sent after the session was closed says: that it
/// came, and when more came than is kept, how much came and how much is kept.
fn late_detail(kept: usize, dropped: usize) -> String {
    let came = "the device sent data after the session was closed";
    if dropped == 0 {
        return came.into();
    }
    format!(
        "{came}: {} B, more than is kept — the first {kept} B are here, and the rest was \
         dropped",
        kept.saturating_add(dropped)
    )
}

/// `e` with what the device wrote on stderr put in it, when `e` is a timeout
/// (0.7.0).
fn with_stderr(e: NetconfError, said: Option<String>) -> NetconfError {
    match e {
        NetconfError::Timeout {
            op,
            limit,
            during,
            partial,
            ..
        } => NetconfError::Timeout {
            op,
            limit,
            during,
            partial,
            stderr: said.unwrap_or_default(),
        },
        other => other,
    }
}

/// The SSH+NETCONF transport: one device, one channel.
pub struct RusshTransport {
    handle: russh::client::Handle<ClientHandler>,
    channel: russh::Channel<russh::client::Msg>,
    observed_host_key: Option<String>,
    /// What the subsystem wrote on stderr, and how much of it has been handed
    /// over. It used to be discarded silently. Shared, so `check_device` can take
    /// it when its own clock drops the session that holds the transport (0.7.0).
    stderr: Arc<StdMutex<Stderr>>,
    /// Why russh ended the connection, if it did on an error — from the handler.
    failed: Failed,
    /// Data that arrived before the device answered the subsystem request, handed
    /// out by the first `recv`. See `await_subsystem`.
    pending: Option<Bytes>,
    /// The messages `take_arrived` took from the channel and did not hand over as
    /// data, in the order they came, at most `MAX_HELD` (0.8.0). `recv` and
    /// `close` take them before the channel's next message, and handle them as they
    /// handle that.
    held: VecDeque<russh::ChannelMsg>,
    /// What the device has said over SSH: its banner and disconnect message, from
    /// the handler, and the subsystem's exit status or signal, from the channel. It
    /// goes with the error a closed channel or connection brings (0.5.13).
    said: Said,
    /// Whether the device has sent EOF on the channel: from then on a wait that
    /// runs out ends in the close outcome rather than a timeout.
    eof: bool,
    /// Whether the channel has closed, so `close` has nothing more to read.
    closed: bool,
    /// Whether an empty data message from the device has been logged: once per
    /// transport — see `skip_empty_data`.
    empty_data_logged: bool,
    /// The session's limits. `per_rpc` — or `per_commit` while a commit is in
    /// flight — bounds how long a single `recv()` or `send()` may block, more tightly
    /// than russh's own `inactivity_timeout`.
    timeouts: Timeouts,
    /// Which of the two the request in flight runs under, as the session last said
    /// through `reply_budget`.
    budget: ReplyBudget,
    /// The session's hard deadline (`Timeouts::total`, with the clock started when
    /// connecting). Once reached, every further send and read is
    /// `Timeout { op: "session-ttl" }`, regardless of activity — but a read after the
    /// device's EOF, which ends in the close outcome. `close` still sends its EOF and
    /// disconnect when russh takes them at once.
    deadline: std::time::Instant,
}

/// What a [`NetconfError::Timeout`] says was going on, in `during` (0.7.0): the TCP
/// connection, the handshake, the login or opening the channel.
const WHILE_CONNECTING: &str = "while connecting";
/// The device's answer to the subsystem request.
const WHILE_OPENING_SUBSYSTEM: &str = "while waiting for the netconf subsystem";
/// A send the session's deadline refused before it began.
const BEFORE_SENDING: &str = "before the request was sent — nothing was sent";
/// A send that had begun.
const WHILE_SENDING: &str = "while the request was being sent";
/// A read.
const WHILE_WAITING: &str = "while waiting for an answer";
/// `check_device` waiting for the hello.
const WHILE_WAITING_FOR_HELLO: &str = "while waiting for the device's hello";
/// `check_device` closing the session.
const WHILE_CLOSING: &str = "while closing the session";

/// The remaining waiting budget for one read: the smaller of the per-read limit —
/// `per_rpc`, or `per_commit` during a commit — and the time left until the session
/// deadline. `None` means the deadline has passed, so there is no waiting and the
/// failure is immediate. A separate function so the logic can be unit-tested
/// without SSH.
fn recv_budget(
    per_read: std::time::Duration,
    deadline: std::time::Instant,
    now: std::time::Instant,
) -> Option<std::time::Duration> {
    if now >= deadline {
        return None;
    }
    Some(per_read.min(deadline - now))
}

/// The clock of a connection phase: when it must be done by and when the session
/// ends, with the two limits they were counted from, which a timeout reports.
#[derive(Clone, Copy)]
struct ConnectClock {
    /// `Timeouts::connect` after the phase began, or `deadline` when that sum overflows;
    /// it can lie past `deadline`, and `in_connect_phase` caps the wait there.
    connect_by: std::time::Instant,
    /// The session's deadline: `Timeouts::total` after the phase began.
    deadline: std::time::Instant,
    /// `Timeouts::connect`.
    connect: std::time::Duration,
    /// `Timeouts::total`.
    total: std::time::Duration,
}

/// Run `step`, one wait while the connection is being established, under what is
/// left of the connection phase: it ends at `clock.connect_by` — `Timeouts::connect`
/// after the phase began — and never past the session's `clock.deadline`. Running out
/// is `Timeout { op: tag }`, or `Timeout { op: "session-ttl" }` when the deadline is
/// what ran out, with the limit that ran out — `connect` or `total` — and `during`.
///
/// Every wait in `connect` and in `observe_host_key` goes through here. russh bounds
/// none of them itself, beyond an inactivity timer that restarts on activity and is
/// set to the whole TTL. Authentication and opening the channel used to wait on that timer alone: a device
/// that took the handshake and never answered the login held `connect` for the
/// whole TTL, and russh then reported the ended session as a login the device had
/// turned down, with no methods — a false «wrong password».
///
/// A phase that is already over fails before the step starts, so nothing — the
/// password included — is sent after it.
async fn in_connect_phase<T>(
    step: impl std::future::Future<Output = T>,
    clock: ConnectClock,
    tag: &'static str,
    during: &'static str,
) -> Result<T, NetconfError> {
    let lifetime_over = || NetconfError::timeout("session-ttl", clock.total, during);
    let phase_over = || NetconfError::timeout(tag, clock.connect, during);
    let now = std::time::Instant::now();
    let phase_left = clock.connect_by.saturating_duration_since(now);
    let budget = match recv_budget(phase_left, clock.deadline, now) {
        None => return Err(lifetime_over()),
        Some(left) if left.is_zero() => return Err(phase_over()),
        Some(left) => left,
    };
    timeout(budget, step).await.map_err(|_| {
        if std::time::Instant::now() >= clock.deadline {
            lifetime_over()
        } else {
            phase_over()
        }
    })
}

/// A second handle on the TCP connection beneath an SSH session that is being set
/// up, which ends the connection when it is dropped.
///
/// russh runs the session in a task of its own, and that task owns the socket.
/// Giving up on a wait — dropping the future — does not end the task, and russh
/// 0.66 offers no call that does: there is no `Handle` until the key exchange is
/// done, `Handle::disconnect` only queues a message that the task reads when no key
/// exchange is running and no data is waiting to go out, and russh keeps the task's
/// join handle to itself, which detaches the task when dropped. So the task kept the
/// connection until its inactivity timer ran out — set to the session's TTL, and
/// restarted whenever the device sends anything. A device we had given up on kept
/// its connection for the whole TTL, or longer.
///
/// netconf therefore opens the TCP connection itself, hands russh the stream, and
/// keeps a clone of the socket here. Dropping this shuts the socket down in both
/// directions: the device sees the connection end at once, and russh's task, whose
/// reads now end, finishes and closes it. [`keep`](Self::keep) hands the connection
/// over to an established session, which ends it the ordinary way.
struct Tether(Option<std::net::TcpStream>);

impl Tether {
    /// Hold `tcp`: the stream to hand russh, and the tether that can cut it.
    fn hold(tcp: tokio::net::TcpStream) -> std::io::Result<(tokio::net::TcpStream, Tether)> {
        let tcp = tcp.into_std()?;
        let clone = tcp.try_clone()?;
        Ok((tokio::net::TcpStream::from_std(tcp)?, Tether(Some(clone))))
    }

    /// Let the connection live on: close our handle on it, not the connection.
    fn keep(mut self) {
        self.0.take();
    }
}

impl Drop for Tether {
    fn drop(&mut self) {
        if let Some(tcp) = self.0.take() {
            let _ = tcp.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The TCP connection, the SSH handshake and the host key check, each a step of the
/// connection phase (see `in_connect_phase`), with the connection tethered so that
/// giving up ends it (see [`Tether`]).
///
/// The outer error is the phase running out. The inner one is russh's, for the
/// caller to classify and log; the connection is already cut by then.
async fn open_ssh(
    host: &str,
    port: u16,
    config: Arc<russh::client::Config>,
    handler: ClientHandler,
    clock: ConnectClock,
    progress: &mut Progress,
) -> Result<Result<(russh::client::Handle<ClientHandler>, Tether), russh::Error>, NetconfError> {
    progress.begin();
    let tcp = in_connect_phase(
        tokio::net::TcpStream::connect((host, port)),
        clock,
        "ssh-connect",
        WHILE_CONNECTING,
    )
    .await?;
    let (tcp, tether) = match tcp.and_then(Tether::hold) {
        Ok(held) => held,
        Err(e) => return Ok(Err(e.into())),
    };
    progress.done(CheckStep::Tcp);
    let handle = in_connect_phase(
        russh::client::connect_stream(config, tcp, handler),
        clock,
        "ssh-connect",
        WHILE_CONNECTING,
    )
    .await?;
    Ok(handle.map(|handle| (handle, tether)))
}

/// Classify a russh connect error into the right transport branch: a host key
/// discrepancy becomes `HostKey`, an algorithm or key-exchange failure becomes
/// `Negotiation`, and everything else is `Io`.
///
/// **We match on russh's TYPES, not on the text of its messages.** There used to be a
/// string matcher here, and it was wrong in three cases: `Kex` and `KexInit` render
/// as «Key exchange ...» with a space, so a search for «kex» never found them, and
/// `WrongServerSig` contains none of the keywords at all. All three landed in `Io`.
///
/// That was not cosmetic. A consumer is expected to raise its own alarm on the
/// `HostKey` branch — it is either the wrong device or a machine-in-the-middle — and
/// a negotiation failure asks the operator for something quite different from a
/// plumbing error. The wrong branch means the wrong action.
///
/// Matching on types also makes us immune to russh rewording a message in a patch
/// release; a string matcher would have broken silently.
///
/// **No message is dropped.** Every branch carries russh's own text onwards in
/// `detail` or `Io`, including the one that ends in the generic branch — through
/// the filter (0.5.13), and so in the `ssh_connect_failed` event built from it.
fn classify_connect_err(e: russh::Error, observed: Option<String>) -> NetconfError {
    let detail = russh_text(&e);
    match e {
        // The device is not the one we pinned, or it cannot prove it is itself.
        // `WrongServerSig` is as much a question of identity as a rejected key: the
        // signature over the key exchange did not hold.
        russh::Error::UnknownKey
        | russh::Error::WrongServerSig
        | russh::Error::KeyChanged { .. } => {
            // The fingerprint the device presented travels WITH the error when
            // `check_server_key` saw the key, so a consumer does not have to connect
            // again to learn who answered. russh refuses a key or a signature that
            // does not match the negotiated algorithm before that, and then there is
            // no fingerprint.
            NetconfError::Transport(TransportError::HostKey { observed, detail })
        }

        // russh gives the lists TYPED. To a client, `theirs` is exactly what the
        // device announced — the one piece of information an operator needs in front
        // of an old device that will not talk to us. It used to be `Vec::new()`.
        russh::Error::NoCommonAlgo { theirs, .. } => {
            NetconfError::Transport(TransportError::Negotiation {
                // The names as the device wrote them, made printable: russh checks
                // only that they are ASCII, and ASCII has control characters.
                offered: theirs.iter().map(|a| printable(a)).collect(),
                detail,
            })
        }

        // Key exchange never completed. We do not know which algorithm brought it
        // down — russh does not say here — but it is a negotiation failure, not a
        // broken connection.
        russh::Error::Kex | russh::Error::KexInit | russh::Error::UnknownAlgo => {
            NetconfError::Transport(TransportError::Negotiation {
                offered: Vec::new(),
                detail,
            })
        }

        // The rest is plumbing: the connection broke, time ran out, the packet was
        // malformed. The text travels on unchanged — we do not interpret it, we pass
        // it along.
        other => io_err(other),
    }
}

/// What went wrong in `err`, in the crate's own words and with nothing the device
/// wrote, for the `ssh_connect_failed` event of a connect that failed after the
/// handshake or by a timeout (0.8.0).
fn connect_failure_text(err: &NetconfError) -> String {
    match err {
        // What timed out, its limit and what was going on: not `partial`, not `stderr`.
        NetconfError::Timeout {
            op, limit, during, ..
        } => NetconfError::timeout(op, *limit, during.as_str()).to_string(),
        // What happened: not `partial`, not `ssh`.
        NetconfError::Transport(TransportError::Closed { detail, .. }) => {
            NetconfError::Transport(TransportError::Closed {
                detail: detail.clone(),
                partial: String::new(),
                ssh: Box::default(),
            })
            .to_string()
        }
        // The refusal: not `stderr`, not `ssh`.
        NetconfError::Transport(TransportError::SubsystemUnavailable { .. }) => {
            NetconfError::Transport(TransportError::SubsystemUnavailable {
                stderr: String::new(),
                ssh: Box::default(),
            })
            .to_string()
        }
        // russh's text, redacted where the transport took it in.
        NetconfError::Transport(TransportError::Io(_)) => err.to_string(),
        _ => "the SSH connection could not be established".into(),
    }
}

impl RusshTransport {
    /// The host key the device presented: on a connected transport, the one that was
    /// pinned and verified. The key to enrol comes from [`observe_host_key`]. `None`
    /// until the handler has seen it.
    pub fn observed_host_key(&self) -> Option<String> {
        self.observed_host_key.clone()
    }

    /// [`connect`](NetconfTransport::connect), recording each step it completes and
    /// the time it took (0.7.0). `connect` discards the record; [`check_device`]
    /// reads it.
    async fn connect_steps(
        opts: &ConnectOptions,
        progress: &mut Progress,
    ) -> Result<Self, NetconfError> {
        // First, before the host and username go into the log events below. Its
        // refusal is logged without them. Port 0 is refused here too (0.8.0).
        if let Err(reason) = check_target(&opts.host, Some(opts.username.as_str()))
            .and_then(|()| check_port(opts.port))
        {
            tracing::warn!(
                event = "ssh_connect_refused",
                reason = %reason,
                "the connection options were refused before connecting"
            );
            return Err(NetconfError::Transport(TransportError::InvalidOptions(
                reason,
            )));
        }

        // Every refusal below: one log line, with the host and username that have
        // passed `check_target` (0.7.0).
        let refuse = |reason: String| {
            tracing::warn!(
                event = "ssh_connect_refused",
                host = %opts.host,
                port = opts.port,
                username = %opts.username,
                reason = %reason,
                "the connection options were refused before connecting"
            );
            NetconfError::Transport(TransportError::InvalidOptions(reason))
        };

        // A legacy SSH policy is ALWAYS per device, never global, and every use should
        // be traceable. So we log which policy this connection actually runs with —
        // `LegacyJunos`, and a `Custom` that holds a legacy name, at `warn`, because
        // they are a deliberate weakening that someone should be able to see
        // afterwards. Never the password.
        let policy_name = match &opts.ssh_policy {
            SshPolicy::Modern => "modern",
            SshPolicy::LegacyJunos => "legacy-junos",
            SshPolicy::Custom { .. } => "custom",
        };
        let legacy_allowed = match &opts.ssh_policy {
            SshPolicy::Modern => false,
            SshPolicy::LegacyJunos => true,
            SshPolicy::Custom { .. } => opts.ssh_policy.holds_legacy_name(),
        };

        // BLIND TRUST-ON-FIRST-USE IS CLOSED.
        //
        // `connect()` authenticates — it **sends the network password**. Without a
        // pinned host key we do not know who answers at that address, and then the
        // password must not move. `check_server_key` used to accept any key when
        // `host_key` was `None`, and the password went out regardless.
        //
        // *Observing* a device is a different operation, and has its own path:
        // `observe_host_key()` runs key exchange and disconnects without
        // authenticating. It takes no credential parameter at all, so a password
        // cannot leak from it.
        if opts.host_key.is_none() {
            return Err(refuse(
                "no pinned host key — refusing to authenticate against an unverified \
                 device. Use observe_host_key() to fetch the fingerprint for approval first."
                    .into(),
            ));
        }

        // A pin of another form is a typing error, not a host key mismatch, so it is
        // refused here, without echoing the value (0.7.0).
        if opts
            .host_key
            .as_deref()
            .is_some_and(|pin| !is_fingerprint(pin))
        {
            return Err(refuse(
                "the pinned host key is not a fingerprint — it is SHA256: followed by 43 \
                 base64 characters, the form observe_host_key() returns. Refused before \
                 anything is sent."
                    .into(),
            ));
        }

        // A `Custom` policy holds only names netconf offers, each list at least one
        // and none twice (0.7.0); the lists then become russh's, or the name russh
        // cannot use is refused.
        opts.ssh_policy.validate().map_err(refuse)?;
        let preferred = preferred_for(&opts.ssh_policy).map_err(refuse)?;

        // The session TTL, fail-closed: the range is validated BEFORE anything
        // connects — and before the logging below (0.7.0; it came after it, and a
        // connect refused for its `Timeouts` spent the legacy warning).
        opts.timeouts.validate().map_err(refuse)?;

        // Logged after the refusals above, so a connect that is refused does not
        // spend the device's one legacy warning on nothing. A connect that gets
        // here has a pinned host key of the right form: anything else was refused
        // above.
        if !legacy_allowed {
            tracing::info!(
                event = "ssh_connect",
                host = %opts.host,
                port = opts.port,
                username = %opts.username,
                ssh_policy = policy_name,
                host_key = "pinned",
                "connecting to a device over SSH"
            );
        } else if warn_legacy_once(&opts.host) {
            // The first time for this device: the full warning.
            tracing::warn!(
                event = "ssh_connect",
                legacy = true,
                host = %opts.host,
                port = opts.port,
                username = %opts.username,
                ssh_policy = policy_name,
                host_key = "pinned",
                "LEGACY: connecting with an ssh policy that permits algorithms outside \
                 today's recommendations — a per-device opt-in, and not recommended"
            );
        } else {
            // Afterwards: still tagged `legacy`, and the word is still in the message,
            // but without the noise.
            tracing::info!(
                event = "ssh_connect",
                legacy = true,
                host = %opts.host,
                port = opts.port,
                username = %opts.username,
                ssh_policy = policy_name,
                host_key = "pinned",
                "LEGACY: connecting to a device with an ssh policy outside the current recommendation (see first warning)"
            );
        }

        // The clock of the session TTL starts HERE — when connecting, not at the
        // first RPC.
        let started = std::time::Instant::now();
        let deadline = started + opts.timeouts.total;
        // The connection phase starts on the same clock. Every wait until `connect`
        // returns ends by `connect_by`, and never past `deadline`: see
        // `in_connect_phase`. `connect` is not capped by `validate`, so one too large
        // to add simply leaves the deadline as the bound.
        let connect_by = started
            .checked_add(opts.timeouts.connect)
            .unwrap_or(deadline);
        let clock = ConnectClock {
            connect_by,
            deadline,
            connect: opts.timeouts.connect,
            total: opts.timeouts.total,
        };

        let mut config = russh::client::Config {
            // Not what bounds any wait: `in_connect_phase` bounds each one while
            // connecting, and `send` and `recv` bound theirs after that. russh's
            // inactivity clock RESETS on activity and is set once for the session's
            // whole life, so it is not the lifetime limit either — that is
            // `deadline` above. It stays at the TTL: set to `connect`, it would end
            // an established session that sat idle for that long.
            inactivity_timeout: Some(opts.timeouts.total),
            ..Default::default()
        };
        let host_key_algorithms = preferred.key.to_vec();
        config.preferred = preferred;
        let config = Arc::new(config);

        let observed = Arc::new(StdMutex::new(None));
        let said: Said = Arc::default();
        let failed = Failed::default();
        let handler = ClientHandler {
            pinned: opts.host_key.clone(),
            host_key_algorithms,
            observed: observed.clone(),
            said: said.clone(),
            failed: failed.clone(),
            banner_cut: false,
        };

        // A failure from here on that logs no result of its own: `ssh_connect_failed`,
        // the one result after `ssh_connect`, with what went wrong in the crate's own
        // words (0.8.0).
        let connect_failed = |err: NetconfError| {
            tracing::warn!(
                event = "ssh_connect_failed",
                host = %opts.host,
                port = opts.port,
                ssh_policy = policy_name,
                error = %connect_failure_text(&err),
                "SSH connection failed"
            );
            err
        };

        // The TCP connection, the handshake and the host key check. From here until
        // `connect` returns `Ok`, every way out — a phase running out, a refusal, an
        // error — drops `tether`, and the device sees the connection end.
        let (mut handle, tether) =
            open_ssh(&opts.host, opts.port, config, handler, clock, progress)
                .await
                .map_err(connect_failed)?
                // Classify: a host key pin mismatch becomes HostKey, a key exchange or
                // algorithm failure becomes Negotiation.
                .map_err(|e| {
                    // `check_server_key` has already put the fingerprint here if it got
                    // as far as seeing the key. We read it BEFORE building the error, so
                    // it travels out with it.
                    let seen = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    let err = classify_connect_err(e, seen);
                    tracing::warn!(
                        event = "ssh_connect_failed",
                        host = %opts.host,
                        port = opts.port,
                        ssh_policy = policy_name,
                        error = %err,
                        "SSH connection failed"
                    );
                    err
                })?;
        progress.done(CheckStep::Ssh);
        progress.fingerprint = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();

        // Password authentication. The cleartext is taken transiently from the
        // SecretString right before use. Our copy is wrapped in `Zeroizing` so it is
        // cleared on drop; russh makes its own owned `String` internally, which is
        // outside our control.
        let Auth::Password(secret) = &opts.auth;
        let password = zeroize::Zeroizing::new(secret.expose_str(|s| s.to_string()));
        // A failure here and below may be the device ending the connection; what it
        // said over SSH goes with it (0.5.13).
        let authed = in_connect_phase(
            handle.authenticate_password(opts.username.as_str(), password.as_str()),
            clock,
            "ssh-connect",
            WHILE_CONNECTING,
        )
        .await
        .map_err(connect_failed)?
        .map_err(|e| connect_failed(ended(e, said_now(&said))))?;
        if let russh::client::AuthResult::Failure {
            remaining_methods,
            partial_success,
        } = &authed
        {
            // russh gives a failure that names no method in two cases: the device
            // answered so, or named only methods russh does not know, and russh then
            // ends its session with `NoAuthMethod`; or the session ended before the
            // device answered. Either way the session is over, and its result says
            // which (0.8.0): `NoAuthMethod` is the device's rejection, and anything
            // else is a connection that ended, which judged no password and is not
            // `AuthRejected`.
            if remaining_methods.is_empty() && !*partial_success {
                let end = in_connect_phase(&mut handle, clock, "ssh-connect", WHILE_CONNECTING)
                    .await
                    .map_err(connect_failed)?;
                if !matches!(end, Err(russh::Error::NoAuthMethod)) {
                    return Err(connect_failed(connection_ended(
                        &failed,
                        ENDED_DURING_LOGIN,
                        said_now(&said),
                    )));
                }
            }
            // The device's own words, not ours. See `TransportError::AuthRejected`.
            let methods: Vec<String> = remaining_methods.iter().map(String::from).collect();
            let named = methods.join(", ");
            let rejected = TransportError::AuthRejected {
                username: opts.username.clone(),
                remaining_methods: methods,
                partial_success: *partial_success,
            };
            tracing::warn!(
                event = "ssh_auth_failed",
                host = %opts.host,
                username = %opts.username,
                partial_success = *partial_success,
                remaining_methods = %named,
                "{rejected}"
            );
            return Err(NetconfError::Transport(rejected));
        }
        progress.done(CheckStep::Login);

        let mut channel = in_connect_phase(
            handle.channel_open_session(),
            clock,
            "ssh-connect",
            WHILE_CONNECTING,
        )
        .await
        .map_err(connect_failed)?
        .map_err(|e| connect_failed(ended(e, said_now(&said))))?;
        // The `netconf` subsystem on the SSH session (RFC 6242). The port is SSH's own
        // and lives in `opts.port`; it does not belong here. The request is queued,
        // not answered: the device's answer is read here, and the session is
        // established only once it is a yes.
        let mut stderr = Stderr::new();
        let mut empty_data_logged = false;
        let answer = in_connect_phase(
            async {
                channel
                    .request_subsystem(true, "netconf")
                    .await
                    .map_err(|e| ended(e, said_now(&said)))?;
                await_subsystem(
                    &mut channel,
                    &mut stderr,
                    &said,
                    &failed,
                    &mut empty_data_logged,
                )
                .await
            },
            clock,
            "ssh-subsystem",
            WHILE_OPENING_SUBSYSTEM,
        )
        .await;
        // A device that wrote why and then never answered: the attempt ends here,
        // so all it wrote goes with the timeout (0.7.0).
        let pending = match answer {
            Ok(answer) => answer.map_err(connect_failed)?,
            Err(e) => return Err(connect_failed(with_stderr(e, stderr.take(true)))),
        };
        progress.done(CheckStep::Netconf);

        let observed_host_key = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();
        tracing::info!(
            event = "ssh_session_established",
            host = %opts.host,
            username = %opts.username,
            ssh_policy = policy_name,
            "SSH session up, NETCONF subsystem opened"
        );
        // Established: from here the session ends the connection, through `close`.
        tether.keep();
        Ok(RusshTransport {
            handle,
            channel,
            observed_host_key,
            stderr: Arc::new(StdMutex::new(stderr)),
            failed,
            pending,
            held: VecDeque::new(),
            said,
            eof: false,
            closed: false,
            empty_data_logged,
            timeouts: opts.timeouts,
            budget: ReplyBudget::PerRpc,
            deadline,
        })
    }
}

/// How far a connection has come, and how long each step took (0.7.0) — see
/// [`check_device`].
#[derive(Default)]
struct Progress {
    /// When the step in progress began. `None` until the connection is started:
    /// what `connect` refuses before that has checked nothing.
    mark: Option<std::time::Instant>,
    /// The steps completed, in order, each with the time it took.
    steps: Vec<(CheckStep, std::time::Duration)>,
    /// The fingerprint of the host key the device presented, once the handshake
    /// has gone through.
    fingerprint: Option<String>,
}

impl Progress {
    /// The connection is started: the first step is in progress from now.
    fn begin(&mut self) {
        self.mark = Some(std::time::Instant::now());
    }

    /// `step` is completed; the next one is in progress from now.
    fn done(&mut self, step: CheckStep) {
        let now = std::time::Instant::now();
        let took = self.mark.map_or_else(Default::default, |mark| now - mark);
        self.steps.push((step, took));
        self.mark = Some(now);
    }
}

/// Devices we have already warned about legacy use for.
static WARNED_LEGACY: StdMutex<Option<std::collections::BTreeSet<String>>> = StdMutex::new(None);

/// `true` the first time this device is connected to under a legacy policy, and
/// `false` afterwards. One warning is enough: every later event still carries the
/// `legacy` tag, so the use stays visible. If the lock fails we warn once too often
/// rather than stay silent.
fn warn_legacy_once(host: &str) -> bool {
    match WARNED_LEGACY.lock() {
        Ok(mut guard) => guard
            .get_or_insert_with(std::collections::BTreeSet::new)
            .insert(host.to_string()),
        Err(_) => true,
    }
}

/// The preferred algorithms for `policy`: its names as russh's types, in its order,
/// with the request for strict key exchange last (0.7.0).
///
/// russh's `Preferred::DEFAULT` has `ssh-rsa`, but no SHA-1 key exchange and no CBC
/// or 3DES, and **fails against older releases**, so the lists are set explicitly,
/// from the names in `transport.rs`.
///
/// `LegacyJunos` is a **superset**: the modern algorithms come first and the legacy
/// ones form the tail. SSH uses the first algorithm in the client's list that the
/// device also has, so a modern device uses modern algorithms regardless. That is why
/// the policy is *permitting* rather than *preferring*.
///
/// A known limit of the library beneath us: russh 0.66 has no `hmac-md5`. A device
/// offering ONLY that cannot be reached through this transport at all, and would need
/// a different SSH implementation behind the same trait.
///
/// It takes a policy that has passed [`SshPolicy::validate`]. A name russh has no
/// type for is an error that names it, never skipped.
fn preferred_for(policy: &SshPolicy) -> Result<russh::Preferred, String> {
    use russh::keys::{Algorithm, EcdsaCurve, HashAlg};
    use russh::{cipher, kex, mac};

    /// `names` as russh's type, in the same order. A name `lookup` has no value for
    /// is an error naming it and the list.
    fn convert<T>(
        names: &[&str],
        kinds: &str,
        lookup: impl Fn(&str) -> Option<T>,
    ) -> Result<Vec<T>, String> {
        names
            .iter()
            .map(|name| {
                lookup(name).ok_or_else(|| {
                    format!(
                        "SshPolicy: «{}» is not one of the {kinds} this SSH library can use",
                        printable(name)
                    )
                })
            })
            .collect()
    }

    // The eight host key names netconf offers, matched one by one: `Algorithm`'s
    // `FromStr` takes any `name@domain` it does not know as `Other`.
    let host_key = |name: &str| match name {
        "ssh-ed25519" => Some(Algorithm::Ed25519),
        "ecdsa-sha2-nistp256" => Some(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }),
        "ecdsa-sha2-nistp384" => Some(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        }),
        "ecdsa-sha2-nistp521" => Some(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        }),
        "rsa-sha2-512" => Some(Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        }),
        "rsa-sha2-256" => Some(Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }),
        "ssh-rsa" => Some(Algorithm::Rsa { hash: None }),
        "ssh-dss" => Some(Algorithm::Dsa),
        _ => None,
    };

    let names = policy.algorithm_names();
    let mut kex = convert(&names.kex, "key exchanges", |name| {
        kex::Name::try_from(name).ok()
    })?;
    // Not an algorithm: it asks the device for strict key exchange, the
    // countermeasure to the Terrapin attack (CVE-2023-48795), and has an effect
    // only when the device supports it.
    kex.push(kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT);
    let key = convert(&names.hostkey, "host key algorithms", host_key)?;
    let cipher = convert(&names.cipher, "ciphers", |name| {
        cipher::Name::try_from(name).ok()
    })?;
    let mac = convert(&names.mac, "MACs", |name| mac::Name::try_from(name).ok())?;

    Ok(russh::Preferred {
        kex: kex.into(),
        key: key.into(),
        // No host certificate algorithm is advertised under any policy, whatever
        // russh's default (0.6.1): the pin is a key, and `check_server_key` refuses
        // a certificate.
        host_key_certificates: std::borrow::Cow::Borrowed(&[]),
        cipher: cipher.into(),
        mac: mac.into(),
        ..russh::Preferred::default()
    })
}

impl RusshTransport {
    /// What the device has said over SSH, with what it wrote on stderr and has not
    /// been handed over yet (0.7.0): the lines it has ended, and at the `end` of
    /// the session the rest.
    fn said(&mut self, end: bool) -> SshMessages {
        let mut ssh = said_now(&self.said);
        ssh.stderr = self
            .stderr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(end);
        ssh
    }

    /// Why russh ended the connection, if it did on an error, logged as it is
    /// reported (0.7.0). Once: the next call finds the connection closed.
    fn failed(&mut self) -> Option<String> {
        let why = self
            .failed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()?;
        tracing::warn!(
            event = "ssh_session_failed",
            error = %printable(&why),
            "the SSH connection failed"
        );
        Some(why)
    }

    /// What a read that finds the channel ended reports — see `close_outcome`.
    fn ended_read(&mut self) -> Result<Bytes, NetconfError> {
        let failed = self.failed();
        close_outcome(self.said(true), failed)
    }

    /// A `Timeout` for `op`, after `limit` ran out `during` what it says, with what
    /// the device wrote on stderr (0.7.0). The session goes on, so it is the lines
    /// the device has ended.
    fn timed_out(
        &mut self,
        op: &'static str,
        limit: std::time::Duration,
        during: &'static str,
    ) -> NetconfError {
        let said = self
            .stderr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(false);
        with_stderr(NetconfError::timeout(op, limit, during), said)
    }
}

#[async_trait]
impl NetconfTransport for RusshTransport {
    async fn connect(opts: &ConnectOptions) -> Result<Self, NetconfError> {
        Self::connect_steps(opts, &mut Progress::default()).await
    }

    fn reply_budget(&mut self, budget: ReplyBudget) {
        self.budget = budget;
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), NetconfError> {
        // The same budget as a read: the smaller of the per-read limit and what is
        // left of the session. A device that stops reading fills the SSH window, and
        // `channel.data` then waits for space that never comes. Before, only
        // russh's inactivity timer bounded that wait — and it is set to the whole
        // TTL, so a stuck send held the session for its entire lifetime.
        let per_read = self.timeouts.per_read(self.budget);
        let Some(budget) = recv_budget(per_read, self.deadline, std::time::Instant::now()) else {
            return Err(self.timed_out("session-ttl", self.timeouts.total, BEFORE_SENDING));
        };
        // &[u8] implements AsyncRead, so russh sends it as channel data. A send that
        // fails has found the channel or the connection gone; what the device said
        // over SSH goes with it (0.5.13), and what it wrote on stderr (0.7.0).
        match timeout(budget, self.channel.data(bytes)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => match self.failed() {
                Some(why) => Err(connection_failed(&why, self.said(true))),
                None => Err(ended(e, self.said(true))),
            },
            Err(_) if std::time::Instant::now() >= self.deadline => {
                Err(self.timed_out("session-ttl", self.timeouts.total, WHILE_SENDING))
            }
            Err(_) => Err(self.timed_out("rpc-send", per_read, WHILE_SENDING)),
        }
    }

    fn take_stderr(&mut self) -> Option<String> {
        self.stderr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(false)
    }

    /// All that is left, the line the device has not ended included: the session
    /// ends here, so nothing more can come (0.8.0).
    fn take_stderr_at_end(&mut self, _ending: Ending) -> Option<String> {
        self.stderr
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(true)
    }

    /// The data among the messages the channel hands over at once, and the data
    /// that came before the subsystem was answered, if a read has not taken it
    /// (0.8.0). No wait, no time limit spent, nothing sent. Every other message —
    /// stderr, the EOF, an exit status or signal, the close, an empty data message
    /// — is held, in order, for `recv` or `close`, which handle it as they handle
    /// a message from the channel, before the channel's next one. Once
    /// `MAX_HELD` messages are held, nothing more is taken from the channel: the
    /// rest waits there for the next read or the close.
    fn take_arrived(&mut self, _before: BeforeRequest) -> Vec<u8> {
        let mut arrived = self
            .pending
            .take()
            .map(|data| data.to_vec())
            .unwrap_or_default();
        let channel = &mut self.channel;
        take_ready(&mut self.held, &mut arrived, || ready_message(channel));
        arrived
    }

    async fn recv(&mut self) -> Result<Bytes, NetconfError> {
        // One clock for the whole read (0.7.0). The limit used to start again for
        // every message on the channel, and the ones that carry no data — stderr,
        // an exit status — do not end the read: a device that kept sending those
        // held one read until the session's deadline.
        let per_read = self.timeouts.per_read(self.budget);
        // A limit too large to add leaves the deadline as the bound, as for
        // `connect` (0.8.0): `validate` takes any `per_rpc`.
        let read_by = std::time::Instant::now()
            .checked_add(per_read)
            .unwrap_or(self.deadline);
        loop {
            // Both the per-read deadline AND the session deadline: never wait longer
            // than the smaller of what is left of the per-read limit — `per_rpc`, or
            // `per_commit` during a commit — and the remaining TTL. A device that
            // stops answering part-way through an RPC does not hang us, and a
            // session lives never past its total lifetime, regardless of activity.
            let now = std::time::Instant::now();
            let left = recv_budget(read_by.saturating_duration_since(now), self.deadline, now);
            let budget = match left {
                Some(left) if !left.is_zero() => left,
                // After the device's EOF, the wait for what follows it ends in the
                // close outcome, however it ends.
                _ if self.eof => return self.ended_read(),
                Some(_) => return Err(self.timed_out("rpc-recv", per_read, WHILE_WAITING)),
                None => {
                    return Err(self.timed_out("session-ttl", self.timeouts.total, WHILE_WAITING));
                }
            };
            if let Some(data) = self.pending.take() {
                return Ok(data);
            }
            // What `take_arrived` held comes before the channel's next message (0.8.0).
            let msg = match self.held.pop_front() {
                Some(msg) => Ok(Some(msg)),
                None => timeout(budget, self.channel.wait()).await,
            };
            let msg = match msg {
                Ok(msg) => msg,
                Err(_) if self.eof => {
                    return self.ended_read();
                }
                Err(_) if std::time::Instant::now() >= self.deadline => {
                    return Err(self.timed_out("session-ttl", self.timeouts.total, WHILE_WAITING));
                }
                Err(_) => return Err(self.timed_out("rpc-recv", per_read, WHILE_WAITING)),
            };
            match msg {
                // An empty one is not the peer closing: the read goes on, on the same
                // clock.
                Some(russh::ChannelMsg::Data { data }) => {
                    if skip_empty_data(&data, &mut self.empty_data_logged) {
                        continue;
                    }
                    return Ok(Bytes::copy_from_slice(&data));
                }
                // **stderr from the subsystem — never discarded.** This is where Junos
                // puts its explanation when something is wrong with the subsystem
                // itself, and it is often the only text that says WHY. It used to be
                // ignored, so a device that explained itself and then hung up left the
                // operator with «peer closed before a complete message» and nothing
                // else. See `Stderr`.
                Some(russh::ChannelMsg::ExtendedData { data, ext }) => {
                    self.stderr
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .keep(&data, ext);
                    continue;
                }
                // The device's EOF: it sends no more data, but what follows it is
                // still read (0.5.13) — the subsystem's exit status and signal, which
                // an SSH server may send after its EOF, and the close. Data that
                // comes all the same is handed on like any other; it used to be
                // dropped, and `recv` returned at the EOF before any of it came.
                Some(russh::ChannelMsg::Eof) => {
                    self.eof = true;
                    continue;
                }
                Some(russh::ChannelMsg::Close) | None => {
                    self.closed = true;
                    return self.ended_read();
                }
                Some(other) => {
                    note_exit(&self.said, &other);
                    continue;
                }
            }
        }
    }

    /// Send EOF on the channel, read what the device sends until it closes the
    /// channel, then disconnect — and return what the device said over SSH
    /// (0.5.13).
    ///
    /// The EOF ends the subsystem's input, and the device ends the subsystem: its
    /// exit status or signal, and its close, are read here, so they are not lost.
    /// The EOF, the wait and the disconnect run on one clock, bounded by `per_rpc`
    /// and the session's deadline, as a read is. russh puts the EOF and the
    /// disconnect on a queue its own task takes them from, and a task that waits to
    /// write to a device that does not read takes nothing: what the queue has not
    /// taken when the clock runs out is given up, as the wait is (0.8.0). Once it
    /// has run out, they still go when the queue takes them at once. A device that
    /// keeps the channel open past it is disconnected all the same. Data the device
    /// sends after the session is over is no answer to anything, and is returned
    /// as `Closed`, in `partial`, rather than dropped.
    ///
    /// russh fails the EOF and the disconnect with `SendError` only when the SSH
    /// connection has already ended — the device ended it first, which after
    /// `<close-session/>` it may. There is nothing to send them on then, and
    /// nothing from the device in the failure: what it said is in what is
    /// returned. Any other failure is returned, with what the device said. Both used
    /// to be ignored.
    async fn close(mut self) -> Result<SshMessages, NetconfError> {
        // One clock for all of it, as for a read: the wait (0.7.0), and the EOF and
        // the disconnect (0.8.0). A limit too large to add leaves the deadline as the
        // bound (0.8.0).
        let closed_by = std::time::Instant::now()
            .checked_add(self.timeouts.per_read(ReplyBudget::PerRpc))
            .unwrap_or(self.deadline);
        // What is left of it for the EOF and the disconnect, zero once it has run
        // out: `timeout` tries what it is given before it looks at the time, so a
        // message the queue takes at once still goes.
        let until = closed_by.min(self.deadline);
        let left = move || until.saturating_duration_since(std::time::Instant::now());
        // Data from the device after the session was over.
        let mut late = None;
        if !self.closed {
            match timeout(left(), self.channel.eof()).await {
                Ok(Ok(())) | Ok(Err(russh::Error::SendError)) => {}
                Ok(Err(e)) => return Err(ended(e, self.said(true))),
                // Not taken in time: the wait below has no time left either.
                Err(_) => {}
            }
            // What comes after the close is kept up to the size of one message.
            let (mut after, mut dropped) = (Vec::new(), 0_usize);
            loop {
                let now = std::time::Instant::now();
                let left =
                    recv_budget(closed_by.saturating_duration_since(now), self.deadline, now);
                let Some(budget) = left.filter(|left| !left.is_zero()) else {
                    break;
                };
                // What `take_arrived` held comes before the channel's next message
                // (0.8.0).
                let msg = match self.held.pop_front() {
                    Some(msg) => Ok(Some(msg)),
                    None => timeout(budget, self.channel.wait()).await,
                };
                match msg {
                    Err(_) | Ok(None) | Ok(Some(russh::ChannelMsg::Close)) => break,
                    Ok(Some(russh::ChannelMsg::Data { data })) => {
                        let lost = keep_late(&mut after, &data, DEFAULT_MAX_MESSAGE);
                        dropped = dropped.saturating_add(lost);
                    }
                    Ok(Some(russh::ChannelMsg::ExtendedData { data, ext })) => {
                        self.stderr
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .keep(&data, ext);
                    }
                    Ok(Some(other)) => note_exit(&self.said, &other),
                }
            }
            if !after.is_empty() {
                late = Some(NetconfError::Transport(TransportError::Closed {
                    detail: late_detail(after.len(), dropped),
                    partial: crate::wire::bytes_as_text(&after),
                    ssh: Box::new(self.said(true)),
                }));
            }
        }
        let disconnect = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "");
        let disconnected = match timeout(left(), disconnect).await {
            // Not taken in time: given up, as the wait is.
            Ok(Ok(())) | Ok(Err(russh::Error::SendError)) | Err(_) => None,
            Ok(Err(e)) => Some(ended(e, self.said(true))),
        };
        tracing::info!(event = "ssh_session_closed", "SSH session closed");
        match (late, disconnected) {
            (None, None) => Ok(self.said(true)),
            (Some(e), None) | (None, Some(e)) => Err(e),
            (Some(e), Some(d)) => Err(NetconfError::CleanupFailed {
                error: Box::new(e),
                cleanup: vec![("disconnect", d)],
            }),
        }
    }
}

/// Observe a device's host key **without authenticating** — the enrollment step.
///
/// Enrollment has an ordering trap: we must not send a password to a device we have
/// not verified, but we cannot verify the device without having seen its host key.
/// Taken seriously, that trap means enrollment can never complete — and in practice
/// it becomes trust-on-first-use anyway.
///
/// The way out is in SSH itself: **the host key is presented during key exchange,
/// before authentication.** This function therefore runs key exchange, reads the
/// fingerprint and disconnects. It takes **no credential parameter at all**, so a
/// password being unable to leak from here is a property of the signature rather than
/// a rule someone has to remember.
///
/// It runs under `timeouts` as [`RusshTransport::connect`] does (0.5.9): they are
/// validated the same way, and the TCP connection and key exchange end within
/// `connect`, counted from the start, and never past `total`. Running out is
/// `Timeout { op: "ssh-connect" }`, or `Timeout { op: "session-ttl" }` when `total` is what ran
/// out. A host, policy or `timeouts` it refuses before connecting is
/// `Transport(InvalidOptions)` (0.7.0), and so is port 0 (0.8.0).
///
/// It pins nothing. It *returns* a fingerprint; the step from observed to approved
/// belongs to the consumer, and requires a person.
pub async fn observe_host_key(
    host: &str,
    port: u16,
    ssh_policy: &SshPolicy,
    timeouts: &crate::transport::Timeouts,
) -> Result<String, NetconfError> {
    // First, before the host goes into the log events below. Its refusal is
    // logged without it. Port 0 is refused here too (0.8.0).
    if let Err(reason) = check_target(host, None).and_then(|()| check_port(port)) {
        tracing::warn!(
            event = "ssh_host_key_probe_refused",
            reason = %reason,
            "the host key probe was refused before connecting"
        );
        return Err(NetconfError::Transport(TransportError::InvalidOptions(
            reason,
        )));
    }

    let policy_name = match ssh_policy {
        SshPolicy::Modern => "modern",
        SshPolicy::LegacyJunos => "legacy-junos",
        SshPolicy::Custom { .. } => "custom",
    };

    // Every refusal below: one log line, with the host that has passed
    // `check_target` (0.7.0).
    let refuse = |reason: String| {
        tracing::warn!(
            event = "ssh_host_key_probe_refused",
            host = %host,
            port,
            reason = %reason,
            "the host key probe was refused before connecting"
        );
        NetconfError::Transport(TransportError::InvalidOptions(reason))
    };

    // The refusals `connect()` makes, for what the probe uses, before anything goes
    // on the wire.
    ssh_policy.validate().map_err(refuse)?;
    let preferred = preferred_for(ssh_policy).map_err(refuse)?;

    // The same limits as `connect()`, on the same clock: the frame is validated
    // before anything connects, and the probe is a connection phase like the one in
    // `connect()` — it ends `connect` after it began, and never past `total`. It used
    // to take `connect` alone, unvalidated: `total` did not bound it, and a `connect`
    // of any size was waited out in full.
    timeouts.validate().map_err(refuse)?;
    let started = std::time::Instant::now();
    let deadline = started + timeouts.total;
    let connect_by = started.checked_add(timeouts.connect).unwrap_or(deadline);
    let clock = ConnectClock {
        connect_by,
        deadline,
        connect: timeouts.connect,
        total: timeouts.total,
    };

    // After the refusals above, so it is logged only for a probe that goes on the
    // wire (0.7.0).
    tracing::info!(
        event = "ssh_host_key_probe",
        host = %host,
        port,
        ssh_policy = policy_name,
        "observing host key without authentication (enrollment)"
    );

    let mut config = russh::client::Config {
        // Not what bounds the probe: `in_connect_phase` does. It is set no longer
        // than the phase can last, so nothing of the probe outlives it.
        inactivity_timeout: Some(timeouts.connect.min(timeouts.total)),
        ..Default::default()
    };
    let host_key_algorithms = preferred.key.to_vec();
    config.preferred = preferred;

    let observed = Arc::new(StdMutex::new(None));
    let handler = ClientHandler {
        // No pin: we are here precisely because there is none. With one, a probe would
        // be pointless — a differing key already stops the connection.
        pinned: None,
        host_key_algorithms,
        observed: observed.clone(),
        // The probe ends before the login, so there is nothing for the device to say.
        said: Arc::default(),
        failed: Failed::default(),
        banner_cut: false,
    };

    // Every way out of the probe drops `tether`, and the device sees the connection
    // end at once — when it gives up, and when it has what it came for.
    let (handle, tether) = open_ssh(
        host,
        port,
        Arc::new(config),
        handler,
        clock,
        &mut Progress::default(),
    )
    .await?
    .map_err(|e| {
        let seen = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let err = classify_connect_err(e, seen);
        tracing::warn!(
            event = "ssh_host_key_probe_failed",
            host = %host,
            port,
            ssh_policy = policy_name,
            error = %err,
            "could not observe host key"
        );
        err
    })?;

    let fp = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();
    // Disconnect at once. We have what we came for, and an open unauthenticated
    // connection has no reason to stay up.
    drop(handle);
    drop(tether);

    let fp = fp.ok_or_else(|| {
        NetconfError::Transport(TransportError::Io(
            "the SSH connection yielded no host key to observe".into(),
        ))
    })?;
    tracing::info!(
        event = "ssh_host_key_observed",
        host = %host,
        port,
        fingerprint = %fp,
        "host key observed — the consumer must have a human approve it"
    );
    Ok(fp)
}

/// A step of [`check_device`], in the order they are taken (0.7.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckStep {
    /// The TCP connection: the device is reachable.
    Tcp,
    /// The SSH handshake and the host key check: it is the device that was pinned.
    Ssh,
    /// The login: the device lets the user in.
    Login,
    /// The channel and the `netconf` subsystem: NETCONF over SSH is there.
    Netconf,
    /// The hello exchange: the NETCONF service answers.
    Hello,
    /// One request and its reply — `<close-session/>`, answered without an error or
    /// ended by the device without a word: the device handles a request.
    Request,
}

impl std::fmt::Display for CheckStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CheckStep::Tcp => "the TCP connection",
            CheckStep::Ssh => "the SSH handshake and host key",
            CheckStep::Login => "the login",
            CheckStep::Netconf => "the NETCONF subsystem",
            CheckStep::Hello => "the hello",
            CheckStep::Request => "the request",
        })
    }
}

/// What a [`DeviceCheck`] comes to, in one word (0.7.0) — see
/// [`DeviceCheck::verdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// Every step answered, in less than a tenth of the time the check was given.
    Ok,
    /// Every step answered, in less than half of the time.
    Slow,
    /// Every step answered, and it took half of the time or more.
    VerySlow,
    /// The device was reached, and a step after that did not answer or was refused.
    Dead,
    /// No TCP connection: the device, or the network to it, is not there.
    NoContact,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Verdict::Ok => "ok",
            Verdict::Slow => "a bit slow",
            Verdict::VerySlow => "very slow",
            Verdict::Dead => "dead",
            Verdict::NoContact => "no contact",
        })
    }
}

/// What [`check_device`] found (0.7.0): every step it took with the time it took,
/// where it stopped and why, and what the device showed on the way.
///
/// The report is always whole. How much of it to read is the consumer's choice:
///
/// - **One word:** [`verdict`](Self::verdict).
/// - **One line:** [`summary`](Self::summary) — the verdict, the time, and where
///   and why it stopped.
/// - **Everything:** `Display` writes the summary and a line for each step and
///   each thing the device showed; the same is there as data in
///   [`steps`](Self::steps), [`stopped`](Self::stopped) and the rest.
#[derive(Debug)]
pub struct DeviceCheck {
    limit: std::time::Duration,
    steps: Vec<(CheckStep, std::time::Duration)>,
    stopped: Option<(CheckStep, std::time::Duration, NetconfError)>,
    fingerprint: Option<String>,
    capabilities: Vec<String>,
    session_id: Option<u64>,
    banner: Option<String>,
    stderr: Option<String>,
}

impl DeviceCheck {
    /// The check in one word. Every step answered: `Ok` in less than a tenth of
    /// [`limit`](Self::limit), `Slow` in less than half of it, `VerySlow` otherwise.
    /// A step stopped: `NoContact` when it was the TCP connection, `Dead` when it
    /// was any step after it.
    ///
    /// The bounds follow the time limit the check was given, not fixed seconds: a
    /// consumer that wants «slow» to mean something else gives another limit.
    pub fn verdict(&self) -> Verdict {
        match &self.stopped {
            Some((CheckStep::Tcp, ..)) => Verdict::NoContact,
            Some(_) => Verdict::Dead,
            None => {
                let elapsed = self.elapsed();
                if elapsed * 10 < self.limit {
                    Verdict::Ok
                } else if elapsed * 2 < self.limit {
                    Verdict::Slow
                } else {
                    Verdict::VerySlow
                }
            }
        }
    }

    /// The check in one line: the verdict and the time it took, and when a step
    /// stopped, which one and the error it stopped with.
    pub fn summary(&self) -> String {
        let seconds = |d: std::time::Duration| format!("{:.3}s", d.as_secs_f64());
        let verdict = self.verdict();
        let limit = seconds(self.limit);
        match &self.stopped {
            None => format!(
                "{verdict} — every step answered, in {} of {limit}",
                seconds(self.elapsed())
            ),
            Some((step, _, error)) => format!(
                "{verdict} — stopped at {step} after {} of {limit}: {error}",
                seconds(self.elapsed())
            ),
        }
    }

    /// The time the whole check took, a step that stopped included.
    pub fn elapsed(&self) -> std::time::Duration {
        let stopped = self.stopped.as_ref().map_or_else(Default::default, |s| s.1);
        self.steps
            .iter()
            .map(|(_, took)| *took)
            .sum::<std::time::Duration>()
            + stopped
    }

    /// The time the check was given: `Timeouts::connect` of the options it ran
    /// with.
    pub fn limit(&self) -> std::time::Duration {
        self.limit
    }

    /// The steps that answered, in the order they were taken, each with the time it
    /// took.
    pub fn steps(&self) -> &[(CheckStep, std::time::Duration)] {
        &self.steps
    }

    /// The step that did not answer or was refused, with the error it stopped with
    /// — the error `connect` or the session would have returned, the device's own
    /// words in it, redacted; at a hello the check cannot use, without the
    /// [`WithStderr`](NetconfError::WithStderr) around it, whose text is in
    /// [`stderr`](Self::stderr) (0.8.0). `None` when every step answered.
    pub fn stopped(&self) -> Option<(CheckStep, &NetconfError)> {
        self.stopped.as_ref().map(|(step, _, error)| (*step, error))
    }

    /// The fingerprint of the host key the device presented, when the handshake
    /// got far enough to see it.
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// The capabilities of the device's hello. Empty when the check stopped before
    /// it.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// The session id of the device's hello, when it sent one.
    pub fn session_id(&self) -> Option<u64> {
        self.session_id
    }

    /// The banner the device showed before the login, when the check ran to its
    /// end and the device showed one. Redacted, as everything the device says is
    /// before a policy is bound.
    pub fn banner(&self) -> Option<&str> {
        self.banner.as_deref()
    }

    /// What the device wrote on the subsystem's stderr during the check and the
    /// error of [`stopped`](Self::stopped) does not carry, when it wrote something.
    /// When the check ran to its end, that is all of it: a device that answers
    /// every step can still be saying that something is wrong. When the check
    /// stopped at the hello with an error that has no place for the text — a hello
    /// it cannot use — it is the text, the line the device had not ended included
    /// (0.8.0). When it stopped otherwise, the text is in the error — but for a
    /// check that ran out of its own time while closing after the device ended the
    /// session without answering: what the device wrote as it ended is in neither.
    /// Redacted and printable — see [`SshMessages::stderr`].
    pub fn stderr(&self) -> Option<&str> {
        self.stderr.as_deref()
    }
}

impl std::fmt::Display for DeviceCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.summary())?;
        for (step, took) in &self.steps {
            write!(f, "\n  {step}: {:.3}s", took.as_secs_f64())?;
        }
        if let Some((step, took, _)) = &self.stopped {
            write!(f, "\n  {step}: stopped after {:.3}s", took.as_secs_f64())?;
        }
        if let Some(fingerprint) = &self.fingerprint {
            write!(f, "\n  host key: {}", printable(fingerprint))?;
        }
        if let Some(id) = self.session_id {
            write!(f, "\n  session id: {id}")?;
        }
        if !self.capabilities.is_empty() {
            write!(f, "\n  capabilities: {}", self.capabilities.join(" "))?;
        }
        if let Some(banner) = &self.banner {
            write!(f, "\n  banner: {}", printable(banner))?;
        }
        if let Some(stderr) = &self.stderr {
            write!(f, "\n  stderr: {stderr}")?;
        }
        Ok(())
    }
}

/// Check that a device is there and answers NETCONF (0.7.0), and say how far a
/// connection gets and how long each step takes.
///
/// **It is the tool for after a timeout.** A request that timed out says the device
/// has a problem, and not which: gone from the network, a login that hangs, a
/// NETCONF service that does not answer. A `Timeout` from `connect` does not say it
/// either — the TCP connection, the handshake, the login and the channel share one
/// time limit and one name. This function takes the steps one by one and reports on
/// each. The crate never runs it by itself, and decides nothing from it: the
/// consumer does.
///
/// It takes what a connection takes, and does what one does: the TCP connection,
/// the SSH handshake with the host key check, the login, the `netconf` subsystem,
/// the hello exchange, and one request — `<close-session/>`, done when the close
/// ends without an error. That is one connection, one login and one NETCONF session,
/// opened and closed: no configuration is read and no command is run, and no policy
/// is needed. Lighter still is [`observe_host_key`], which stops before the login.
///
/// **One clock.** The whole check runs within `Timeouts::connect`, counted from
/// when it starts, and never past `total`; a short limit makes a quick check. A
/// step that runs out of it is the step the check stopped at. At the hello and the
/// request, its `Timeout` carries what the device wrote on stderr (0.7.0).
///
/// **Always a report.** Once the connection is started, what comes back is a
/// [`DeviceCheck`], whether every step answered or one stopped — the step, and the
/// error `connect` would have returned, are in it; at a hello the check cannot
/// use, what the device wrote on stderr is in [`DeviceCheck::stderr`] rather than
/// around the error (0.8.0). `Err` is only what `connect` refuses before anything
/// is connected, as `Transport(InvalidOptions)` — no pinned host key or one that is
/// not a fingerprint, a `Custom` policy that breaks its rules, time limits out of
/// range, a host or username that cannot be right, port 0 (0.8.0): then nothing was
/// checked.
///
/// **Nothing is left behind.** The connection is ended when the check is over,
/// however it ended.
pub async fn check_device(opts: &ConnectOptions) -> Result<DeviceCheck, NetconfError> {
    use crate::session::{NetconfSession, redact_content};

    let limit = opts.timeouts.connect;
    let mut progress = Progress::default();
    let mut check = DeviceCheck {
        limit,
        steps: Vec::new(),
        stopped: None,
        fingerprint: None,
        capabilities: Vec::new(),
        session_id: None,
        banner: None,
        stderr: None,
    };
    // What is left of the one clock, for the steps after `connect`.
    let started = std::time::Instant::now();
    let left = || limit.saturating_sub(started.elapsed());
    // The step in progress stopped with `error`: the report as it stands.
    let stop = |mut check: DeviceCheck, mut progress: Progress, step, error: NetconfError| {
        let took = progress
            .mark
            .map_or_else(Default::default, |mark| mark.elapsed());
        check.steps = std::mem::take(&mut progress.steps);
        // The key the device presented: from a handshake that went through, or from
        // the error of one that was refused for it.
        if check.fingerprint.is_none() {
            check.fingerprint = match &error {
                NetconfError::Transport(TransportError::HostKey { observed, .. }) => {
                    observed.clone()
                }
                _ => progress.fingerprint.take(),
            };
        }
        check.stopped = Some((step, took, error));
        check
    };

    let transport = match RusshTransport::connect_steps(opts, &mut progress).await {
        Ok(transport) => transport,
        // Refused before anything was connected: nothing was checked.
        Err(e) if progress.mark.is_none() => return Err(e),
        Err(e) => {
            // The step after the last one that answered.
            let step = match progress.steps.last() {
                None => CheckStep::Tcp,
                Some((CheckStep::Tcp, _)) => CheckStep::Ssh,
                Some((CheckStep::Ssh, _)) => CheckStep::Login,
                Some(_) => CheckStep::Netconf,
            };
            // No policy is bound, so what the device said is redacted.
            return Ok(stop(check, progress, step, redact_content(e)));
        }
    };
    check.fingerprint = transport.observed_host_key();
    // The transport's stderr, for when the check's own clock drops the session
    // that holds it: then the check is over, so all of it goes.
    let stderr = Arc::clone(&transport.stderr);
    let all_stderr = || stderr.lock().unwrap_or_else(|p| p.into_inner()).take(true);

    let session = match timeout(left(), NetconfSession::establish(transport, true)).await {
        Ok(Ok(session)) => session,
        // `establish` has taken what was left in the store, for an error that has no
        // place for it (0.8.0): the text goes in the report, and the error it came
        // around is where the check stopped.
        Ok(Err(NetconfError::WithStderr { stderr, error })) => {
            check.stderr = Some(stderr);
            return Ok(stop(check, progress, CheckStep::Hello, *error));
        }
        // What the error does not carry is still in the store; the check ends here,
        // so all of it goes in the report (0.8.0).
        Ok(Err(e)) => {
            check.stderr = all_stderr();
            return Ok(stop(check, progress, CheckStep::Hello, e));
        }
        Err(_) => {
            let e = NetconfError::timeout("rpc-recv", limit, WHILE_WAITING_FOR_HELLO);
            let e = with_stderr(e, all_stderr());
            return Ok(stop(check, progress, CheckStep::Hello, e));
        }
    };
    progress.done(CheckStep::Hello);
    check.capabilities = session.capabilities().to_vec();
    check.session_id = session.session_id();

    match timeout(left(), session.close()).await {
        Ok(Ok(end)) => {
            progress.done(CheckStep::Request);
            check.banner = end.ssh.banner;
            check.stderr = end.ssh.stderr;
            check.steps = progress.steps;
            Ok(check)
        }
        Ok(Err(e)) => Ok(stop(check, progress, CheckStep::Request, e)),
        Err(_) => {
            let e = NetconfError::timeout("rpc-recv", limit, WHILE_CLOSING);
            let e = with_stderr(e, all_stderr());
            Ok(stop(check, progress, CheckStep::Request, e))
        }
    }
}

#[cfg(test)]
mod ttl_tests {
    use super::recv_budget;
    use std::time::{Duration, Instant};

    #[test]
    fn budget_is_min_of_per_rpc_and_remaining_ttl() {
        let now = Instant::now();
        let per_rpc = Duration::from_secs(60);
        // Plenty of TTL left, so per_rpc is the limit.
        assert_eq!(
            recv_budget(per_rpc, now + Duration::from_secs(500), now),
            Some(per_rpc)
        );
        // Less TTL left than per_rpc, so the remainder is the limit.
        assert_eq!(
            recv_budget(per_rpc, now + Duration::from_secs(10), now),
            Some(Duration::from_secs(10))
        );
        // Deadline passed: no waiting, fail at once.
        assert_eq!(recv_budget(per_rpc, now, now), None);
        assert_eq!(
            recv_budget(per_rpc, now, now + Duration::from_secs(1)),
            None
        );
    }

    /// A commit's longer limit is bounded by the session like any other: it never
    /// waits past the deadline.
    #[test]
    fn a_commit_budget_is_still_bounded_by_the_remaining_ttl() {
        use crate::transport::{ReplyBudget, Timeouts};
        let now = Instant::now();
        let t = Timeouts {
            per_rpc: Duration::from_secs(5),
            per_commit: Some(Duration::from_secs(240)),
            ..Timeouts::default()
        };
        let per_commit = t.per_read(ReplyBudget::PerCommit);
        assert_eq!(
            recv_budget(per_commit, now + Duration::from_secs(500), now),
            Some(Duration::from_secs(240))
        );
        assert_eq!(
            recv_budget(per_commit, now + Duration::from_secs(10), now),
            Some(Duration::from_secs(10))
        );
        assert_eq!(recv_budget(per_commit, now, now), None);
    }
}

#[cfg(test)]
mod classification_tests {
    use super::classify_connect_err;
    use crate::error::{NetconfError, TransportError};

    fn branch(e: russh::Error) -> &'static str {
        match classify_connect_err(e, None) {
            NetconfError::Transport(TransportError::HostKey { .. }) => "host-key",
            NetconfError::Transport(TransportError::Negotiation { .. }) => "negotiation",
            NetconfError::Transport(TransportError::Io(_)) => "io",
            _ => "other",
        }
    }

    /// The device is not the one we pinned, or it cannot prove it is itself. Both
    /// are **host-key** questions, and a consumer is expected to raise its own
    /// alarm on that branch — land them in `io` and a security event becomes a
    /// plumbing error.
    #[test]
    fn the_host_key_branch_catches_all_three() {
        assert_eq!(branch(russh::Error::UnknownKey), "host-key");
        assert_eq!(branch(russh::Error::WrongServerSig), "host-key");
        assert_eq!(branch(russh::Error::KeyChanged { line: 1 }), "host-key");
    }

    /// A device we cannot agree on algorithms with is a NEGOTIATION failure.
    /// `Kex` and `KexInit` render as «Key exchange …» with a space, so a string
    /// matcher looking for «kex» never finds them.
    #[test]
    fn failed_key_exchange_is_negotiation_not_io() {
        assert_eq!(branch(russh::Error::Kex), "negotiation");
        assert_eq!(branch(russh::Error::KexInit), "negotiation");
        assert_eq!(branch(russh::Error::UnknownAlgo), "negotiation");
    }

    /// What russh knows and we used to throw away: `theirs` is, to a client,
    /// EXACTLY what the device offered. Without it the operator is left with «we
    /// could not agree» and no idea what the device can actually do.
    #[test]
    fn what_the_device_offered_travels_with_the_negotiation_error() {
        let e = russh::Error::NoCommonAlgo {
            kind: russh::AlgorithmKind::Kex,
            ours: vec!["curve25519-sha256".into()],
            theirs: vec!["diffie-hellman-group1-sha1".into()],
        };
        match classify_connect_err(e, None) {
            NetconfError::Transport(TransportError::Negotiation { offered, .. }) => {
                assert_eq!(
                    offered,
                    vec!["diffie-hellman-group1-sha1".to_string()],
                    "the device's own list must travel with the error"
                );
            }
            other => panic!("expected a negotiation error, got {other:?}"),
        }
    }

    /// **The fingerprint travels with the error.** `check_server_key` sees the key
    /// before anything else happens, so it is known at the moment the error is
    /// built. Without this a consumer would have to connect ONE MORE TIME to say
    /// what the device presented — and the evidence would then be «what answered
    /// when we asked again», not «what was presented in the handshake that broke».
    #[test]
    fn the_host_key_error_carries_the_fingerprint_the_device_presented() {
        let seen = Some("SHA256:a-completely-different-device".to_string());
        match classify_connect_err(russh::Error::UnknownKey, seen) {
            NetconfError::Transport(TransportError::HostKey { observed, .. }) => {
                assert_eq!(
                    observed.as_deref(),
                    Some("SHA256:a-completely-different-device"),
                    "the fingerprint must travel out with the error"
                );
            }
            other => panic!("expected a host-key error, got {other:?}"),
        }
    }

    /// If KEX never got far enough for a key to be seen, there is nothing to carry,
    /// and the field must be empty rather than filled with something that merely
    /// looks like a value.
    #[test]
    fn with_no_observation_the_field_is_empty() {
        match classify_connect_err(russh::Error::UnknownKey, None) {
            NetconfError::Transport(TransportError::HostKey { observed, .. }) => {
                assert!(observed.is_none(), "no observation means an empty field");
            }
            other => panic!("expected a host-key error, got {other:?}"),
        }
    }

    /// **russh's text goes through the filter before it leaves netconf** (0.5.13),
    /// in the error and in the `ssh_connect_failed` event built from it: while
    /// connecting no policy is bound, so it is redacted, as the hello is.
    #[test]
    fn russh_text_is_redacted_before_it_leaves_netconf() {
        let said = || std::io::Error::other("refused: authentication-key hunter2");
        match classify_connect_err(russh::Error::IO(said()), None) {
            NetconfError::Transport(TransportError::Io(s)) => {
                assert!(!s.contains("hunter2"), "{s}");
                assert!(s.contains("authentication-key"), "{s}");
            }
            other => panic!("expected Io, got {other:?}"),
        }
        let NetconfError::Transport(TransportError::Io(s)) =
            super::ended(russh::Error::IO(said()), Default::default())
        else {
            panic!("expected Io");
        };
        assert!(!s.contains("hunter2"), "{s}");
    }

    /// Everything else is still plumbing, and is not to be dressed up as more.
    #[test]
    fn everything_else_is_io() {
        assert_eq!(branch(russh::Error::HUP), "io");
        assert_eq!(branch(russh::Error::ConnectionTimeout), "io");
    }
}

#[cfg(test)]
mod host_key_tests {
    use super::{ClientHandler, preferred_for};
    use crate::transport::SshPolicy;
    use russh::client::Handler;
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::ssh_key::private::{Ed25519Keypair, PrivateKey};
    use russh::keys::ssh_key::public::Ed25519PublicKey;
    use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
    use std::sync::{Arc, Mutex};

    /// A host key made from fixed bytes: no device and no randomness, and two
    /// different bytes give two different keys of the same kind — whose
    /// fingerprints are therefore the same length.
    fn key(byte: u8) -> PublicKeyOrCertificate {
        PublicKey::from(Ed25519PublicKey([byte; 32])).into()
    }

    fn fingerprint(k: &PublicKeyOrCertificate) -> String {
        k.public_key().fingerprint(HashAlg::Sha256).to_string()
    }

    /// The handler `connect()` builds under `Modern`, with `pinned` as the pin, and
    /// the slot it records the presented key in.
    fn handler(pinned: &str) -> (ClientHandler, Arc<Mutex<Option<String>>>) {
        handler_under(&SshPolicy::Modern, Some(pinned))
    }

    /// The handler `connect()` builds under `policy`, with `pinned` as the pin, or
    /// the one `observe_host_key()` builds when it is `None`.
    fn handler_under(
        policy: &SshPolicy,
        pinned: Option<&str>,
    ) -> (ClientHandler, Arc<Mutex<Option<String>>>) {
        let observed = Arc::new(Mutex::new(None));
        let h = ClientHandler {
            pinned: pinned.map(str::to_string),
            host_key_algorithms: preferred_for(policy).expect("a valid policy").key.to_vec(),
            observed: observed.clone(),
            said: Arc::default(),
            failed: Default::default(),
            banner_cut: false,
        };
        (h, observed)
    }

    /// A DSA host key made from small numbers: no device, and nothing here
    /// verifies a signature with it.
    fn dsa_key() -> PublicKeyOrCertificate {
        use russh::keys::ssh_key::Mpint;
        use russh::keys::ssh_key::public::DsaPublicKey;
        let number = |n: u8| Mpint::from_bytes(&[n]).unwrap();
        PublicKey::from(DsaPublicKey::new(number(23), number(11), number(4), number(8)).unwrap())
            .into()
    }

    /// **Only the pinned key is accepted.** The pin is the whole of what stands
    /// between the network password and a device that merely answers at the right
    /// address. The pinned key passes; a different key is refused, as is a pin that
    /// differs from the presented fingerprint in one character or is a prefix of it.
    /// What the device presented is recorded every time.
    #[tokio::test]
    async fn only_the_pinned_host_key_is_accepted() {
        let device = key(1);
        let pin = fingerprint(&device);

        let (mut h, seen) = handler(&pin);
        assert!(h.check_server_key(&device).await.unwrap(), "the pinned key");
        assert_eq!(seen.lock().unwrap().as_deref(), Some(pin.as_str()));

        let other = key(2);
        assert_eq!(
            fingerprint(&other).len(),
            pin.len(),
            "same length, other key"
        );
        let (mut h, seen) = handler(&pin);
        assert!(
            !h.check_server_key(&other).await.unwrap(),
            "a key other than the pinned one was accepted"
        );
        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some(fingerprint(&other).as_str()),
            "what the device presented must be recorded"
        );

        let mut one_off = pin.clone();
        let last = one_off.pop().unwrap();
        one_off.push(if last == 'A' { 'B' } else { 'A' });
        for wrong in [one_off.as_str(), &pin[..pin.len() - 1], ""] {
            let (mut h, _) = handler(wrong);
            assert!(
                !h.check_server_key(&device).await.unwrap(),
                "the pin {wrong:?} accepted {pin}"
            );
        }
    }

    /// **A host certificate is refused** (0.6.1), pinned or not, even when the
    /// key it carries is the pinned one: the pin is a key, and nothing here knows
    /// which authorities to trust. The key it carries is recorded all the same.
    #[tokio::test]
    async fn a_host_certificate_is_refused() {
        let device = key(4);
        let authority = PrivateKey::from(Ed25519Keypair::from_seed(&[5; 32]));
        let mut builder =
            Builder::new([0; 16], device.public_key().key_data().clone(), 0, u64::MAX).unwrap();
        builder
            .cert_type(CertType::Host)
            .unwrap()
            .all_principals_valid()
            .unwrap();
        let certificate = PublicKeyOrCertificate::from(builder.sign(&authority).unwrap());
        let pin = fingerprint(&device);
        assert_eq!(fingerprint(&certificate), pin, "it carries the pinned key");

        let (mut h, seen) = handler(&pin);
        assert!(
            !h.check_server_key(&certificate).await.unwrap(),
            "a certificate for the pinned key was accepted"
        );
        assert_eq!(seen.lock().unwrap().as_deref(), Some(pin.as_str()));

        let observed = Arc::new(Mutex::new(None));
        let mut enrolling = ClientHandler {
            pinned: None,
            host_key_algorithms: preferred_for(&SshPolicy::Modern).unwrap().key.to_vec(),
            observed: observed.clone(),
            said: Arc::default(),
            failed: Default::default(),
            banner_cut: false,
        };
        assert!(
            !enrolling.check_server_key(&certificate).await.unwrap(),
            "a certificate was accepted for enrollment"
        );
        assert_eq!(observed.lock().unwrap().as_deref(), Some(pin.as_str()));
    }

    /// The key the device presented is recorded even when the lock around the
    /// record was poisoned (0.5.13); the record used to be skipped then, and the
    /// error that followed had no key to name.
    #[tokio::test]
    async fn the_presented_key_is_recorded_through_a_poisoned_lock() {
        let device = key(3);
        let (mut h, seen) = handler("SHA256:something-else");
        let poison = seen.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poison.lock().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(seen.is_poisoned());
        assert!(!h.check_server_key(&device).await.unwrap());
        assert_eq!(
            seen.lock().unwrap_or_else(|p| p.into_inner()).as_deref(),
            Some(fingerprint(&device).as_str())
        );
    }

    /// **A host key of a type the policy does not allow is refused** (0.7.0), even
    /// when it is the pinned one, and in enrollment too. What the device presented
    /// is recorded. The handler is called directly here; over a connection, russh
    /// refuses a key that does not match the negotiated algorithm first (0.8.0).
    /// A key of an allowed type with the right pin is accepted as before.
    #[tokio::test]
    async fn a_host_key_of_a_type_the_policy_does_not_allow_is_refused() {
        let ed25519 = key(6);
        let rsa_only = SshPolicy::Custom {
            kex: vec!["curve25519-sha256".into()],
            hostkey: vec!["rsa-sha2-512".into()],
            cipher: vec!["aes256-ctr".into()],
            mac: vec!["hmac-sha2-256".into()],
        };
        let pin = fingerprint(&ed25519);
        let (mut h, seen) = handler_under(&rsa_only, Some(&pin));
        assert!(
            !h.check_server_key(&ed25519).await.unwrap(),
            "an Ed25519 key under a policy that allows only rsa-sha2-512"
        );
        assert_eq!(seen.lock().unwrap().as_deref(), Some(pin.as_str()));
        let (mut enrolling, seen) = handler_under(&rsa_only, None);
        assert!(
            !enrolling.check_server_key(&ed25519).await.unwrap(),
            "the same key for enrollment"
        );
        assert_eq!(seen.lock().unwrap().as_deref(), Some(pin.as_str()));

        let dsa = dsa_key();
        let (mut h, seen) = handler(&fingerprint(&dsa));
        assert!(
            !h.check_server_key(&dsa).await.unwrap(),
            "a DSA key under Modern"
        );
        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some(fingerprint(&dsa).as_str())
        );

        let (mut h, _) = handler(&pin);
        assert!(
            h.check_server_key(&ed25519).await.unwrap(),
            "an Ed25519 key under Modern with the right pin"
        );
    }
}

#[cfg(test)]
mod target_tests {
    use super::check_target;

    /// A host or username that cannot be right is refused before it reaches a log
    /// line, where a newline in either could otherwise start a line of its own.
    #[test]
    fn a_bad_host_or_username_is_refused() {
        for (host, user) in [
            ("", Some("ops")),
            ("pe1\nx", Some("ops")),
            ("pe 1", Some("ops")),
            ("pe1", Some("")),
            ("pe1", Some("ops\r\nx")),
            ("pe1\n", None),
        ] {
            assert!(check_target(host, user).is_err(), "{host:?} / {user:?}");
        }
    }

    /// Ordinary values pass, an IPv6 literal included, with or without a username.
    #[test]
    fn ordinary_targets_pass() {
        for host in ["pe1.example.net", "10.0.0.1", "2001:db8::1"] {
            check_target(host, Some("ops-user")).unwrap();
            check_target(host, None).unwrap();
        }
    }
}

#[cfg(test)]
mod stderr_tests {
    use std::time::Duration;

    use super::{
        MAX_STDERR, STDERR_CUT, Stderr, WHILE_WAITING, append_capped, close_outcome, ended,
        keep_late, late_detail, with_stderr,
    };
    use crate::error::{NetconfError, SshMessages, TransportError};
    use crate::redact::REDACTED;

    /// What the device wrote, as it came in `pieces`.
    fn wrote(pieces: &[&str]) -> Stderr {
        let mut stderr = Stderr::new();
        for piece in pieces {
            stderr.keep(piece.as_bytes(), 1);
        }
        stderr
    }

    /// What the device has said over SSH when all it did was write `text` on
    /// stderr, at the end of the session.
    fn said(text: &str) -> SshMessages {
        SshMessages {
            stderr: wrote(&[text]).take(true),
            ..SshMessages::default()
        }
    }

    /// If the device said nothing, an empty read is the signal the layer above is
    /// waiting for: «the peer hung up». `read_message` is what turns that into an
    /// error with its own wording, and that has to keep working.
    #[test]
    fn a_silent_disconnect_is_still_an_empty_read() {
        assert_eq!(close_outcome(said(""), None).unwrap().len(), 0);
        assert_eq!(close_outcome(said("   \n "), None).unwrap().len(), 0);
    }

    /// What the device said over SSH is an answer too (0.5.13): an exit status alone
    /// makes the close `Closed`, carrying it.
    #[test]
    fn what_the_device_said_over_ssh_is_the_answer_too() {
        let ssh = SshMessages {
            exit_status: Some(1),
            ..SshMessages::default()
        };
        match close_outcome(ssh, None) {
            Err(NetconfError::Transport(TransportError::Closed { detail, ssh, .. })) => {
                assert!(detail.contains("closed the netconf subsystem"), "{detail}");
                assert_eq!(ssh.exit_status, Some(1));
            }
            other => panic!("expected Closed, got {other:?}"),
        }
    }

    /// If the device said something, THAT is the answer. Closing a channel is
    /// rarely an explanation by itself — the explanation arrived on stderr just
    /// before, and it should reach the person instead of being discarded. It is in
    /// `ssh.stderr` (0.7.0; part of `detail` before), and in the error's text.
    #[test]
    fn if_the_device_said_something_that_is_the_answer() {
        let e = close_outcome(said("\nnetconf: permission denied\n"), None).unwrap_err();
        let text = e.to_string();
        let NetconfError::Transport(TransportError::Closed { detail, ssh, .. }) = e else {
            panic!("expected a transport error");
        };
        assert_eq!(ssh.stderr.as_deref(), Some("netconf: permission denied"));
        assert_eq!(detail, "the device closed the netconf subsystem");
        assert!(
            text.ends_with("; the device wrote on stderr: netconf: permission denied"),
            "{text}"
        );
    }

    /// A connection russh ended on an error says so (0.7.0), with russh's reason:
    /// it was an empty read, and the caller was told that the peer had closed.
    #[test]
    fn a_connection_that_failed_says_why() {
        let failed = Some("Connection reset by peer (os error 104)".to_string());
        let e = close_outcome(SshMessages::default(), failed.clone()).unwrap_err();
        assert_eq!(
            e.to_string(),
            "transport: closed: the SSH connection failed: Connection reset by peer (os error 104)"
        );
        // What the device had said goes with it.
        let e = close_outcome(said("netconf: going down\n"), failed).unwrap_err();
        let NetconfError::Transport(TransportError::Closed { detail, ssh, .. }) = e else {
            panic!("expected Closed");
        };
        assert!(
            detail.starts_with("the SSH connection failed: "),
            "{detail}"
        );
        assert_eq!(ssh.stderr.as_deref(), Some("netconf: going down"));
    }

    /// A control character the device wrote on stderr is written out as an escape,
    /// so the device's text stays on its line and shows what it holds.
    #[test]
    fn what_the_device_said_is_made_printable() {
        let text = wrote(&["bell\u{7} and\r\nmore\u{2028}x"]).take(true);
        assert_eq!(
            text.as_deref(),
            Some("bell\\u{0007} and\\r\\nmore\\u{2028}x")
        );
    }

    /// A secret the device wrote on stderr is redacted, whatever the policy: the
    /// transport has none (0.7.0).
    #[test]
    fn what_the_device_said_has_its_secrets_redacted() {
        let text = wrote(&["error: could not load\nencrypted-password \"$9$leak\";\n"])
            .take(false)
            .unwrap();
        assert!(!text.contains("$9$leak"), "{text}");
        assert!(
            text.starts_with("error: could not load\\nencrypted-password "),
            "{text}"
        );
        assert!(text.contains(REDACTED), "{text}");
    }

    /// Each piece is handed over once, and redacted with what the device wrote
    /// before it (0.7.0). A private key written a line at a time has its
    /// `-----BEGIN` line in an earlier piece, already handed over, and a line of it
    /// read alone is no key.
    #[test]
    fn each_piece_is_handed_over_once_redacted_with_what_came_before() {
        let mut stderr = Stderr::new();
        let mut given = Vec::new();
        for piece in [
            "error: bad key\n-----BEGIN PRIVATE KEY-----\n",
            "MIIEkeyBodyLineOne\n",
            "MIIEkeyBodyLineTwo\n-----END PRIVATE KEY-----\n",
            "done\n",
        ] {
            stderr.keep(piece.as_bytes(), 1);
            given.push(stderr.take(false).unwrap_or_default());
        }
        let all = given.join("|");
        assert!(!all.contains("keyBody"), "{all}");
        assert_eq!(given[0], "error: bad key\\n-----BEGIN PRIVATE KEY-----");
        assert_eq!(given[1], REDACTED);
        assert_eq!(given[3], "done");
        // Nothing is handed over twice.
        assert_eq!(stderr.take(false), None);
        assert_eq!(stderr.take(true), None);
    }

    /// A line is handed over when the device has ended it (0.7.0): what makes a
    /// word on it a secret may still come. The password in a URL is one only once
    /// the `@` after it is there. At the end of the session nothing more can come,
    /// and the line goes as it is.
    #[test]
    fn a_line_is_handed_over_when_the_device_ends_it() {
        let mut stderr = wrote(&["fetching scp://user:hunter2"]);
        assert_eq!(stderr.take(false), None);
        stderr.keep(b"@host/file failed\nand then", 1);
        let line = stderr.take(false).unwrap();
        assert!(!line.contains("hunter2"), "{line}");
        assert!(line.starts_with("fetching scp://user:"), "{line}");
        assert!(line.ends_with("@host/file failed"), "{line}");
        assert_eq!(stderr.take(false), None);
        assert_eq!(stderr.take(true).as_deref(), Some("and then"));
    }

    /// At most `MAX_STDERR` bytes are kept in a session, and the text handed over
    /// says so, once, when more came (0.7.0). Past the cap nothing is done with
    /// what the device writes.
    #[test]
    fn what_comes_past_the_cap_is_dropped_and_the_text_says_so() {
        let mut stderr = wrote(&[&"x".repeat(MAX_STDERR - 1), "\nsecret \"hunter2\";\n"]);
        let text = stderr.take(false).unwrap();
        assert_eq!(text, format!("{} {STDERR_CUT}", "x".repeat(MAX_STDERR - 1)));
        stderr.keep(b"more\n", 1);
        assert_eq!(stderr.kept.len(), MAX_STDERR);
        assert_eq!(stderr.take(false), None);
        assert_eq!(stderr.take(true), None);

        // The device wrote more, and all that was kept is handed over already: the
        // note comes alone.
        let mut stderr = wrote(&["kept\n"]);
        assert_eq!(stderr.take(false).as_deref(), Some("kept"));
        stderr.keep("y".repeat(MAX_STDERR).as_bytes(), 1);
        assert_eq!(stderr.take(false).as_deref(), Some(STDERR_CUT));
    }

    /// **The line the cap cuts is hidden whole** (0.8.0): what makes a word on it a
    /// secret may be in what was dropped. Here the cap falls between the value and
    /// the mark that makes it a secret. The lines before it are handed over as they
    /// were, and a text under the cap keeps its last line.
    #[test]
    fn the_line_the_cap_cuts_is_hidden_whole() {
        // 4077 bytes, so the cap falls after `foo-token "abc123";`.
        let filler = "x".repeat(4054);
        let before = format!("error: could not load\n{filler}\n");
        let text = wrote(&[&format!("{before}foo-token \"abc123\"; ## SECRET-DATA\n")])
            .take(true)
            .unwrap();
        assert!(!text.contains("abc123"), "{text}");
        assert_eq!(
            text,
            format!("error: could not load\\n{filler}\\n{REDACTED} {STDERR_CUT}")
        );

        let text = wrote(&["error: could not load\nlast line, not ended"]).take(true);
        assert_eq!(
            text.as_deref(),
            Some("error: could not load\\nlast line, not ended")
        );
    }

    /// A timeout carries what the device wrote (0.7.0), and nothing else does
    /// through `with_stderr`.
    #[test]
    fn a_timeout_carries_what_the_device_wrote() {
        let e = with_stderr(
            NetconfError::timeout("rpc-recv", Duration::from_secs(30), WHILE_WAITING),
            wrote(&["commit: database locked\n"]).take(false),
        );
        assert_eq!(
            e.to_string(),
            "timeout: rpc-recv after 30s, while waiting for an answer; the device wrote on \
             stderr: commit: database locked"
        );
        let NetconfError::Timeout {
            limit,
            during,
            stderr,
            ..
        } = e
        else {
            panic!("expected Timeout");
        };
        assert_eq!(limit, Duration::from_secs(30));
        assert_eq!(during, WHILE_WAITING);
        assert_eq!(stderr, "commit: database locked");
        let other = with_stderr(NetconfError::Policy("no".into()), Some("text".into()));
        assert!(matches!(other, NetconfError::Policy(_)), "{other:?}");
    }

    /// A send or a close that finds the connection gone is `Closed` when the
    /// device wrote on stderr (0.7.0), as when it said something over SSH: the
    /// text goes with it. With nothing said it is `Io`, as before.
    #[test]
    fn a_failure_on_a_connection_that_is_gone_carries_what_the_device_wrote() {
        match ended("channel closed", said("netconf: shutting down\n")) {
            NetconfError::Transport(TransportError::Closed { ssh, .. }) => {
                assert_eq!(ssh.stderr.as_deref(), Some("netconf: shutting down"));
            }
            other => panic!("expected Closed, got {other:?}"),
        }
        assert!(matches!(
            ended("channel closed", SshMessages::default()),
            NetconfError::Transport(TransportError::Io(_))
        ));
    }

    /// What the device sends after the session is closed is kept up to a cap, and
    /// the error says when more came (0.7.0). It was kept without limit.
    #[test]
    fn what_comes_after_the_close_is_capped_and_the_error_says_so() {
        let mut after = Vec::new();
        assert_eq!(keep_late(&mut after, b"abcd", 6), 0);
        assert_eq!(keep_late(&mut after, b"efgh", 6), 2);
        assert_eq!(keep_late(&mut after, b"ijkl", 6), 4);
        assert_eq!(after, b"abcdef");

        assert_eq!(
            late_detail(6, 0),
            "the device sent data after the session was closed"
        );
        assert_eq!(
            late_detail(6, 6),
            "the device sent data after the session was closed: 12 B, more than is kept — \
             the first 6 B are here, and the rest was dropped"
        );
    }

    /// The cap never cuts inside a character. It used to cut with `truncate` at a
    /// byte offset, which panics there — and `from_utf8_lossy` makes every invalid
    /// byte a three-byte U+FFFD, so binary noise on stderr was enough.
    #[test]
    fn the_cap_lands_on_a_character_boundary() {
        // «ø» is two bytes and U+FFFD three, so a cap of 5 falls inside a
        // character in both.
        for text in ["øøøø", "\u{FFFD}\u{FFFD}"] {
            let mut kept = String::new();
            assert!(!append_capped(&mut kept, text, 5));
            assert!(kept.len() <= 5, "over the cap: {kept:?}");
            assert!(text.starts_with(&kept), "not a prefix: {kept:?}");
        }
    }

    /// What is kept grows up to the cap across several pieces, and not past it.
    #[test]
    fn the_cap_holds_across_pieces() {
        let mut kept = String::new();
        assert!(append_capped(&mut kept, "abc", 4));
        assert!(!append_capped(&mut kept, "def", 4));
        assert_eq!(kept, "abcd");
        assert!(!append_capped(&mut kept, "ghi", 4));
        assert_eq!(kept, "abcd");
    }

    /// **An empty message on stderr keeps nothing, and only the first is logged**
    /// (0.8.0), as an empty data message is: a device that sends them without end
    /// gets one event, not one each.
    #[test]
    fn an_empty_message_on_stderr_keeps_nothing_and_only_the_first_is_logged() {
        let mut stderr = Stderr::new();
        stderr.keep(b"", 1);
        assert!(stderr.empty_logged, "the first empty one is logged");
        stderr.keep(b"", 1);
        assert!(stderr.kept.is_empty() && !stderr.cut);
        stderr.keep(b"kept\n", 1);
        assert_eq!(stderr.take(true).as_deref(), Some("kept"));
    }
}

#[cfg(test)]
mod banner_tests {
    use super::{MAX_STDERR, keep_banner};

    /// **What is kept of the login banner is capped as stderr is** (0.8.0): of many
    /// banners, at most `MAX_STDERR` bytes are kept, joined by line breaks, and the
    /// text says that the rest was cut, and that the line breaks count. Here the
    /// device sends 3990 bytes, which the line breaks take past the cap.
    #[test]
    fn many_banners_are_kept_up_to_the_cap_and_the_text_says_it_was_cut() {
        let (mut kept, mut cut) = (None, false);
        for _ in 0..210 {
            keep_banner(&mut kept, "Authorized use only", &mut cut);
        }
        let kept = kept.expect("a banner is kept");
        let note = " [cut: the login banner came to more than 4096 bytes, counting the line \
                    breaks between banners, and the rest was not kept]";
        let text = kept
            .strip_suffix(note)
            .unwrap_or_else(|| panic!("the text does not say it was cut: {} B", kept.len()));
        assert!(text.len() <= MAX_STDERR, "{} B kept", text.len());
        assert!(
            text.starts_with("Authorized use only\nAuthorized use only\n"),
            "{text}"
        );
    }
}

#[cfg(test)]
mod empty_data_tests {
    use super::skip_empty_data;

    /// **An empty data message is skipped, not read as a close** (0.7.0). SSH allows
    /// one, and an empty read is what says the peer closed. Data with bytes is handed
    /// on, and only the first empty one is logged.
    #[test]
    fn an_empty_data_message_is_skipped_and_logged_once() {
        let mut logged = false;
        assert!(!skip_empty_data(b"<hello/>", &mut logged));
        assert!(!logged, "data with bytes is not logged");
        assert!(skip_empty_data(b"", &mut logged));
        assert!(logged, "the first empty one is logged");
        assert!(skip_empty_data(b"", &mut logged));
        assert!(logged);
        assert!(!skip_empty_data(b"]]>]]>", &mut logged));
    }
}

#[cfg(test)]
mod held_tests {
    use std::collections::VecDeque;

    use bytes::Bytes;

    use super::{MAX_HELD, take_ready};

    /// **The look before a request stops taking from the channel once `MAX_HELD`
    /// messages are held** (0.8.0): from a device that keeps writing on stderr, the
    /// rest stays on the channel, and a later look takes nothing more. Data before
    /// the bound is taken.
    #[test]
    fn the_look_stops_taking_from_the_channel_once_max_held_messages_are_held() {
        let mut taken = 0;
        let (mut held, mut arrived) = (VecDeque::new(), Vec::new());
        take_ready(&mut held, &mut arrived, || {
            taken += 1;
            Some(Some(if taken == 1 {
                russh::ChannelMsg::Data {
                    data: Bytes::from_static(b"<rpc-reply/>"),
                }
            } else {
                russh::ChannelMsg::ExtendedData {
                    data: Bytes::from_static(b"busy\n"),
                    ext: 1,
                }
            }))
        });
        assert_eq!(arrived, b"<rpc-reply/>");
        assert_eq!(held.len(), MAX_HELD);
        assert_eq!(taken, MAX_HELD + 1, "a message was taken past the bound");

        take_ready(&mut held, &mut arrived, || {
            panic!("a later look took a message past the bound")
        });
        assert_eq!(held.len(), MAX_HELD);
    }
}

#[cfg(test)]
mod preference_tests {
    use super::preferred_for;
    use crate::transport::SshPolicy;
    use russh::keys::{Algorithm, EcdsaCurve, HashAlg};
    use russh::{cipher, kex, mac};

    /// **Every policy asks for strict key exchange** (0.7.0), the countermeasure to
    /// the Terrapin attack. The marker is in the key exchange list once and last, and
    /// `ext-info-c` is not: netconf logs in by password only. The entries before the
    /// marker are the policy's algorithms, unchanged and in order.
    #[test]
    fn every_policy_asks_for_strict_key_exchange() {
        let modern = [
            kex::MLKEM768X25519_SHA256,
            kex::SNTRUP761X25519_SHA512,
            kex::SNTRUP761X25519_SHA512_OPENSSH,
            kex::MLKEM1024NISTP384_SHA384,
            kex::MLKEM768NISTP256_SHA256,
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::DH_G16_SHA512,
            kex::DH_G14_SHA256,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
        ];
        let legacy_tail = [
            kex::DH_G18_SHA512,
            kex::DH_GEX_SHA256,
            kex::DH_G14_SHA1,
            kex::DH_GEX_SHA1,
            kex::DH_G1_SHA1,
        ];
        let legacy: Vec<kex::Name> = modern.iter().chain(&legacy_tail).copied().collect();
        let marker = kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT;

        for (policy, name, algorithms) in [
            (SshPolicy::Modern, "Modern", &modern[..]),
            (SshPolicy::LegacyJunos, "LegacyJunos", &legacy[..]),
        ] {
            let list = preferred_for(&policy).expect(name).kex;
            assert_eq!(list.iter().filter(|k| **k == marker).count(), 1, "{name}");
            assert_eq!(list.last(), Some(&marker), "{name}");
            assert!(!list.contains(&kex::EXTENSION_SUPPORT_AS_CLIENT), "{name}");
            assert_eq!(&list[..list.len() - 1], algorithms, "{name}");
        }
    }

    /// **The built-in policies keep their lists** (0.7.0): built from names, they
    /// are the russh values they were, in the same order; no host certificate
    /// algorithm is offered, and compression is russh's default.
    #[test]
    fn the_built_in_policies_are_the_russh_values_in_order() {
        let modern_key = [
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ];
        let legacy_key: Vec<Algorithm> = modern_key
            .iter()
            .cloned()
            .chain([Algorithm::Rsa { hash: None }, Algorithm::Dsa])
            .collect();
        let modern_cipher = [
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_256_CTR,
            cipher::AES_192_CTR,
            cipher::AES_128_CTR,
        ];
        let legacy_cipher: Vec<cipher::Name> = modern_cipher
            .iter()
            .copied()
            .chain([
                cipher::AES_256_CBC,
                cipher::AES_192_CBC,
                cipher::AES_128_CBC,
            ])
            .collect();
        let modern_mac = [
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512,
            mac::HMAC_SHA256,
        ];
        let legacy_mac: Vec<mac::Name> = modern_mac
            .iter()
            .copied()
            .chain([mac::HMAC_SHA1_ETM, mac::HMAC_SHA1])
            .collect();

        for (policy, name, key, ciphers, macs) in [
            (
                SshPolicy::Modern,
                "Modern",
                &modern_key[..],
                &modern_cipher[..],
                &modern_mac[..],
            ),
            (
                SshPolicy::LegacyJunos,
                "LegacyJunos",
                &legacy_key[..],
                &legacy_cipher[..],
                &legacy_mac[..],
            ),
        ] {
            let preferred = preferred_for(&policy).expect(name);
            assert_eq!(&preferred.key[..], key, "{name}");
            assert_eq!(&preferred.cipher[..], ciphers, "{name}");
            assert_eq!(&preferred.mac[..], macs, "{name}");
            assert!(preferred.host_key_certificates.is_empty(), "{name}");
            assert_eq!(
                preferred.compression,
                russh::Preferred::default().compression,
                "{name}"
            );
        }
    }

    /// **A `Custom` policy is exactly the caller's lists** (0.7.0), in the caller's
    /// order, with strict key exchange asked for last; no host certificate
    /// algorithm, and compression as under the other policies.
    #[test]
    fn a_custom_policy_is_the_callers_lists_in_the_callers_order() {
        let custom = SshPolicy::Custom {
            kex: vec![
                "diffie-hellman-group14-sha256".into(),
                "curve25519-sha256".into(),
            ],
            hostkey: vec!["rsa-sha2-256".into(), "ssh-ed25519".into()],
            cipher: vec!["aes128-ctr".into(), "chacha20-poly1305@openssh.com".into()],
            mac: vec![
                "hmac-sha2-256".into(),
                "hmac-sha2-512-etm@openssh.com".into(),
            ],
        };
        let preferred = preferred_for(&custom).expect("a valid Custom");
        assert_eq!(
            &preferred.kex[..],
            [
                kex::DH_G14_SHA256,
                kex::CURVE25519,
                kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT
            ]
        );
        assert_eq!(
            &preferred.key[..],
            [
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256)
                },
                Algorithm::Ed25519
            ]
        );
        assert_eq!(
            &preferred.cipher[..],
            [cipher::AES_128_CTR, cipher::CHACHA20_POLY1305]
        );
        assert_eq!(&preferred.mac[..], [mac::HMAC_SHA256, mac::HMAC_SHA512_ETM]);
        assert!(preferred.host_key_certificates.is_empty());
        assert_eq!(
            preferred.compression,
            russh::Preferred::default().compression
        );
    }

    /// **A name russh has no type for is an error that names it** (0.7.0), not a
    /// panic and not a name skipped. The transport calls `validate` first, which
    /// refuses every such name; here `preferred_for` is called without it.
    #[test]
    fn a_name_russh_cannot_use_is_an_error_naming_it() {
        let unknown = SshPolicy::Custom {
            kex: vec!["curve25519-sha256".into()],
            hostkey: vec!["ssh-ed25519".into(), "foo@example.com".into()],
            cipher: vec!["aes256-ctr".into()],
            mac: vec!["hmac-sha2-256".into()],
        };
        match preferred_for(&unknown) {
            Err(text) => assert_eq!(
                text,
                "SshPolicy: «foo@example.com» is not one of the host key algorithms this \
                 SSH library can use"
            ),
            Ok(_) => panic!("an unknown host key name was taken"),
        }
    }
}
