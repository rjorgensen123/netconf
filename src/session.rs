// SPDX-License-Identifier: MIT OR Apache-2.0
//! [`NetconfSession`] — the hello exchange, framing selection and generic RPC over
//! any [`NetconfTransport`]. All the protocol logic lives here, which is what makes
//! it testable through [`mock::MockTransport`](crate::mock) without a device.

use bytes::Bytes;

use crate::error::{DeviceError, NetconfError, SshMessages, TransportError};
use crate::framing::{Decoder, Framing, encode};
use crate::rpc;
use crate::transport::{BeforeRequest, ConnectOptions, Ending, NetconfTransport, ReplyBudget};
use crate::wire::{bytes_as_text, printable};

/// A NETCONF session: one per connection, no pooling.
pub struct NetconfSession<T: NetconfTransport> {
    transport: T,
    decoder: Decoder,
    encode_mode: Framing,
    capabilities: Vec<String>,
    /// The server's `<hello>`, as the device wrote it (0.5.13). It leaves the session
    /// through the policy's filter — see [`hello`](Self::hello).
    hello: String,
    /// The server's session id from its `<hello>`, when it sent one.
    session_id: Option<u64>,
    msg_id: u64,
    /// Warnings the device sent with replies that succeeded, since the last
    /// [`take_warnings`](Self::take_warnings).
    warnings: Vec<DeviceError>,
    /// The configuration policy bound to this session. `None` means none is bound,
    /// and **nothing is permitted** — every typed helper refuses, as under
    /// [`ConfigPolicy::all_deny`](crate::policy::ConfigPolicy::all_deny) (0.5.11;
    /// reads and `show` used to run under the default rules). The check happens
    /// INSIDE the library: the consumer chooses the policy, this crate enforces it,
    /// and none of the typed helpers offers a path around it.
    pub(crate) policy: Option<crate::policy::ConfigPolicy>,
    /// Whether `commit` and `commit_confirmed` carry `<synchronize/>`. Off unless
    /// the consumer turns it on with
    /// [`set_synchronize_commits`](Self::set_synchronize_commits).
    pub(crate) synchronize_commits: bool,
    /// The record the session keeps of a confirmed commit made on it, until its own
    /// confirming `commit` has gone through: what the device's last commit was right
    /// after it (0.5.12). The confirming `commit` checks that the device still shows
    /// it, and that the candidate is clean, before it confirms.
    pub(crate) confirmed: Option<crate::junos::ConfirmedCommit>,
    /// The request this session sent and got no answer to that it could read, or
    /// data the device sent unasked, if there is either (0.7.0). While it stands,
    /// nothing more is sent: see [`unanswered`](Self::unanswered). A request is
    /// recorded before it is sent, and the record cleared once its answer has been
    /// read (0.8.0).
    unanswered: Option<Unanswered>,
    /// Whether this session holds the lock on the candidate (0.7.0): set by
    /// [`lock`](Self::lock), cleared by [`unlock`](Self::unlock). The cleanup after
    /// a failed change discards and unlocks only then.
    pub(crate) locked: bool,
    /// Who the session is to — `username@host:port` — when it was made by
    /// [`connect`](Self::connect) (0.7.0). For what [`unanswered`](Self::unanswered)
    /// says.
    peer: Option<String>,
    /// The user the session is logged in as, when it was made by
    /// [`connect`](Self::connect) (0.7.0). A confirmed commit is recognised in the
    /// device's commit history by it.
    pub(crate) user: Option<String>,
}

/// Why a session sends nothing more (0.7.0).
#[derive(Debug, Clone)]
enum Unanswered {
    /// A request got no answer the session could read.
    Request {
        /// The request's `message-id`.
        message_id: u64,
        /// The name of the request's element: `commit-configuration`, `lock`, …
        operation: String,
        /// What happened instead of an answer, in words that hold nothing the
        /// device sent.
        why: &'static str,
        /// Whether a reply came whole and was refused for what it holds (0.8.0): its
        /// answer has come, and what the request did on the device is not known.
        refused: bool,
    },
    /// The device sent data that no request asked for.
    Unasked,
}

/// How a request failed (0.8.0): with a reply that came whole and was refused for
/// what it holds, or in any other way. The record the session keeps after it says
/// which.
enum Failure {
    /// The reply is not text, has a line longer than the filter reads, has more
    /// elements open at once than the filter keeps track of, would give more filtered
    /// text than the filter gives out, or is not a readable `<rpc-reply>`.
    Refused(NetconfError),
    /// Every other failure, and the device's `<rpc-error>`.
    Other(NetconfError),
}

impl Failure {
    /// The error the call returns.
    fn into_error(self) -> NetconfError {
        match self {
            Failure::Refused(e) | Failure::Other(e) => e,
        }
    }
}

/// How a reply that came whole leaves the reading of it (0.8.0): through the policy's
/// filter, filtered once as it is read, or as the device wrote it, for the crate's own
/// reading.
#[derive(Clone, Copy)]
enum ReplyForm {
    Filtered,
    Raw,
}

impl<T: NetconfTransport> NetconfSession<T> {
    /// Bind the configuration policy to this session.
    ///
    /// With no policy bound the session permits nothing: every typed helper
    /// refuses, as under
    /// [`ConfigPolicy::all_deny`](crate::policy::ConfigPolicy::all_deny). Someone
    /// who deliberately wants everything binds
    /// [`ConfigPolicy::all_free`](crate::policy::ConfigPolicy::all_free)
    /// explicitly. One binding, one enforcement point, one place to maintain:
    /// the consumer decides WHAT is permitted, and this crate filters out the
    /// rest. The raw [`rpc`](Self::rpc) is the low-level layer and goes around it.
    pub fn set_policy(&mut self, policy: crate::policy::ConfigPolicy) {
        self.policy = Some(policy);
    }

    /// The policy, if it permits `action` at all — the gate every typed helper
    /// passes before anything goes on the wire (0.5.11). No policy bound, or
    /// `all_deny`, refuses everything; a policy that can change nothing —
    /// `read_only`, `all_free(Ro)`, rules without a change grant — refuses a
    /// [`Change`](Action::Change). What passes is then checked by the helper's own
    /// rule: the read gate, the command gate, the set parser.
    pub(crate) fn permit(
        &self,
        action: Action,
    ) -> Result<&crate::policy::ConfigPolicy, NetconfError> {
        let Some(policy) = self.policy.as_ref() else {
            return Err(no_policy_bound());
        };
        if policy.is_all_deny() {
            return Err(NetconfError::Policy(
                "all-deny: nothing is permitted — the policy bound to this session denies \
                 every read, command and change"
                    .into(),
            ));
        }
        if action == Action::Change && !policy.permits_any_change() {
            return Err(NetconfError::Policy(
                "the policy bound to this session permits no change — no load, no \
                 commit, no commit check, no rollback, no lock and no discard; it has \
                 no change grant, or is read_only or all_free(Ro)"
                    .into(),
            ));
        }
        Ok(policy)
    }

    /// Send every commit with `<synchronize/>`: the Junos `commit synchronize`,
    /// which commits on both Routing Engines of a device that has two (0.5.7).
    ///
    /// Off by default, and the consumer's choice. A dual-RE device configured with
    /// `system commit synchronize` synchronizes every commit by itself, which is
    /// the recommended setup, and needs nothing from the session. When this is on,
    /// [`commit`](Self::commit) and [`commit_confirmed`](Self::commit_confirmed)
    /// carry it — and so does [`confirm_commit`](Self::confirm_commit), which
    /// commits through `commit`. [`commit_check`](Self::commit_check) is sent
    /// without it.
    pub fn set_synchronize_commits(&mut self, on: bool) {
        self.synchronize_commits = on;
    }

    /// The session id the device gave us in its `<hello>`.
    ///
    /// RFC 6241 §8.1 makes it mandatory in the server's hello. It is how a client
    /// names its own session — to `<kill-session>` it later, or to put it in a log
    /// line beside the device's own. It used to be parsed past and dropped, so a
    /// consumer could not obtain it at all. `None` if the device did not send one.
    pub fn session_id(&self) -> Option<u64> {
        self.session_id
    }

    /// The device's `<hello>`, whole, as it sent it — with its secrets redacted
    /// unless the policy lets them through, as a reply is (0.5.13).
    ///
    /// The session reads the capabilities and the session id out of it, and the
    /// rest was dropped: Junos writes the login's user and class in comments there,
    /// and a session id that is not a number read as no session id at all.
    pub fn hello(&self) -> String {
        self.redacted(self.hello.clone())
    }

    /// Every warning the device has sent since the last call, in the order it sent
    /// them; the list is emptied (0.5.7).
    ///
    /// A warning is an `<rpc-error>` with `error-severity` `warning`: the operation
    /// was carried out, and the device has something to say about it — a commit
    /// warning, a statement with no effect. A call that returns `Ok` may have brought
    /// some, and this is where they are. A reply a call returns holds its own
    /// warnings as well. The others are only here: those of `compare`, which returns
    /// the diff and not the reply, and those of the requests a call makes inside it
    /// — the commit history read by `commit` and `commit_confirmed`, the compare read
    /// by `commit`, `prepare_change` and `confirm_commit`. Warnings that come in the
    /// same reply as an error are reported with that error, in its `also`, not here.
    /// They used to be dropped.
    pub fn take_warnings(&mut self) -> Vec<DeviceError> {
        std::mem::take(&mut self.warnings)
    }

    /// What the device has written on the subsystem's stderr and has not been
    /// handed over yet (0.7.0). Junos puts its explanation there when something is
    /// wrong with the subsystem itself. `None` when there is nothing, and for a
    /// transport that is not SSH.
    ///
    /// A request that fails brings the text in its error — `Timeout` and
    /// `Closed` — a hello that cannot be used brings it around its error, in
    /// [`WithStderr`](NetconfError::WithStderr) (0.8.0), and
    /// [`close`](Self::close) hands over what is left, also when the device ends
    /// the session without answering `<close-session/>` (0.8.0).
    /// This is for the request that went well while the device wrote something
    /// all the same: call it after a request to get what came during it. Each
    /// piece is handed over once; what is not taken here goes with the next error,
    /// or with the close. A session dropped without `close` hands over nothing
    /// more.
    ///
    /// The text is free text from the device and is treated as sensitive: redacted
    /// whatever the policy, made printable, never logged, and capped — see
    /// [`SshMessages::stderr`]. **The redaction takes what it knows the shape of**;
    /// a secret written in a form it does not know passes.
    pub fn take_stderr(&mut self) -> Option<String> {
        self.transport.take_stderr()
    }

    /// The policy bound to this session, if any.
    pub fn policy(&self) -> Option<&crate::policy::ConfigPolicy> {
        self.policy.as_ref()
    }
    /// The underlying transport, for reading.
    ///
    /// It exists so a consumer can ask the transport about things the NETCONF layer
    /// knows nothing about — above all which host key SSH actually saw
    /// (`RusshTransport::observed_host_key`): on a connected transport, the key that
    /// was pinned and verified. The key to enrol comes from `observe_host_key`.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Connect and run the hello exchange. Announces base:1.1 (chunked) as
    /// supported, and falls back to end-of-message if the peer does not.
    ///
    /// The hello exchange is [`establish`](Self::establish)'s, and so are its
    /// errors, what the device wrote on stderr included (0.8.0).
    pub async fn connect(opts: &ConnectOptions) -> Result<Self, NetconfError> {
        // No policy is bound yet, so what the device sent is redacted (0.5.13).
        let transport = T::connect(opts).await.map_err(redact_content)?;
        let mut session = Self::establish(transport, true).await?;
        session.peer = Some(format!("{}@{}:{}", opts.username, opts.host, opts.port));
        session.user = Some(opts.username.clone());
        Ok(session)
    }

    /// Run the hello exchange on a transport that is already connected.
    ///
    /// This is the entry point tests use, feeding a
    /// [`MockTransport`](crate::mock) directly. `offer_1_1` controls whether the
    /// client announces chunked framing.
    ///
    /// A hello exchange that fails ends the session before it began, so all that is
    /// left of what the device wrote on stderr goes with the error (0.8.0): in the
    /// `stderr` of a `Timeout`, and around an error that has no place of its own for
    /// it, such as a hello that cannot be used, in
    /// [`WithStderr`](NetconfError::WithStderr), when the device wrote something.
    /// An error that carries what the device said over SSH, such as `Closed`, comes
    /// as it is.
    pub async fn establish(transport: T, offer_1_1: bool) -> Result<Self, NetconfError> {
        // No policy is bound yet, so what the device sent goes out of an error here
        // redacted, whatever the policy will be (0.5.13).
        Self::exchange_hellos(transport, offer_1_1)
            .await
            .map_err(redact_content)
    }

    /// The hello exchange — see [`establish`](Self::establish).
    async fn exchange_hellos(mut transport: T, offer_1_1: bool) -> Result<Self, NetconfError> {
        // Our hello is ALWAYS sent with end-of-message framing: chunked is not in
        // play until both sides have announced base:1.1.
        let hello = rpc::client_hello(offer_1_1);
        let mut decoder = Decoder::new(Framing::Eom);
        // A hello that does not come ends the session before it began, so what is
        // left of the device's stderr goes with the error (0.8.0).
        if let Err(e) = transport
            .send(&encode(Framing::Eom, hello.as_bytes()))
            .await
        {
            return Err(with_stderr_at_end(
                with_partial(e, &decoder),
                &mut transport,
            ));
        }

        // Read the peer's hello, which is always end-of-message framed.
        let peer = match read_message(&mut transport, &mut decoder).await {
            Ok(peer) => peer,
            Err(e) => return Err(with_stderr_at_end(e, &mut transport)),
        };
        // What came instead of text goes with the error, every byte of it (0.5.13).
        // A hello that cannot be used ends the session as well, so what is left of
        // the device's stderr goes with the error (0.8.0).
        let peer_xml = match String::from_utf8(peer) {
            Ok(peer_xml) => peer_xml,
            Err(e) => {
                let e = NetconfError::protocol_with(
                    "hello is not valid UTF-8",
                    bytes_as_text(e.as_bytes()),
                );
                return Err(with_stderr_at_end(e, &mut transport));
            }
        };
        let capabilities = match rpc::parse_hello_capabilities(&peer_xml) {
            Ok(capabilities) => capabilities,
            Err(e) => return Err(with_stderr_at_end(e, &mut transport)),
        };
        let session_id = rpc::hello_session_id(&peer_xml);

        // Chunked only if BOTH sides announced 1.1.
        let both_1_1 = offer_1_1 && capabilities.iter().any(|c| c == rpc::BASE_1_1);
        let mode = if both_1_1 {
            Framing::Chunked
        } else {
            Framing::Eom
        };
        // A switch is only sound on a message boundary, with nothing buffered. Data
        // the device sent after its hello and before our first request was framed
        // end-of-message; carried into chunked mode it would be misread rather than
        // reported. The protocol gives the device no reason to send it. Whitespace is
        // the exception: a device may send it, and the chunked reader skips it.
        if mode != Framing::Eom && decoder.holds_data() {
            // The data goes with the error (0.5.13).
            let e = NetconfError::protocol_with(
                "data arrived after the hello, before any request — refusing to switch \
                 to chunked framing with it still unread",
                bytes_as_text(decoder.buffered()),
            );
            return Err(with_stderr_at_end(e, &mut transport));
        }
        decoder.set_mode(mode);

        Ok(NetconfSession {
            transport,
            decoder,
            encode_mode: mode,
            capabilities,
            hello: peer_xml,
            session_id,
            msg_id: 0,
            warnings: Vec::new(),
            policy: None,
            synchronize_commits: false,
            confirmed: None,
            unanswered: None,
            locked: false,
            peer: None,
            user: None,
        })
    }

    /// The capabilities the peer announced.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// The framing chosen for this session — EOM or chunked.
    pub fn framing(&self) -> Framing {
        self.encode_mode
    }

    /// Send a generic RPC body and return the `<rpc-reply>` XML.
    ///
    /// An `<rpc-error>` in the reply becomes [`NetconfError::Device`]. Parsing the
    /// *content* of a successful reply is the consumer's job, not this crate's.
    ///
    /// **The reply goes out with the device's secrets redacted** (0.5.11) — each
    /// replaced by [`REDACTED`](crate::redact::REDACTED), which says what was there
    /// and how to read it — unless the session's policy lets them through:
    /// [`allow_secrets`](crate::policy::ConfigPolicy::allow_secrets), or `all_free`,
    /// which redacts nothing but what the device wrote on stderr, redacted whatever
    /// the policy. This is the one place every reply passes, so it holds
    /// for the typed helpers and for this raw layer alike; the raw layer goes around
    /// the read and command gates, not around this.
    ///
    /// **This is the raw line to the device**, for what the crate has no function
    /// for. The request is the caller's own text: the crate does not read what it
    /// does, so no policy is asked, and what it does to the device — a lock, a
    /// commit — the session does not know of. Keep input you do not control away
    /// from it.
    ///
    /// **One call is one request** (0.7.0). The text must be one XML element, with
    /// nothing but whitespace around it, and in end-of-message framing it must not
    /// hold `]]>]]>`. Text that is two requests to the device — two elements, or an
    /// end tag that closes the `<rpc>` it is sent in — is refused as `Protocol`,
    /// with nothing sent, and the error says what it is instead. It was sent as
    /// written, and the answer to the second request was read as the answer to
    /// whatever came next. The session is as it was after such a refusal.
    pub async fn rpc(&mut self, inner: &str) -> Result<String, NetconfError> {
        self.rpc_with_budget(inner, ReplyBudget::PerRpc).await
    }

    /// [`rpc`](Self::rpc), with the request and its reply running under `budget`.
    /// The commit helpers send through here with `PerCommit`.
    ///
    /// Every request names its budget before it is sent, rather than a commit setting
    /// one and putting it back afterwards: a commit whose future is dropped part-way
    /// cannot then leave its longer budget behind for the requests after it.
    pub(crate) async fn rpc_with_budget(
        &mut self,
        inner: &str,
        budget: ReplyBudget,
    ) -> Result<String, NetconfError> {
        // The reply is filtered as it is read (0.8.0), so that one the filter cannot keep
        // track of is refused there.
        match self.exchange(inner, budget, ReplyForm::Filtered).await {
            Ok(xml) => Ok(xml),
            Err(e) => Err(self.filtered(e)),
        }
    }

    /// A reply as the policy lets it out: the device's secrets redacted unless the
    /// policy lets them through (0.5.11). What the device sent passes here, or
    /// through [`redaction`](Self::redaction), before it leaves the crate; a session
    /// with no policy bound has nothing that lets the secrets out.
    pub(crate) fn redacted(&self, xml: String) -> String {
        if self.secrets_allowed() {
            xml
        } else {
            crate::redact::redact_secrets(&xml)
        }
    }

    /// [`redacted`](Self::redacted), with the parts `also` of the text hidden as well
    /// where the filter runs (0.8.0): the text that stood inside a secret element in a
    /// device's error.
    pub(crate) fn redacted_hiding(&self, xml: String, also: &[std::ops::Range<usize>]) -> String {
        if self.secrets_allowed() {
            xml
        } else {
            crate::redact::redact_secrets_hiding(&xml, also)
        }
    }

    /// [`redacted`](Self::redacted), with whether the filter stopped at its bound on
    /// open elements, whether it stopped at its bound on the filtered text and whether a
    /// key block whose lines are hidden is open at the end (0.8.0): none of them when the
    /// policy lets the secrets through, and the filter does not run.
    pub(crate) fn redaction(&self, text: &str) -> crate::redact::Redaction {
        if self.secrets_allowed() {
            crate::redact::Redaction {
                text: text.to_string(),
                too_many_open: false,
                too_large: false,
                rfc4716_open: false,
                pem_open: false,
            }
        } else {
            crate::redact::Redactor::default().redaction(text)
        }
    }

    /// A diff as the policy lets it out (0.8.0), filtered once. One with more elements
    /// open at once than the filter keeps track of, or whose filtered text would pass the
    /// most the filter gives out, is refused as `Protocol`, carrying the diff as the filter
    /// lets it out: a change past that line could not be seen.
    pub(crate) fn shown_diff(&self, diff: &str) -> Result<String, NetconfError> {
        let shown = self.redaction(diff);
        if shown.too_many_open {
            return Err(NetconfError::protocol_with(
                format!(
                    "compare: the diff has more than {} elements open at once, the most the \
                     secret filter keeps track of: a <name> written as it is in a text counts \
                     as one until it is closed — the diff is refused",
                    crate::redact::MAX_OPEN_ELEMENTS
                ),
                shown.text,
            ));
        }
        if shown.too_large {
            return Err(NetconfError::protocol_with(
                format!(
                    "compare: the filtered diff passed {} B, the most the secret filter gives \
                     out — the diff is refused",
                    crate::redact::MAX_FILTERED
                ),
                shown.text,
            ));
        }
        Ok(shown.text)
    }

    /// An error as the policy lets it out (0.5.13): what the device sent, carried in
    /// it, redacted as [`redacted`](Self::redacted) redacts a reply. Every error that
    /// carries the device's content passes here before it leaves the session; the
    /// parsing, the de-framer and the transport build their errors without a policy
    /// to hand.
    pub(crate) fn filtered(&self, e: NetconfError) -> NetconfError {
        if self.secrets_allowed() {
            e
        } else {
            redact_content(e)
        }
    }

    /// Whether the bound policy lets the device's secrets through.
    pub(crate) fn secrets_allowed(&self) -> bool {
        self.policy.as_ref().is_some_and(|p| p.secrets_allowed())
    }

    /// [`rpc_with_budget`](Self::rpc_with_budget) before the redaction: the reply as
    /// the device wrote it. For the crate's own comparisons — the drift guard, the
    /// check over a confirmed commit — which must see the device's state whole, and
    /// hand it on only filtered. Nothing returned from
    /// here may leave the crate unredacted.
    ///
    /// The reply is raw; an error is not. What the device sent that it carries is
    /// redacted under the policy before it is returned (0.5.13).
    pub(crate) async fn rpc_raw(
        &mut self,
        inner: &str,
        budget: ReplyBudget,
    ) -> Result<String, NetconfError> {
        match self.exchange(inner, budget, ReplyForm::Raw).await {
            Ok(xml) => Ok(xml),
            Err(e) => Err(self.filtered(e)),
        }
    }

    /// One request and its reply — see [`rpc_raw`](Self::rpc_raw).
    ///
    /// **One request at a time, and none on top of one that got no answer** (0.7.0).
    /// The session sends a request only when the one before it has been answered, so
    /// the next message from the device is the answer to the request just sent. A
    /// request that ends in anything but the device's answer — a timeout, a broken
    /// connection, a framing violation, a reply whose `message-id` is not this
    /// request's or cannot be read, a call given up before its answer came — leaves
    /// that broken: its answer may still come, and a request sent now would read it
    /// as its own. Junos leaves `message-id` out of some replies, so nothing would
    /// tell. A reply that came whole and was refused for what it holds — not text, a
    /// line longer than the filter reads, more elements open at once than the filter
    /// keeps track of, more filtered text than the filter gives out, not a readable
    /// `<rpc-reply>` — leaves what the request did on
    /// the device unknown (0.8.0). Either way the request is recorded as unanswered,
    /// and every request after it is refused before anything is sent. An
    /// `<rpc-error>` is the device's answer, and leaves the session as it was.
    ///
    /// The record is made before the request is sent, and cleared once its answer
    /// has been read (0.8.0). A call whose future is dropped while it waits — a
    /// timeout around it, a `select!` that takes another branch — leaves the record
    /// standing, with a reason of its own.
    ///
    /// The reply comes back in `form`: filtered under the policy, or raw (0.8.0).
    async fn exchange(
        &mut self,
        inner: &str,
        budget: ReplyBudget,
        form: ReplyForm,
    ) -> Result<String, NetconfError> {
        if let Some(refusal) = self.out_of_step() {
            return Err(refusal);
        }
        // Every request has been answered, so nothing is due from the device. Data
        // that is here all the same is something no request asked for: sent now, a
        // request would read it as its answer. What has arrived and not been read is
        // taken from the transport first, without waiting (0.8.0).
        let arrived = self.transport.take_arrived(BeforeRequest);
        self.decoder.push(&arrived);
        // The data goes with the error as its content, in chunked framing without the
        // chunk framing (0.8.0), so the filter reads it as it reads a finished reply.
        if self.decoder.holds_data() {
            self.unanswered = Some(Unanswered::Unasked);
            return Err(NetconfError::protocol_with(
                "the device sent data that no request asked for — the session is out of \
                 step, and sends nothing more",
                bytes_as_text(&self.decoder.partial_content()),
            ));
        }
        // One call is one request (0.7.0). Text that is not one is not sent: the
        // device would answer each, and the session reads one answer.
        if let Err(why) = rpc::one_request(inner, self.encode_mode == Framing::Eom) {
            return Err(NetconfError::protocol(format!(
                "the request is not one request, and was not sent: {why}"
            )));
        }
        self.transport.reply_budget(budget);
        self.msg_id += 1;
        let operation = operation_of(inner);
        // Recorded before it is sent (0.8.0): a call whose future is dropped while it
        // waits never comes back here, and its record stands.
        self.unanswered = Some(Unanswered::Request {
            message_id: self.msg_id,
            operation: operation.clone(),
            why: "the call was given up before its answer came",
            refused: false,
        });
        // A reply that came whole and was refused for what it holds has a reason of
        // its own (0.8.0): its answer has come.
        let (mut answer, refused) = match self.send_and_read(inner, form).await {
            Ok(xml) => (Ok(xml), false),
            Err(Failure::Refused(e)) => (Err(e), true),
            Err(Failure::Other(e)) => (Err(e), false),
        };
        let why = match &answer {
            Ok(_) | Err(NetconfError::Device(_)) => {
                self.unanswered = None;
                return answer;
            }
            Err(_) if refused => "a reply came whole and was refused",
            Err(NetconfError::Timeout { .. }) => "it got no answer within its time limit",
            Err(NetconfError::Transport(_)) => "the connection failed or ended before its answer",
            Err(_) => "what came back could not be read as its answer",
        };
        // A timeout names the request it cut off (0.7.0), as the record below does:
        // after what the transport said was going on, or alone when it said nothing.
        if let Err(NetconfError::Timeout { during, .. }) = &mut answer {
            let request = format!("request {} (<{operation}>)", self.msg_id);
            if during.is_empty() {
                *during = request;
            } else {
                during.push_str(&format!(" — {request}"));
            }
        }
        self.unanswered = Some(Unanswered::Request {
            message_id: self.msg_id,
            operation,
            why,
            refused,
        });
        answer
    }

    /// The request on the wire and what comes back — see [`exchange`](Self::exchange).
    async fn send_and_read(&mut self, inner: &str, form: ReplyForm) -> Result<String, Failure> {
        let env = rpc::wrap_rpc(self.msg_id, inner);
        if let Err(e) = self
            .transport
            .send(&encode(self.encode_mode, env.as_bytes()))
            .await
        {
            return Err(Failure::Other(with_partial(e, &self.decoder)));
        }
        let reply = read_message(&mut self.transport, &mut self.decoder)
            .await
            .map_err(Failure::Other)?;
        self.take_reply(reply, form)
    }

    /// The request this session sent and got no answer to, in words (0.7.0): which
    /// request it was — its element and `message-id` — what happened instead of an
    /// answer, and which session it was sent on. `None` while every request has been
    /// answered.
    ///
    /// It also says when the device has sent data that no request asked for: with
    /// every request answered, nothing is due from the device, and what is there
    /// before the next request goes out would be read as that request's answer —
    /// what the session has read, and what has arrived and the transport hands over
    /// without waiting just before the request goes out (0.8.0). What arrives after
    /// that, while the request is on its way, is read as its answer.
    ///
    /// When it is `Some`, the session sends nothing more: every request is refused
    /// with a `Protocol` error that says the same. The device may have carried the
    /// request out all the same. What to do is the consumer's to decide, and the
    /// crate has the pieces for it: [`close`](Self::close) this session, which
    /// hands over what the device still sends and lets go of its lock; then, on a
    /// new session, [`commit_history`](Self::commit_history) says whether a commit
    /// took effect.
    pub fn unanswered(&self) -> Option<String> {
        let unanswered = self.unanswered.as_ref()?;
        let session = match (&self.peer, self.session_id) {
            (Some(peer), Some(id)) => format!(" on session {id} to {peer}"),
            (Some(peer), None) => format!(" to {peer}"),
            (None, Some(id)) => format!(" on session {id}"),
            (None, None) => String::new(),
        };
        Some(match unanswered {
            Unanswered::Request {
                message_id,
                operation,
                why,
                ..
            } => format!("request {message_id} (<{operation}>){session}: {why}"),
            Unanswered::Unasked => {
                format!("the device sent data that no request asked for{session}")
            }
        })
    }

    /// The refusal for a session with an unanswered request — see
    /// [`unanswered`](Self::unanswered).
    fn out_of_step(&self) -> Option<NetconfError> {
        let unanswered = self.unanswered()?;
        // What is known of what the device may still send (0.8.0): after a reply that
        // came whole and was refused, the answer has come.
        let known = match self.unanswered.as_ref()? {
            Unanswered::Request { refused: true, .. } => {
                "What the request did on the device is not known."
            }
            Unanswered::Request { .. } => {
                "Its answer may still come, and a new request would read it as its own."
            }
            Unanswered::Unasked => "More may come, and a new request would read it as its answer.",
        };
        Some(NetconfError::protocol(format!(
            "the session is out of step, and sends nothing more — {unanswered}. {known} \
             Close the session, check that the device answers, and read its state on a \
             new one"
        )))
    }

    /// The `message-id` of the last request this session handed to the transport, 0
    /// before the first (0.7.0). A request refused before it is sent leaves it as it
    /// was, so read before and after a request it tells whether the request was
    /// handed to the transport.
    pub(crate) fn last_message_id(&self) -> u64 {
        self.msg_id
    }

    /// A reply as the session reads every one: text, the answer to the request just
    /// sent, and an `<rpc-reply>` — its errors failing the call, its warnings kept
    /// for `take_warnings`. The reply in `form`, when it is a success: as the device
    /// wrote it, or through the policy's filter (0.8.0).
    ///
    /// A reply refused for what it holds is a [`Failure::Refused`]; a `message-id`
    /// that is not the request's, and the device's `<rpc-error>`, are
    /// [`Failure::Other`] (0.8.0).
    fn take_reply(&mut self, reply: Vec<u8>, form: ReplyForm) -> Result<String, Failure> {
        // What came instead of text goes with the error, every byte of it (0.5.13).
        let xml = String::from_utf8(reply).map_err(|e| {
            Failure::Refused(NetconfError::protocol_with(
                "rpc-reply is not valid UTF-8",
                bytes_as_text(e.as_bytes()),
            ))
        })?;

        // A line longer than the filter reads refuses the reply when the policy filters
        // (0.8.0), before anything else is read of it: the filter would not read the
        // line, and reaching the bound is never silent. The reply goes with the error,
        // through the filter, which hides that line and what follows it. Under a policy
        // that lets the secrets through, the filter does not run and the reply is read
        // as any is.
        if !self.secrets_allowed()
            && let Some(n) = crate::redact::line_past_the_bound(&xml)
        {
            return Err(Failure::Refused(NetconfError::protocol_with(
                format!(
                    "rpc-reply: a line of the reply ({n} B) exceeds the maximum ({} B) the \
                     secret filter reads in one line",
                    crate::redact::MAX_FILTER_LINE
                ),
                xml,
            )));
        }

        // A reply that leaves filtered is filtered here, once (0.8.0): one with more
        // elements open at once than the filter keeps track of, or whose filtered text
        // would pass the most the filter gives out, is refused as one with a line past the
        // bound is, with the reply as the filter lets it out, which hides the line that
        // passes the bound and what follows it.
        let filtered = match form {
            ReplyForm::Filtered => {
                let shown = self.redaction(&xml);
                if shown.too_many_open {
                    return Err(Failure::Refused(NetconfError::protocol_with(
                        format!(
                            "rpc-reply: the reply has more than {} elements open at once, the \
                             most the secret filter keeps track of — the reply is refused",
                            crate::redact::MAX_OPEN_ELEMENTS
                        ),
                        shown.text,
                    )));
                }
                if shown.too_large {
                    return Err(Failure::Refused(NetconfError::protocol_with(
                        format!(
                            "rpc-reply: the filtered reply passed {} B, the most the secret \
                             filter gives out — the reply is refused",
                            crate::redact::MAX_FILTERED
                        ),
                        shown.text,
                    )));
                }
                Some(shown.text)
            }
            ReplyForm::Raw => None,
        };

        // The reply must be the answer to THIS request.
        //
        // `message-id` was sent and then never looked at, so anything arriving on
        // the channel was accepted as the answer — a late reply to an earlier RPC,
        // or a notification. The caller would then read one operation's result as
        // another's, which in a compare-then-commit sequence means approving one
        // diff and committing against a different one.
        //
        // A missing `message-id` is tolerated: Junos omits it on some replies, and
        // refusing those would break ordinary use for no gain. What is refused is a
        // `message-id` that is present and is not, byte for byte, the one this
        // request was sent with. RFC 6241 §4.1 has the device echo the attribute as
        // sent, and this crate writes it, so there is nothing to parse (0.5.11): the
        // text either is the request's or it is not. It used to be read as a number
        // and compared as one, which took `007`, `+7` and `" 7 "` for 7 — and
        // before that a malformed one was read as missing, and so let through
        // without the one check that ties a reply to a request.
        //
        // The reply goes with the error, not only its id (0.5.13): what it answers
        // is in the reply.
        //
        // An attribute of the `<rpc-reply>` that cannot be read refuses the reply
        // (0.7.0): whether a `message-id` is among them cannot be told, so it is not
        // taken for an absent one.
        let message_id = rpc::reply_message_id_raw(&xml);
        if matches!(message_id, rpc::ReplyMessageId::Unreadable) {
            return Err(Failure::Other(NetconfError::protocol_with(
                format!(
                    "the <rpc-reply> has an attribute that cannot be read — its message-id \
                     cannot be checked against the request's ({})",
                    self.msg_id
                ),
                xml,
            )));
        }
        if let rpc::ReplyMessageId::Read(raw) = message_id
            && raw != self.msg_id.to_string()
        {
            return Err(Failure::Other(NetconfError::protocol_with(
                format!(
                    "reply message-id `{}` does not match the request's ({}) — this is \
                         an answer to something else, or the device did not echo the id as \
                         it was sent",
                    // The device's id, filtered as the reply is (0.5.13).
                    printable(&self.redacted(raw.clone())),
                    self.msg_id
                ),
                xml,
            )));
        }

        // Every `<rpc-error>` is reported. An error fails the call and carries the
        // rest of the reply's with it; warnings alone do not fail it, and are kept
        // for `take_warnings`. What the device wrote in them goes through the
        // policy's filter before it is made printable, and when it filters, the text
        // that stood inside a secret element in them is hidden beside what it hides
        // (0.8.0).
        let filter = |text: &str| self.redacted(text.to_string());
        let read = rpc::read_rpc_reply(&xml, &filter, !self.secrets_allowed())
            .map_err(Failure::Refused)?
            .finish(|text, also| self.redacted_hiding(text, also));
        let warnings = rpc::split_reply_errors(read).map_err(Failure::Other)?;
        self.warnings.extend(warnings);
        Ok(filtered.unwrap_or(xml))
    }

    /// `<close-session/>`, then close the transport. Returns the [`SessionEnd`]
    /// (0.5.13): every warning the session holds — those of the replies before it
    /// that [`take_warnings`](Self::take_warnings) has not handed over, and those of
    /// the device's reply to `<close-session/>`, since nothing could take them after
    /// — and what the device said over SSH, which the transport returns as it
    /// closes.
    ///
    /// What goes wrong is reported as it is for any request: a send that fails, a
    /// reply that does not come in time or is left incomplete, a reply that cannot
    /// be read or is not the answer to this request, and an `<rpc-error>`, which is
    /// the device refusing. A device that ends the session without replying has
    /// ended it — unless it left a message incomplete, or said something over SSH as
    /// it ended (an exit status or signal, a disconnect message); then that is the
    /// answer, and it is reported. What it wrote on stderr as it ended is no answer:
    /// it is in the `SessionEnd`, before what the transport hands over (0.8.0).
    /// The transport is closed either way. Every
    /// failure is [`CloseFailed`](NetconfError::CloseFailed), carrying the error
    /// and the `SessionEnd`, so the warnings reach the caller then too; when the
    /// close-session and the closing of the transport both fail, the error is
    /// `CleanupFailed` with the step `"close"`.
    ///
    /// With a request [`unanswered`](Self::unanswered), `<close-session/>` is not
    /// sent (0.7.0): what came back would be read as its answer. The transport is
    /// closed, and what the device still sends on the way — the late answer, when
    /// it comes — is in what the transport hands over. Ending the session is what
    /// lets go of its lock on the device.
    pub async fn close(mut self) -> Result<SessionEnd, NetconfError> {
        // With a request unanswered, `<close-session/>` is not sent (0.7.0): what
        // came back would be read as its answer. The transport is closed, and what
        // the device still sends on the way — the late answer, if it comes — is
        // what the transport hands over.
        let mut wrote_as_it_ended = None;
        let answered = if self.unanswered.is_some() {
            Ok(())
        } else {
            match self.close_session().await {
                Ok(wrote) => {
                    wrote_as_it_ended = wrote;
                    Ok(())
                }
                Err(e) => Err(self.filtered(e)),
            }
        };
        let allowed = self.secrets_allowed();
        let filter = |e: NetconfError| if allowed { e } else { redact_content(e) };
        let mut end = SessionEnd {
            warnings: std::mem::take(&mut self.warnings),
            ssh: SshMessages::default(),
        };
        let closed = match self.transport.close().await {
            Ok(ssh) => {
                end.ssh = if allowed { ssh } else { redact_ssh(ssh) };
                Ok(())
            }
            Err(e) => Err(filter(e)),
        };
        // What the device wrote on stderr as it ended the session without an answer
        // came before what the transport hands over as it closes (0.8.0).
        end.ssh.stderr = joined_stderr(wrote_as_it_ended, end.ssh.stderr.take());
        let error = match (answered, closed) {
            (Ok(()), Ok(())) => return Ok(end),
            (Ok(()), Err(e)) | (Err(e), Ok(())) => e,
            (Err(e), Err(c)) => NetconfError::CleanupFailed {
                error: Box::new(e),
                cleanup: vec![("close", c)],
            },
        };
        Err(NetconfError::CloseFailed {
            error: Box::new(error),
            end: Box::new(end),
        })
    }

    /// Send `<close-session/>` and read the device's answer — see
    /// [`close`](Self::close). `Ok` holds what the device wrote on stderr as it
    /// ended the session without answering, as the transport gave it; `None` when
    /// it answered or wrote nothing (0.8.0).
    async fn close_session(&mut self) -> Result<Option<String>, NetconfError> {
        // `close-session` is an ordinary request, whatever was sent before it.
        self.transport.reply_budget(ReplyBudget::PerRpc);
        self.msg_id += 1;
        let env = rpc::wrap_rpc(self.msg_id, "<close-session/>");
        if let Err(e) = self
            .transport
            .send(&encode(self.encode_mode, env.as_bytes()))
            .await
        {
            return Err(with_partial(e, &self.decoder));
        }
        // RFC 6241: wait for the device's reply before tearing the transport
        // down. Closing immediately is an abrupt disconnect from the device's point
        // of view, and it loses whatever the device had to say about the session.
        // The wait is bounded by the transport's own read budget.
        //
        // A device that simply closes instead of replying has still ended the
        // session, and that is not a failure — unless it left a message
        // incomplete. Everything else is read as any reply is (0.5.13; the send,
        // the wait and the reply used to be ignored).
        //
        // It has not ended it cleanly when it said something over SSH as it ended:
        // an exit status or signal, or a disconnect message, is the answer then, and
        // goes to the caller (0.5.13). The login banner was said at the login, not
        // at the end, and does not count.
        //
        // What it wrote on stderr as it ended is no answer either, and goes with the
        // close (0.8.0).
        let reply = match read_message(&mut self.transport, &mut self.decoder).await {
            Ok(reply) => reply,
            Err(NetconfError::Transport(TransportError::Closed { partial, ssh, .. }))
                if partial.is_empty()
                    && ssh.exit_status.is_none()
                    && ssh.exit_signal.is_none()
                    && ssh.disconnect.is_none() =>
            {
                return Ok(ssh.stderr);
            }
            Err(e) => return Err(e),
        };
        self.take_reply(reply, ReplyForm::Raw)
            .map(|_| None)
            .map_err(Failure::into_error)
    }
}

/// What a session hands over as it ends — see [`NetconfSession::close`] (0.5.13).
#[derive(Debug, Clone, Default)]
pub struct SessionEnd {
    /// Every warning the session held: those of earlier replies that
    /// [`take_warnings`](NetconfSession::take_warnings) had not handed over, then
    /// those of the reply to `<close-session/>`, in the device's order. When that
    /// reply holds an error — the device refusing to close — its warnings are with
    /// that error, in the `also` of the `Device` error in
    /// [`CloseFailed`](NetconfError::CloseFailed), as for any reply, and not here.
    pub warnings: Vec<DeviceError>,
    /// What the device said over SSH, as the transport returned it when it closed —
    /// the login banner, the subsystem's exit status or signal, a disconnect
    /// message — with the device's secrets redacted unless the policy lets them
    /// through. Empty for a transport that is not SSH, and when closing the
    /// transport failed: then it is in that error.
    ///
    /// When the device ended the session without answering `<close-session/>`,
    /// `stderr` begins with what it wrote on stderr as it ended, and holds that
    /// also when closing the transport failed (0.8.0).
    pub ssh: SshMessages,
}

/// What a typed helper is about to do, for [`NetconfSession::permit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// A read, or a step that changes nothing on the device or in its candidate:
    /// a configuration read, a command, compare.
    Read,
    /// A step that changes the device or its candidate: load, commit, commit
    /// confirmed, rollback — and lock, unlock and discard (0.7.0; they passed as
    /// reads), since the candidate is shared: a lock shuts others out of it, and a
    /// discard throws away what they had in it. Commit check too (0.8.0): on Junos
    /// it confirms a pending confirmed commit.
    Change,
}

/// The refusal for a session with no policy bound.
pub(crate) fn no_policy_bound() -> NetconfError {
    NetconfError::Policy(
        "no policy bound to the session — nothing is permitted, as under \
         ConfigPolicy::all_deny(). Bind one with set_policy(); use \
         ConfigPolicy::all_free(Rwd) if you deliberately want everything allowed"
            .into(),
    )
}

/// The name of a request's element, for [`NetconfSession::unanswered`]: what stands
/// between the first `<` and the first whitespace, `/` or `>`, when it is an XML
/// name; `request` for anything else. The crate writes the requests of its typed
/// helpers; a raw one is the consumer's own text.
fn operation_of(inner: &str) -> String {
    let name: String = inner
        .trim_start()
        .strip_prefix('<')
        .unwrap_or_default()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .collect();
    if name.is_empty() {
        "request".to_string()
    } else {
        name
    }
}

/// Read one complete message: pump the transport until the de-framer yields one.
///
/// When the transport ends before a message is complete, or runs out of time, the
/// incomplete message goes with the error (0.5.13): in chunked framing its content,
/// without the chunk framing, so the filter reads it as it reads a finished reply
/// (0.8.0).
async fn read_message<T: NetconfTransport>(
    transport: &mut T,
    decoder: &mut Decoder,
) -> Result<Vec<u8>, NetconfError> {
    loop {
        if let Some(msg) = decoder.next_message()? {
            return Ok(msg);
        }
        let chunk: Bytes = match transport.recv().await {
            Ok(chunk) => chunk,
            Err(e) => return Err(with_partial(e, decoder)),
        };
        if chunk.is_empty() {
            return Err(NetconfError::Transport(TransportError::Closed {
                detail: "peer closed before a complete message".into(),
                partial: bytes_as_text(&decoder.partial_content()),
                ssh: Box::default(),
            }));
        }
        decoder.push(&chunk);
    }
}

/// `e`, with the incomplete message in `decoder` put in it, when `e` is a timeout or
/// an ended connection — the errors that can cut a message off. In chunked framing
/// that is the message's content, without the chunk framing (0.8.0). Every other
/// error is returned as it is.
fn with_partial(e: NetconfError, decoder: &Decoder) -> NetconfError {
    let held = || bytes_as_text(&decoder.partial_content());
    match e {
        NetconfError::Timeout {
            op,
            limit,
            during,
            stderr,
            ..
        } => NetconfError::Timeout {
            op,
            limit,
            during,
            partial: held(),
            stderr,
        },
        NetconfError::Transport(TransportError::Closed { detail, ssh, .. }) => {
            NetconfError::Transport(TransportError::Closed {
                detail,
                partial: held(),
                ssh,
            })
        }
        other => other,
    }
}

/// `e`, the error of a session that ends before it began, with all that is left of
/// what the device wrote on stderr (0.8.0): put after the text a timeout carries, or,
/// for an error that has no place of its own for it, around the error in
/// [`WithStderr`](NetconfError::WithStderr) when there is any. An error that has a
/// place of its own for it besides a timeout's — what the device said over SSH, or a
/// `WithStderr` — is returned as it is, and nothing is taken for it.
fn with_stderr_at_end<T: NetconfTransport>(mut e: NetconfError, transport: &mut T) -> NetconfError {
    match &mut e {
        NetconfError::Timeout { stderr, .. } => {
            let carried = Some(std::mem::take(stderr));
            *stderr =
                joined_stderr(carried, transport.take_stderr_at_end(Ending)).unwrap_or_default();
            e
        }
        NetconfError::Transport(
            TransportError::Closed { .. } | TransportError::SubsystemUnavailable { .. },
        )
        | NetconfError::CloseFailed { .. }
        | NetconfError::WithStderr { .. } => e,
        _ => match transport.take_stderr_at_end(Ending) {
            Some(stderr) if !stderr.is_empty() => NetconfError::WithStderr {
                stderr,
                error: Box::new(e),
            },
            _ => e,
        },
    }
}

/// Two texts the device wrote on stderr as one, `first` before `then`, joined by a
/// line break written out as `\n`, as the transport writes one in the text it
/// hands over (0.8.0). One alone is returned as it is, and no line break goes next
/// to an empty one.
fn joined_stderr(first: Option<String>, then: Option<String>) -> Option<String> {
    match (first, then) {
        (Some(first), Some(then)) if first.is_empty() => Some(then),
        (Some(first), Some(then)) if then.is_empty() => Some(first),
        (Some(first), Some(then)) => Some(format!("{first}\\n{then}")),
        (first, then) => first.or(then),
    }
}

/// `e` with what the device sent, carried in it, redacted by
/// [`redact_secrets`](crate::redact::redact_secrets) — the filter a reply passes
/// (0.5.13). Every field 0.5.13 put in an error for the device's content passes it,
/// and the text of an `Io` error, nested errors included; nothing else in the error
/// is touched.
pub(crate) fn redact_content(e: NetconfError) -> NetconfError {
    use crate::redact::redact_secrets as redact;
    match e {
        NetconfError::Protocol { detail, received } => NetconfError::Protocol {
            detail,
            received: received.map(|r| redact(&r)),
        },
        NetconfError::Timeout {
            op,
            limit,
            during,
            partial,
            stderr,
        } => NetconfError::Timeout {
            op,
            limit,
            // Not the device's: the crate's own words and the request's element name.
            during,
            partial: redact(&partial),
            // Redacted and made printable by the transport, like the `stderr` of
            // `SubsystemUnavailable` below. Its lines are one line now, and a
            // second redaction would read them as one statement.
            stderr,
        },
        NetconfError::Drift { fresh } => NetconfError::Drift {
            fresh: redact(&fresh),
        },
        // The commit entries are filtered where they are built, before they are
        // made printable; the diff is the device's text as it wrote it.
        NetconfError::ChangedSinceConfirmed(mut c) => {
            c.diff = c.diff.map(|d| redact(&d));
            c.diff_error = c.diff_error.map(|e| Box::new(redact_content(*e)));
            NetconfError::ChangedSinceConfirmed(c)
        }
        NetconfError::Transport(TransportError::Closed {
            detail,
            partial,
            ssh,
        }) => NetconfError::Transport(TransportError::Closed {
            detail,
            partial: redact(&partial),
            ssh: Box::new(redact_ssh(*ssh)),
        }),
        // A transport other than russh's hands on its text as it got it, and that
        // can be what the device said.
        NetconfError::Transport(TransportError::Io(text)) => {
            NetconfError::Transport(TransportError::Io(redact(&text)))
        }
        NetconfError::Transport(TransportError::SubsystemUnavailable { stderr, ssh }) => {
            NetconfError::Transport(TransportError::SubsystemUnavailable {
                stderr,
                ssh: Box::new(redact_ssh(*ssh)),
            })
        }
        NetconfError::CommittedThenFailed { reply, error } => NetconfError::CommittedThenFailed {
            reply: redact(&reply),
            error: Box::new(redact_content(*error)),
        },
        NetconfError::CommitUnanswered(inner) => {
            NetconfError::CommitUnanswered(Box::new(redact_content(*inner)))
        }
        NetconfError::WithReplies { replies, error } => NetconfError::WithReplies {
            replies: replies
                .into_iter()
                .map(|(step, reply)| (step, redact(&reply)))
                .collect(),
            error: Box::new(redact_content(*error)),
        },
        NetconfError::CloseFailed { error, mut end } => {
            end.ssh = redact_ssh(end.ssh);
            NetconfError::CloseFailed {
                error: Box::new(redact_content(*error)),
                end,
            }
        }
        NetconfError::CleanupFailed { error, cleanup } => NetconfError::CleanupFailed {
            error: Box::new(redact_content(*error)),
            cleanup: cleanup
                .into_iter()
                .map(|(step, e)| (step, redact_content(e)))
                .collect(),
        },
        // `stderr` is redacted and made printable by the transport, as a timeout's is.
        NetconfError::WithStderr { stderr, error } => NetconfError::WithStderr {
            stderr,
            error: Box::new(redact_content(*error)),
        },
        other => other,
    }
}

/// What the kept login banner ends in when the device sent more of it than is kept
/// (0.8.0).
pub(crate) const BANNER_CUT: &str = "[cut: the login banner came to more than 4096 bytes, \
                                     counting the line breaks between banners, and the rest \
                                     was not kept]";

/// [`redact_content`] for what the device said over SSH.
fn redact_ssh(mut ssh: SshMessages) -> SshMessages {
    use crate::redact::redact_secrets as redact;
    // `stderr` is redacted and printable where the transport put it. The language
    // tags, and the name of a signal that is not a standard one, are the device's
    // text as much as the message beside them (0.8.0).
    ssh.banner = ssh.banner.map(|b| redact_banner(&b));
    if let Some(s) = ssh.exit_signal.as_mut() {
        s.name = redact(&s.name);
        s.message = redact(&s.message);
        s.language = redact(&s.language);
    }
    if let Some(d) = ssh.disconnect.as_mut() {
        d.description = redact(&d.description);
        d.language = redact(&d.language);
    }
    ssh
}

/// The login banner redacted (0.8.0). A banner that ends in [`BANNER_CUT`] was cut
/// by the cap, and the line the cut falls in, from the last line break before the
/// note to the space before it, is hidden whole as well: what makes a word on it a
/// secret may be in what was dropped. The note stays. A banner the device itself
/// ends in that note loses its last line too.
fn redact_banner(banner: &str) -> String {
    let Some(kept) = banner.strip_suffix(BANNER_CUT) else {
        return crate::redact::redact_secrets(banner);
    };
    let kept = kept.strip_suffix(' ').unwrap_or(kept);
    let cut_line = kept.rfind('\n').map_or(0, |n| n + 1)..kept.len();
    crate::redact::redact_secrets_hiding(banner, &[cut_line])
}
