// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed Junos helpers on top of the generic RPC layer. Each asks the session's
//! policy first, builds a Junos RPC and sends it through the session's one generic
//! request, the path [`NetconfSession::rpc`] takes too. A consumer uses these rather
//! than assembling XML by hand.
//!

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};

use crate::error::{ConfirmedCheck, DeviceChanged, NetconfError};
use crate::rpc::{MAX_COMMIT_HISTORY, local_eq};
use crate::session::{Action, NetconfSession};
use crate::transport::{NetconfTransport, ReplyBudget};
use crate::wire::printable;

/// How a configuration is loaded into the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadAction {
    /// Merge into what is already there — the ordinary case.
    Merge,
    /// Replace the affected stanzas — `replace:` tags in the payload.
    Replace,
    /// Overwrite the whole configuration. **Dangerous.**
    ///
    /// The filter does not look at the action itself. A `Format::Set` payload always
    /// loads as `set`, so the action has no effect there; `Text` and `Xml`, where it
    /// does, are accepted only under the deliberate `all_free(Rwd)`.
    Override,
}

/// The payload format for `load-configuration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Curly-brace stanza text (`configuration-text`).
    Text,
    /// `set` commands (`configuration-set`) — the only format the filter can check.
    Set,
    /// XML (`configuration`).
    Xml,
}

impl LoadAction {
    fn as_attr(self) -> &'static str {
        match self {
            LoadAction::Merge => "merge",
            LoadAction::Replace => "replace",
            LoadAction::Override => "override",
        }
    }
}

/// The most characters a commit comment may hold (0.7.0). Junos takes a comment of
/// up to 512 bytes on one line, and a comment is printable ASCII, so a character is
/// a byte. A longer one is refused before anything is sent — see
/// [`commit`](NetconfSession::commit).
pub const MAX_COMMIT_COMMENT: usize = 512;

impl<T: NetconfTransport> NetconfSession<T> {
    /// Lock the candidate database.
    ///
    /// **Every typed helper passes the session's policy first** (0.5.11): with no
    /// policy bound, or `all_deny`, it refuses before anything goes on the wire.
    ///
    /// **Every typed helper returns the device's `<rpc-reply>`** (0.5.13), with its
    /// secrets redacted unless the policy lets them through — see
    /// [`rpc`](crate::NetconfSession::rpc). Junos answers this one with `<ok/>`; the
    /// helpers that returned `()` dropped whatever the device answered.
    ///
    /// The session remembers that it holds the lock (0.7.0), until
    /// [`unlock`](Self::unlock) goes through: the cleanup after a failed change
    /// discards the candidate only under the session's own lock. A lock taken with
    /// the raw [`rpc`](crate::NetconfSession::rpc) is not seen.
    ///
    /// **A lock is a change** (0.7.0; it passed as a read): it shuts everyone else
    /// out of the candidate, so a policy that permits no change refuses it —
    /// `read_only`, `all_free(Ro)`, rules without a change grant. So are
    /// [`unlock`](Self::unlock), [`discard_changes`](Self::discard_changes) and
    /// [`rollback`](Self::rollback) to 0, which throw away what is in the shared
    /// candidate, others' work included.
    ///
    /// **The lock is taken only when the device confirms it** (0.8.0): the reply holds
    /// `<ok/>` as a child of `<rpc-reply>`, with or without a warning beside it, as
    /// RFC 6241 §7.5 has it. Any other reply without an `<rpc-error>` is refused as
    /// [`Protocol`](NetconfError::Protocol), carrying the reply as the policy lets it
    /// out, and the session does not take itself to hold the lock. An `<rpc-error>` is
    /// the device's [`Device`](NetconfError::Device) error.
    pub async fn lock(&mut self) -> Result<String, NetconfError> {
        self.permit(Action::Change)?;
        let reply = self
            .rpc("<lock><target><candidate/></target></lock>")
            .await?;
        let reply = confirmed_by_ok("lock", reply)?;
        self.locked = true;
        Ok(reply)
    }

    /// Unlock the candidate database. Returns the device's `<rpc-reply>` (0.5.13) —
    /// see [`lock`](Self::lock).
    ///
    /// **The lock is let go of only when the device confirms it** (0.8.0): the reply
    /// holds `<ok/>` as a child of `<rpc-reply>`, with or without a warning beside it,
    /// as RFC 6241 §7.6 has it. Any other reply without an `<rpc-error>` is refused as
    /// [`Protocol`](NetconfError::Protocol), carrying the reply as the policy lets it
    /// out, and the session still takes itself to hold the lock. An `<rpc-error>` is
    /// the device's [`Device`](NetconfError::Device) error.
    pub async fn unlock(&mut self) -> Result<String, NetconfError> {
        self.permit(Action::Change)?;
        let reply = self
            .rpc("<unlock><target><candidate/></target></unlock>")
            .await?;
        let reply = confirmed_by_ok("unlock", reply)?;
        self.locked = false;
        Ok(reply)
    }

    /// Load configuration into the candidate. `payload` is XML-escaped for `Set` and
    /// `Text`; `Xml` is passed as written.
    ///
    /// **Enforces the session's policy.** This is the one write entry point that
    /// carries a payload, and the check happens HERE, inside the library, fail-closed:
    ///
    /// - **No policy bound** ([`set_policy`](crate::NetconfSession::set_policy)), or
    ///   one that permits no change — `all_deny`, `read_only`, `all_free(Ro)`, rules
    ///   without a change grant — means refused. Someone who deliberately wants
    ///   everything binds `ConfigPolicy::all_free(Rwd)`.
    /// - **`Format::Set`** means the payload is parsed — unparsable is refused — and
    ///   checked against the policy before anything goes on the wire. It is sent
    ///   without its `#` comments, as the policy read it (0.5.13). A `rename` or
    ///   `copy` line's target must not be in the candidate configuration already,
    ///   nor be written by a line before it (0.5.13): the candidate is read first,
    ///   and if it is there the payload is refused as `Policy` and nothing is sent.
    ///   A candidate that cannot be read refuses it too (0.7.0). The lines are judged
    ///   with their verbs, as
    ///   [`check_set_payload`](crate::ConfigPolicy::check_set_payload) judges them:
    ///   `wildcard delete` and `replace` need `all_free(Rwd)`, and a `rename` or a
    ///   `copy` a rule for everything under its target (0.7.0).
    /// - **`Text` and `Xml`** cannot be parsed and checked, so they are refused
    ///   UNLESS the policy is `all_free(Rwd)`: full control as an explicit choice,
    ///   never as a gap.
    ///
    /// The raw [`rpc`](crate::NetconfSession::rpc) is the low-level layer and goes
    /// around this; the guarantee is about the typed helpers.
    ///
    /// Returns the device's `<rpc-reply>` (0.5.13) — see [`lock`](Self::lock). Junos
    /// answers with `<load-configuration-results>`.
    pub async fn load_configuration(
        &mut self,
        payload: &str,
        action: LoadAction,
        format: Format,
    ) -> Result<String, NetconfError> {
        let lines = {
            let policy = self.permit(Action::Change)?;
            match format {
                Format::Set => {
                    // Fail-closed: a payload we cannot parse safely — unknown verb,
                    // empty path, unbalanced quote — is refused, never sent unchecked.
                    let lines = crate::policy::parse_set_lines(payload).map_err(|e| {
                        NetconfError::Policy(format!("could not parse payload: {e}"))
                    })?;
                    if let Err(v) = policy.check_lines(&lines) {
                        return Err(NetconfError::Policy(v.reason));
                    }
                    lines
                }
                Format::Text | Format::Xml => {
                    if !policy.is_all_free_rwd() {
                        return Err(NetconfError::Policy(format!(
                            "policy enforcement is only implemented for Format::Set \
                             (got {format:?}); raw Text/Xml loads require the deliberate \
                             ConfigPolicy::all_free(Rwd)"
                        )));
                    }
                    Vec::new()
                }
            }
        };
        self.no_target_there(&lines).await?;
        let inner = match format {
            // Set and Text are TEXT inside their elements, so they are escaped: a
            // `&` or a `<` in a description would otherwise break the envelope.
            //
            // Xml is not text. `<configuration>` must contain real child elements,
            // and escaping them turns the whole configuration into a single string
            // of `&lt;`, which the device rejects as a syntax error. The payload is
            // therefore passed through verbatim — the caller supplies XML and owns
            // its well-formedness, exactly as the format name says.
            //
            // That is also why this format needs a deliberate `all_free(Rwd)`: it
            // cannot be parsed into changes, so the filter cannot check it.
            // The set payload goes without its `#` comments, as the policy read it
            // (0.5.13).
            Format::Set => format!(
                "<load-configuration action=\"set\" format=\"text\"><configuration-set>{}</configuration-set></load-configuration>",
                xml_escape(&crate::policy::without_comments(payload))
            ),
            Format::Text => format!(
                "<load-configuration action=\"{}\" format=\"text\"><configuration-text>{}</configuration-text></load-configuration>",
                action.as_attr(),
                xml_escape(payload)
            ),
            Format::Xml => format!(
                "<load-configuration action=\"{}\"><configuration>{payload}</configuration></load-configuration>",
                action.as_attr()
            ),
        };
        self.rpc(&inner).await
    }

    /// `commit check` — have the device check the candidate. It waits under
    /// `per_rpc`, never `per_commit`.
    ///
    /// **A commit check is a change** (0.8.0): Juniper documents that it confirms a
    /// pending confirmed commit, which cancels the rollback and commits the
    /// candidate at once. So a policy that permits no change refuses it before
    /// anything is sent, as it refuses [`lock`](Self::lock). While the session keeps
    /// the record of a confirmed commit it made — see
    /// [`confirmed_commit`](Self::confirmed_commit) — it is refused as
    /// [`Policy`](NetconfError::Policy) before anything is sent:
    /// [`commit`](Self::commit) is the call that confirms it, with its check that the
    /// device has not changed.
    ///
    /// Returns the device's `<rpc-reply>`, with its secrets redacted unless the
    /// policy lets them through — see [`rpc`](crate::NetconfSession::rpc) (0.5.13).
    /// Junos answers with `<commit-results>`, one `<routing-engine>` for each it
    /// checked on, and the reply is what the check found; it used to be dropped.
    pub async fn commit_check(&mut self) -> Result<String, NetconfError> {
        self.permit(Action::Change)?;
        if self.confirmed.is_some() {
            return Err(NetconfError::Policy(
                "commit_check: this session keeps the record of a confirmed commit it made, \
                 and on Junos a commit check confirms a pending confirmed commit — commit() \
                 is the call that confirms it, with its check that the device has not \
                 changed (denied, fail-closed)"
                    .into(),
            ));
        }
        self.rpc("<commit-configuration><check/></commit-configuration>")
            .await
    }

    /// Commit, with an optional log message — the Junos `commit comment`.
    ///
    /// A refusal from the device comes back as the device's own `Device` error. A
    /// commit that got no readable answer comes back as
    /// [`CommitUnanswered`](NetconfError::CommitUnanswered), carrying what happened.
    /// A commit the session does not send, on a session that is out of step — see
    /// [`unanswered`](crate::NetconfSession::unanswered) — is the session's
    /// `Protocol` refusal, as it is (0.7.0): nothing was sent.
    ///
    /// With [`set_synchronize_commits`](crate::NetconfSession::set_synchronize_commits)
    /// on, `<synchronize/>` comes first inside `<commit-configuration>`.
    ///
    /// Waits under [`Timeouts::per_commit`](crate::Timeouts::per_commit) when that is
    /// set, and under `per_rpc` when it is not.
    ///
    /// A commit changes the device, so a policy that permits no change refuses it
    /// before anything is sent (0.5.11): no policy bound, `all_deny`, `read_only`,
    /// `all_free(Ro)`, or rules without a change grant.
    ///
    /// **A comment is one line of printable ASCII** (0.7.0): the characters from
    /// U+0020 to U+007E and a tab, at most [`MAX_COMMIT_COMMENT`] of them. Anything
    /// else — a control character such as a line break, NUL or ESC, or a character
    /// outside ASCII — is refused as [`Policy`](NetconfError::Policy) before anything
    /// is sent, under every policy, `all_free(Rwd)` included. Such a character went
    /// into `<log>` as it stood: a NUL or an ESC made the request invalid XML, and a
    /// line break made a log of several lines.
    ///
    /// **What a bare `commit` does not give you.** It puts the WHOLE candidate into
    /// operation, and the candidate is shared: what someone else has left there
    /// uncommitted goes with it, and so does anything loaded with the raw
    /// [`rpc`](crate::NetconfSession::rpc). The policy read what this session
    /// loaded, not what this commit puts into operation. Called on its own, it
    ///
    /// - shows you nothing of what goes into operation — there is no diff;
    /// - holds no lock, so the candidate can change between your load and your
    ///   commit;
    /// - checks nothing against what you approved.
    ///
    /// That is yours to choose. To know what a commit carries, read
    /// [`compare`](Self::compare) first; to have it held to what you approved, use
    /// [`prepare_change`](Self::prepare_change) and
    /// [`confirm_commit`](Self::confirm_commit), which lock, give you the diff, and
    /// commit only when the candidate still is what you saw.
    ///
    /// **When the session keeps the record of a confirmed commit made on it** — see
    /// [`confirmed_commit`](Self::confirmed_commit) — this is taken for the commit
    /// that confirms it, and it first checks that the device is as it was right
    /// after the confirmed commit (0.5.12): its last commit is still that one, and
    /// its candidate is clean. If either has changed, the commit is
    /// withheld as [`ChangedSinceConfirmed`](NetconfError::ChangedSinceConfirmed), and
    /// the device rolls the confirmed commit back by itself when its timeout runs
    /// out. The state a change was approved in has to be the state it is confirmed
    /// in; a confirming commit would otherwise also commit whatever someone else
    /// loaded in between.
    ///
    /// Returns the device's `<rpc-reply>` to the commit, redacted as
    /// [`commit_check`](Self::commit_check)'s is (0.5.13): Junos answers with
    /// `<commit-results>`, naming each routing engine that committed.
    pub async fn commit(&mut self, comment: Option<&str>) -> Result<String, NetconfError> {
        self.permit(Action::Change)?;
        // How the comment is written, whatever the access, before anything is sent.
        if let Some(c) = comment {
            check_commit_comment(c).map_err(NetconfError::Policy)?;
        }
        if let Some(pending) = self.confirmed.clone() {
            self.check_unchanged_since(&pending).await?;
        }
        let sync = self.synchronize();
        let inner = match comment {
            Some(c) => format!(
                "<commit-configuration>{sync}<log>{}</log></commit-configuration>",
                xml_escape(c)
            ),
            // Off, this is the empty element it has always been.
            None if sync.is_empty() => "<commit-configuration/>".to_string(),
            None => format!("<commit-configuration>{sync}</commit-configuration>"),
        };
        let reply = self.send_commit(&inner).await?;
        self.confirmed = None;
        Ok(reply)
    }

    /// The check a confirming `commit` makes — see [`commit`](Self::commit).
    ///
    /// When it withholds the commit, what changed goes with the error as data
    /// (0.5.13): both commit entries and the diff, as the policy lets them through.
    /// For changes in the candidate the diff is the one the check read. For another
    /// commit it is fetched — `show | compare rollback N`, where N is the place the
    /// confirmed commit has in the commit history just read — and when the confirmed
    /// commit is no longer in that history, the error says so and carries no diff.
    async fn check_unchanged_since(
        &mut self,
        pending: &ConfirmedCommit,
    ) -> Result<(), NetconfError> {
        let history = self.read_commit_history().await?;
        self.check_last_commit(pending, &history, ConfirmedCheck::LastCommit)
            .await?;
        // `commit_history` refuses a history without a first entry.
        let last = history[0].line();
        let diff = self.compare_raw().await?;
        if !diff.is_empty() {
            return Err(NetconfError::ChangedSinceConfirmed(Box::new(
                DeviceChanged {
                    check: ConfirmedCheck::Candidate,
                    confirmed: self.shown(pending.entry.line()),
                    now: self.shown(last),
                    rollback: Some(0),
                    diff: Some(self.redacted(diff)),
                    diff_error: None,
                },
            )));
        }
        Ok(())
    }

    /// The last-commit part of [`check_unchanged_since`](Self::check_unchanged_since),
    /// which [`commit_confirmed`](Self::commit_confirmed) also makes before a new
    /// confirmed commit (0.8.0): the device's last commit in `history`, read with
    /// [`read_commit_history`](Self::read_commit_history), is still the recorded one,
    /// or the error is `ChangedSinceConfirmed` as `check`, with both entries and the
    /// diff as described there.
    async fn check_last_commit(
        &mut self,
        pending: &ConfirmedCommit,
        history: &[CommitEntry],
        check: ConfirmedCheck,
    ) -> Result<(), NetconfError> {
        // `commit_history` refuses a history without a first entry.
        let last = history[0].line();
        if last != pending.entry.line() {
            // The confirmed commit is found by everything but its sequence number,
            // which every later commit moves on by one.
            let place = history
                .iter()
                .position(|e| e.same_commit(&pending.entry))
                .and_then(|n| u32::try_from(n).ok());
            // The device changed whether or not the diff can be fetched: a failure
            // to fetch it goes with the answer, not in place of it (0.5.13). The
            // error is filtered already, as everything `compare_raw_against`
            // returns is.
            let (diff, diff_error) = match place {
                Some(n) => match self.compare_raw_against(n).await {
                    Ok(diff) => (Some(self.redacted(diff)), None),
                    Err(e) => (None, Some(Box::new(e))),
                },
                None => (None, None),
            };
            return Err(NetconfError::ChangedSinceConfirmed(Box::new(
                DeviceChanged {
                    check,
                    confirmed: self.shown(pending.entry.line()),
                    now: self.shown(last),
                    rollback: place,
                    diff,
                    diff_error,
                },
            )));
        }
        Ok(())
    }

    /// A commit entry as it leaves the session: filtered under the policy as the
    /// device wrote it, then made printable. In that order — made printable first,
    /// a control character after a `$9$` value became `\u{0001}`, the filter
    /// stopped at its `}`, and the rest of the value went out.
    fn shown(&self, line: String) -> String {
        printable(&self.redacted(line))
    }

    /// The device's commit history, as `<get-commit-information>` describes it: one
    /// entry per `<commit-history>`, the newest first. Read raw: it is the crate's
    /// own record of the device's state, and leaves the crate only through the
    /// policy.
    async fn read_commit_history(&mut self) -> Result<Vec<CommitEntry>, NetconfError> {
        let xml = self
            .rpc_raw("<get-commit-information/>", ReplyBudget::PerRpc)
            .await?;
        let filter = |text: &str| self.redacted(text.to_string());
        commit_history(&xml, &filter).map_err(|e| self.filtered(e))
    }

    /// [`read_commit_history`](Self::read_commit_history), for a device that may
    /// not have committed yet: no entry is no error. An empty
    /// `<commit-information/>` is a device that has not committed; a reply without
    /// `<commit-information>` is `Protocol` (0.8.0) — see [`commit_entries`].
    async fn read_commit_entries(&mut self) -> Result<Vec<CommitEntry>, NetconfError> {
        let xml = self
            .rpc_raw("<get-commit-information/>", ReplyBudget::PerRpc)
            .await?;
        let filter = |text: &str| self.redacted(text.to_string());
        commit_entries(&xml, &filter).map_err(|e| self.filtered(e))
    }

    /// The device's commit history (0.7.0): one [`CommitRecord`] per commit the
    /// device keeps, the newest first, as `<get-commit-information>` describes them
    /// — who committed, through what, when, and with which log message.
    ///
    /// **It is how a consumer finds out whether a commit took effect.** A commit
    /// that timed out, or whose connection broke, comes back as
    /// [`CommitUnanswered`](NetconfError::CommitUnanswered): the device has not
    /// said. The session it was sent on sends nothing more — see
    /// [`unanswered`](crate::NetconfSession::unanswered) — so the history is read
    /// on a new one. A commit that took effect is in it, with the user it was made
    /// as; one that did not is not there.
    /// The crate reads what the device holds and judges nothing: the consumer knows
    /// what it sent.
    ///
    /// A read, as `show system commit` is: with no policy bound it is refused. Every
    /// text comes as the policy lets it through — the device's secrets redacted
    /// unless the policy has `allow_secrets` or is `all_free` — and then made
    /// printable. A reply without a first entry is `Protocol`: a device that has
    /// committed has at least one.
    pub async fn commit_history(&mut self) -> Result<Vec<CommitRecord>, NetconfError> {
        self.permit(Action::Read)?;
        let entries = self.read_commit_history().await?;
        Ok(entries
            .into_iter()
            .map(|entry| CommitRecord {
                fields: entry
                    .fields
                    .into_iter()
                    .map(|(name, value)| (printable(&name), self.shown(value)))
                    .collect(),
            })
            .collect())
    }

    /// `commit confirmed <minutes>` — automatic rollback if not confirmed in time.
    /// Confirmed by a following [`commit`](Self::commit).
    ///
    /// With [`set_synchronize_commits`](crate::NetconfSession::set_synchronize_commits)
    /// on, `<synchronize/>` comes first inside `<commit-configuration>`.
    ///
    /// Waits under [`Timeouts::per_commit`](crate::Timeouts::per_commit) when that is
    /// set, and under `per_rpc` when it is not.
    ///
    /// Once the device has answered, the session records the device's last commit —
    /// this one — so that the confirming [`commit`](Self::commit) can check that
    /// nothing changed in between (0.5.12). The record can be read with
    /// [`confirmed_commit`](Self::confirmed_commit) (0.5.13). If it cannot be read
    /// from the device, the error is
    /// [`CommittedThenFailed`](NetconfError::CommittedThenFailed): the confirmed
    /// commit is live, and the device rolls it back by itself unless it is
    /// confirmed.
    ///
    /// **The record is this session's commit, and nothing else** (0.7.0). The
    /// device's commit history is read before the commit as well as after it. The
    /// commit is recorded when it is the one new entry above what was the last
    /// commit before, and the device has it under the user this session is logged
    /// in as. The first entry after the commit used to be taken as it stood, so a
    /// commit by someone else that landed between this one and the read was
    /// recorded as this session's, and the commit that confirms found the device
    /// unchanged. When the session cannot tell, the error is `CommittedThenFailed`
    /// and says what it found; nothing is recorded for it, so the commit that
    /// confirms it is not checked against it. A record an earlier
    /// `commit_confirmed` on this session left stays, and the next `commit` is
    /// checked against that one; the error's text says so (0.8.0). A history that
    /// cannot be read before the commit fails the call with nothing committed, and a
    /// `Protocol` error from that read says that nothing was committed (0.8.0). A reply
    /// without `<commit-information>` — only `<ok/>`, only a warning — is such a
    /// history (0.8.0); an empty `<commit-information/>` is a device that has not
    /// committed.
    ///
    /// **A new confirmed commit is held to the record the session keeps** (0.8.0).
    /// When an earlier `commit_confirmed` on this session left its record, the
    /// history read before the commit is the one the confirming
    /// [`commit`](Self::commit) reads, with a first entry, and its last commit has to
    /// be the recorded one; the candidate is not checked. If it is another, nothing is
    /// sent, the record stays, and the error is
    /// [`ChangedSinceConfirmed`](NetconfError::ChangedSinceConfirmed) with
    /// [`ConfirmedCheck::NewConfirmed`], carrying both entries and the diff as the
    /// confirming `commit`'s does.
    ///
    /// `minutes` is 1 to 65535 (0.8.0), the range Juniper documents: any other is refused
    /// as [`Policy`](NetconfError::Policy) before anything is sent, under every
    /// policy.
    ///
    /// The comment is held to the rule [`commit`](Self::commit) holds it to (0.7.0):
    /// one line of printable ASCII and a tab, at most [`MAX_COMMIT_COMMENT`]
    /// characters. Anything else is refused as [`Policy`](NetconfError::Policy)
    /// before anything is sent — the commit history is not read — under every
    /// policy.
    ///
    /// Returns the device's `<rpc-reply>` to the commit, redacted as
    /// [`commit_check`](Self::commit_check)'s is (0.5.13).
    pub async fn commit_confirmed(
        &mut self,
        minutes: u32,
        comment: Option<&str>,
    ) -> Result<String, NetconfError> {
        self.permit(Action::Change)?;
        // Juniper documents a `<confirm-timeout>` of 1 to 65535 minutes. Any other is
        // refused, whatever the access, before anything is sent (0.8.0).
        if !(1..=65535).contains(&minutes) {
            return Err(NetconfError::Policy(format!(
                "the confirm timeout is {minutes} minutes — it is 1 to 65535 (denied, \
                 fail-closed)"
            )));
        }
        // How the comment is written, whatever the access, before anything is sent.
        if let Some(c) = comment {
            check_commit_comment(c).map_err(NetconfError::Policy)?;
        }
        let sync = self.synchronize();
        let log = match comment {
            Some(c) => format!("<log>{}</log>", xml_escape(c)),
            None => String::new(),
        };
        let inner = format!(
            "<commit-configuration>{sync}<confirmed/><confirm-timeout>{minutes}</confirm-timeout>{log}</commit-configuration>"
        );
        // What the device's last commit is before this one (0.7.0), to tell this
        // one by afterwards. Nothing is committed if it cannot be read, and a
        // `Protocol` error says so (0.8.0). With the record of an earlier confirmed
        // commit kept, it is read as the confirming `commit` reads it, and has a
        // first entry (0.8.0).
        let read = if self.confirmed.is_some() {
            self.read_commit_history().await
        } else {
            self.read_commit_entries().await
        };
        let before = match read {
            Ok(before) => before,
            Err(NetconfError::Protocol { detail, received }) => {
                return Err(NetconfError::Protocol {
                    detail: format!(
                        "the commit history could not be read before the confirmed commit, and \
                         nothing was committed: {detail}"
                    ),
                    received,
                });
            }
            Err(error) => return Err(error),
        };
        // With the record of an earlier confirmed commit kept, the device's last
        // commit is still that one, as the confirming `commit` checks it; otherwise
        // nothing is sent and the record stays (0.8.0).
        if let Some(pending) = self.confirmed.clone() {
            self.check_last_commit(&pending, &before, ConfirmedCheck::NewConfirmed)
                .await?;
        }
        let reply = self.send_commit(&inner).await?;
        // The commit is live. A failure to read the record is reported as coming
        // after it, with the device's answer to the commit (0.5.13).
        let mut history = match self.read_commit_history().await {
            Ok(history) => history,
            Err(error) => {
                return Err(NetconfError::CommittedThenFailed {
                    reply,
                    error: Box::new(error),
                });
            }
        };
        if let Some(why) = not_own_commit(&before, &history, self.user.as_deref()) {
            let last = |entries: &[CommitEntry]| match entries.first() {
                Some(entry) => self.shown(entry.line()),
                None => "(none)".to_string(),
            };
            let error = NetconfError::protocol(format!(
                "the confirmed commit is live, and the session cannot tell which commit in \
                 the device's history is its own: {why}. The last commit before it: {}. The \
                 last commit now: {}. Nothing is recorded for it, so the commit that \
                 confirms it is not checked against it; a record an earlier \
                 `commit_confirmed` on this session left stays",
                last(&before),
                last(&history)
            ));
            return Err(NetconfError::CommittedThenFailed {
                reply,
                error: Box::new(error),
            });
        }
        // `commit_history` refuses a history without a first entry.
        let entry = history.swap_remove(0);
        self.confirmed = Some(ConfirmedCommit { entry });
        Ok(reply)
    }

    /// The record the session keeps of a confirmed commit made on it (0.5.13): the
    /// device's last commit right after it, as the session recorded it — the first
    /// `<commit-history>` entry's fields, `name=value`, joined with ` · ` — with the
    /// device's secrets redacted unless the policy lets them through, and then made
    /// printable.
    ///
    /// It is what the confirming [`commit`](Self::commit) checks the device
    /// against, and it was kept inside the session. The device is not asked: `None`
    /// when the session kept no record, or once its own `commit` that confirms it
    /// has gone through, and still `Some` after the device has rolled the confirmed
    /// commit back by itself, or it was confirmed in another way.
    pub fn confirmed_commit(&self) -> Option<String> {
        self.confirmed.as_ref().map(|c| self.shown(c.entry.line()))
    }

    /// The `<synchronize/>` child of a commit when the session asks for it, and
    /// nothing when it does not.
    fn synchronize(&self) -> &'static str {
        if self.synchronize_commits {
            "<synchronize/>"
        } else {
            ""
        }
    }

    /// Send a commit and report what came back. The device's answer is passed on as
    /// it is: an `<rpc-error>` is its `Device` error. When no answer that can be read
    /// comes back, that is what is reported — `CommitUnanswered`, carrying the
    /// timeout, the broken connection or the unreadable reply — rather than an error
    /// that looks like any other failed request.
    ///
    /// A commit the session refuses before it is sent — the session is out of step,
    /// or the device has sent data no request asked for — is that `Protocol` refusal,
    /// as it is (0.7.0): nothing was sent. The session's message-id tells the two
    /// apart, not the error's text.
    ///
    /// The commit runs under `Timeouts::per_commit` when the consumer has set one:
    /// a device can take far longer to commit than to answer anything else.
    async fn send_commit(&mut self, inner: &str) -> Result<String, NetconfError> {
        let sent_before = self.last_message_id();
        match self.rpc_with_budget(inner, ReplyBudget::PerCommit).await {
            Ok(reply) => Ok(reply),
            Err(e @ NetconfError::Device(_)) => Err(e),
            // Refused before it was handed to the transport: nothing was sent.
            Err(e) if self.last_message_id() == sent_before => Err(e),
            Err(e) => Err(NetconfError::CommitUnanswered(Box::new(e))),
        }
    }

    /// Roll the candidate back to rollback `n`; 0 is the last committed configuration.
    ///
    /// Rollback 0 discards the candidate's changes: nothing in operation changes, but
    /// what anyone had in the shared candidate is gone, so it is a change (0.7.0; it
    /// passed as a read) — see [`lock`](Self::lock).
    /// Rollback to a **previous** configuration loads it into the candidate whole, and
    /// the filter cannot read what it changes — so, like a `Text` or `Xml` load, it
    /// requires the deliberate `all_free(Rwd)` (0.5.11).
    ///
    /// Returns the device's `<rpc-reply>` (0.5.13) — see [`lock`](Self::lock).
    pub async fn rollback(&mut self, n: u32) -> Result<String, NetconfError> {
        if n > 0 && !self.permit(Action::Change)?.is_all_free_rwd() {
            return Err(NetconfError::Policy(format!(
                "rollback {n} loads a previous configuration whole, which the policy cannot \
                 check; like a Text or Xml load it requires the deliberate \
                 ConfigPolicy::all_free(Rwd)"
            )));
        }
        self.permit(Action::Change)?;
        let inner = format!("<load-configuration rollback=\"{n}\"/>");
        self.rpc(&inner).await
    }

    /// Discard every uncommitted change in the candidate. Returns the device's
    /// `<rpc-reply>` (0.5.13) — see [`lock`](Self::lock). The candidate is shared,
    /// so this is a change (0.7.0; it passed as a read).
    pub async fn discard_changes(&mut self) -> Result<String, NetconfError> {
        self.permit(Action::Change)?;
        self.rpc("<discard-changes/>").await
    }

    /// Fetch configuration, optionally filtered. Returns the `<rpc-reply>`, with the
    /// device's secrets redacted unless the policy lets them through — see
    /// [`rpc`](crate::NetconfSession::rpc).
    ///
    /// **Read gating:** under the ordinary policy reading is open, except for the
    /// sensitive subtrees ([`SENSITIVE_READ_ROOTS`](crate::policy::SENSITIVE_READ_ROOTS)),
    /// which require an explicit `allow_read` grant in the session's policy. `None`
    /// means the whole configuration, which includes them and therefore requires a
    /// grant on every one. With no policy bound nothing is read (0.5.11).
    pub async fn get_configuration(
        &mut self,
        filter: Option<&str>,
    ) -> Result<String, NetconfError> {
        let inner = {
            let policy = self.permit(Action::Read)?;
            let (targets, filter) = match filter {
                None => (Vec::new(), None), // the whole configuration
                Some(f) => {
                    let read = read_filter(f)?;
                    (read.targets, Some(read.xml))
                }
            };
            policy
                .check_config_read_elements(&targets)
                .map_err(NetconfError::Policy)?;
            match filter {
                Some(f) => format!("<get-configuration>{f}</get-configuration>"),
                None => "<get-configuration/>".to_string(),
            }
        };
        self.rpc(&inner).await
    }

    /// Refuse the payload when a `rename` or `copy` line would write a path that is
    /// there already (0.5.13): in the candidate configuration, read in set format, or
    /// written by a line before it. Reads nothing when no line renames or copies.
    async fn no_target_there(
        &mut self,
        lines: &[crate::policy::SetLine],
    ) -> Result<(), NetconfError> {
        if lines.iter().all(|l| l.target().is_none()) {
            return Ok(());
        }
        let reply = self
            .rpc_raw(
                "<get-configuration database=\"candidate\" format=\"set\"/>",
                ReplyBudget::PerRpc,
            )
            .await
            .map_err(|e| self.filtered(e))?;
        let filter = |text: &str| self.redacted(text.to_string());
        let candidate = configuration_set(&reply, &filter).map_err(|e| self.filtered(e))?;
        for (i, line) in lines.iter().enumerate() {
            let Some(target) = line.target() else {
                continue;
            };
            let written_before = lines[..i]
                .iter()
                .flat_map(|l| &l.changes)
                .any(|c| c.op == crate::policy::Op::Set && c.path.starts_with(target));
            // A candidate with a line the filter cannot read gives no answer, and no
            // answer is a refusal (0.7.0): it used to read as «not there».
            let Some(there) = crate::policy::set_text_has(&candidate, target) else {
                return Err(NetconfError::Policy(format!(
                    "a line of the candidate configuration cannot be read as a set line, \
                     so whether the target «{}» of a rename or copy is there already is \
                     not known (denied, fail-closed)",
                    crate::redact::redact_secrets(&target.join(" "))
                )));
            };
            if written_before || there {
                return Err(NetconfError::Policy(format!(
                    "the target «{}» of a rename or copy is there already{} — a rename or a \
                     copy creates, it does not overwrite (denied, fail-closed)",
                    crate::redact::redact_secrets(&target.join(" ")),
                    if written_before {
                        ", written by a line before it"
                    } else {
                        " in the candidate configuration"
                    }
                )));
            }
        }
        Ok(())
    }

    /// `show | compare` — the diff between the candidate and the last committed
    /// configuration. Returns the **plain diff text**, the content of
    /// `<configuration-output>`, not the envelope, with the device's secrets redacted
    /// unless the policy lets them through — see [`rpc`](crate::NetconfSession::rpc).
    /// It is deterministic under one policy, which is what makes it usable for the
    /// drift comparison in compare-then-commit. An empty
    /// element gives an empty string: no change. A reply without the element is
    /// [`NetconfError::Protocol`] (0.5.7) — see
    /// [`extract_compare_diff`](crate::rpc::extract_compare_diff).
    ///
    /// **The diff comes whole, whatever the read grants are.** The grants on the
    /// sensitive trees are for reading configuration; a diff is what a change
    /// does, and it is what the consumer approves before a commit. A diff with a
    /// part held back would be approved unseen. So a change under `system` is in
    /// the diff without an `allow_read("system")`, with the device's secrets
    /// redacted as everywhere. The candidate is shared, so the diff also shows
    /// what others have left there. The same holds for the diff
    /// [`prepare_change`](Self::prepare_change) hands over and the one a
    /// [`ChangedSinceConfirmed`](NetconfError::ChangedSinceConfirmed) carries.
    ///
    /// **A diff with more than 1024 elements open at once is refused** (0.8.0) as
    /// [`NetconfError::Protocol`] when the policy filters: the filter keeps track of no
    /// more, and hides the line that passes that and what follows it, so a change there
    /// could not be seen. A `<name>` written as it is counts as one, also in text and
    /// inside quotes, until it is closed. The error carries the diff as the filter lets
    /// it out. A diff whose filtered text would pass 128 MiB (134217728 bytes), the most
    /// the filter gives out, is refused the same way (0.8.0).
    pub async fn compare(&mut self) -> Result<String, NetconfError> {
        let raw = self.compare_raw().await?;
        self.shown_diff(&raw)
    }

    /// [`compare`](Self::compare) as the device wrote it, for the crate's own
    /// comparisons: the drift guard compares the diff the operator approved with a
    /// fresh one here, raw against raw, so a change inside a value the policy
    /// redacts is still drift (0.5.12). Nothing returned from here leaves the crate
    /// unredacted.
    pub(crate) async fn compare_raw(&mut self) -> Result<String, NetconfError> {
        self.compare_raw_against(0).await
    }

    /// The candidate against rollback `n`, as the device wrote it — `show | compare
    /// rollback n`. [`compare_raw`](Self::compare_raw) is `n = 0`. An error carries
    /// what the device sent, redacted under the policy.
    async fn compare_raw_against(&mut self, n: u32) -> Result<String, NetconfError> {
        self.permit(Action::Read)?;
        let reply = self
            .rpc_raw(
                &format!(
                    "<get-configuration compare=\"rollback\" rollback=\"{n}\" format=\"text\"/>"
                ),
                ReplyBudget::PerRpc,
            )
            .await?;
        let filter = |text: &str| self.redacted(text.to_string());
        crate::rpc::compare_diff(&reply, &filter).map_err(|e| self.filtered(e))
    }

    /// Run an operational command, for example `show l2circuit connections`. Text or
    /// XML out, with the device's secrets redacted unless the policy lets them through
    /// — see [`rpc`](crate::NetconfSession::rpc).
    ///
    /// **The command filter:** under the ordinary policy only `show ...` is permitted,
    /// unabbreviated, and `show configuration <tree>` is gated by the read grants.
    /// `request`, `clear`, `restart` and the rest require an explicit `allow_command`
    /// grant or `all_free(Rwd)`; `read_only` refuses them whatever is granted. With
    /// no policy bound no command runs (0.5.11). An ordinary `show` runs under the
    /// device user's OWN authorisation on the box — its login class — which this
    /// crate does not try to reproduce.
    pub async fn command(&mut self, cmd: &str) -> Result<String, NetconfError> {
        self.permit(Action::Read)?
            .check_command(cmd)
            .map_err(NetconfError::Policy)?;
        let inner = format!("<command format=\"text\">{}</command>", xml_escape(cmd));
        self.rpc(&inner).await
    }
}

/// One commit in the device's commit history — see
/// [`commit_history`](NetconfSession::commit_history) (0.7.0).
///
/// It holds what the device wrote about the commit: each child of the
/// `<commit-history>` entry, by its local name, with its text, in the device's
/// order. Junos writes `sequence-number`, `user`, `client`, `date-time` and `log`;
/// `seconds` is the `junos:seconds` of the `<date-time>`, the commit's time as a
/// number. A field the device left out is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRecord {
    fields: Vec<(String, String)>,
}

impl CommitRecord {
    /// Every field of the entry, name and text, in the device's order — those
    /// named below, and whatever else the device wrote.
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }

    /// The text of the first field called `name`.
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| value.as_str())
    }

    /// `sequence-number`: the commit's place in the history, `0` for the newest. It
    /// moves on by one with every later commit.
    pub fn sequence_number(&self) -> Option<&str> {
        self.field("sequence-number")
    }

    /// `user`: who committed.
    pub fn user(&self) -> Option<&str> {
        self.field("user")
    }

    /// `client`: what the commit came through — `cli`, `netconf`, …
    pub fn client(&self) -> Option<&str> {
        self.field("client")
    }

    /// `date-time`: when, as the device writes a time.
    pub fn date_time(&self) -> Option<&str> {
        self.field("date-time")
    }

    /// `seconds`: when, as a number of seconds, from the `junos:seconds` attribute
    /// of the `<date-time>`.
    pub fn seconds(&self) -> Option<&str> {
        self.field("seconds")
    }

    /// `log`: the text of the entry's `<log>`, as the device gave it.
    pub fn log(&self) -> Option<&str> {
        self.field("log")
    }
}

/// The record the session keeps of a confirmed commit made on it (0.5.12): the
/// device's last commit right after it, as `<get-commit-information>` described it.
#[derive(Debug, Clone)]
pub(crate) struct ConfirmedCommit {
    /// The first `<commit-history>` entry — see [`commit_history`].
    pub(crate) entry: CommitEntry,
}

/// One `<commit-history>` entry: each child element's local name and its text,
/// whitespace collapsed, as the device wrote it, in the device's order — and
/// `seconds`, after `date-time`, from the `junos:seconds` on it (0.5.13). It leaves
/// the session filtered, then made printable — see `shown`. Junos writes
/// `sequence-number`, `user`, `client`, `date-time` and `log`; whatever children
/// there are are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitEntry {
    fields: Vec<(String, String)>,
}

impl CommitEntry {
    /// The entry as one line: `name=value`, joined with ` · `.
    pub(crate) fn line(&self) -> String {
        let parts: Vec<String> = self
            .fields
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        parts.join(" · ")
    }

    /// The text of the field `name`, when the entry has it.
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    /// Whether `other` is the same commit: every field the same but the sequence
    /// number, which is the commit's place in the history and moves on by one with
    /// every later commit.
    fn same_commit(&self, other: &CommitEntry) -> bool {
        let identity = |e: &CommitEntry| -> Vec<(String, String)> {
            e.fields
                .iter()
                .filter(|(name, _)| name != "sequence-number")
                .cloned()
                .collect()
        };
        identity(self) == identity(other)
    }
}

/// The `junos:seconds` attribute of a `<date-time>`, any prefix: the commit's time
/// as a number of seconds, the one form of it a program can read without parsing a
/// date (0.5.13; it was dropped). It is read strictly, as `wire::strict_u64` reads a
/// number; what is not one goes as it stood, never made into one.
fn date_time_seconds(e: &BytesStart<'_>) -> Option<String> {
    let attr = e
        .attributes()
        .flatten()
        .find(|a| local_eq(a.key.local_name().as_ref().as_bytes(), b"seconds"))?;
    let text = attr.value.into_owned();
    Some(match crate::wire::strict_u64(&text) {
        Some(n) => n.to_string(),
        None => text,
    })
}

/// What each `<commit-history>` entry costs against [`MAX_COMMIT_HISTORY`] besides its
/// fields (0.8.0): the `CommitEntry` it is kept in.
const COMMIT_ENTRY_COST: usize = size_of::<CommitEntry>();

/// What each field of an entry costs against [`MAX_COMMIT_HISTORY`] besides its name
/// and its text (0.8.0): the name and the text it is kept as.
const COMMIT_FIELD_COST: usize = size_of::<(String, String)>();

/// How much the entries of a commit history have gathered, their text, their names
/// and the fixed costs, held to [`MAX_COMMIT_HISTORY`] (0.8.0).
struct HistoryGathered<'a> {
    /// The bytes counted so far.
    used: usize,
    /// The reply, for the refusal to carry.
    reply: &'a str,
}

impl HistoryGathered<'_> {
    /// Count `n` more bytes before they are gathered: `Protocol`, carrying the reply,
    /// when that would take the history past [`MAX_COMMIT_HISTORY`].
    fn take(&mut self, n: usize) -> Result<(), NetconfError> {
        match self.used.checked_add(n) {
            Some(used) if used <= MAX_COMMIT_HISTORY => {
                self.used = used;
                Ok(())
            }
            _ => Err(NetconfError::protocol_with(
                format!(
                    "commit information: the device's commit history exceeds the maximum \
                     ({MAX_COMMIT_HISTORY} B) one reply may hold"
                ),
                self.reply,
            )),
        }
    }
}

/// The `<commit-history>` entries of a `<get-commit-information>` reply, in the
/// device's order — the newest first. Only a `<commit-history>` inside
/// `<commit-information>` is an entry (0.8.0), and an empty `<commit-information/>`
/// is a device that has not committed: no entries.
///
/// A reply without `<commit-information>` — only `<ok/>`, only a warning — is not a
/// commit history (0.8.0): it is `Protocol`, carrying the reply. So is a history that
/// holds more than [`MAX_COMMIT_HISTORY`], 1 MiB, counted while it is read (0.8.0).
///
/// What a `Protocol` error quotes of the document goes through `filter`, then is
/// made printable (0.5.13).
fn commit_entries(
    xml: &str,
    filter: crate::rpc::Filter<'_>,
) -> Result<Vec<CommitEntry>, NetconfError> {
    let mut reader = Reader::from_str(xml);
    // What the entries hold, held to `MAX_COMMIT_HISTORY` (0.8.0).
    let mut gathered = HistoryGathered {
        used: 0,
        reply: xml,
    };
    // Whether the reply holds a `<commit-information>`, and how many are open where
    // the reader stands: only the entries inside one are entries (0.8.0).
    let mut has_information = false;
    let mut information_open: usize = 0;
    let mut in_entry = false;
    let mut field: Option<String> = None;
    let mut value = String::new();
    // Text in an entry outside every field (0.5.13).
    let mut loose = String::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut entries: Vec<CommitEntry> = Vec::new();
    // `junos:seconds` on the `<date-time>` being read, to follow it as its own
    // field (0.5.13).
    let mut seconds: Option<String> = None;
    let collapse = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    // Text outside every field is kept as `#text`, so it is not lost (0.5.13). The field
    // and its name are counted before it is kept (0.8.0); the text was counted as it
    // was read.
    let take_loose = |loose: &mut String,
                      fields: &mut Vec<(String, String)>,
                      gathered: &mut HistoryGathered<'_>|
     -> Result<(), NetconfError> {
        let t = collapse(loose);
        if !t.is_empty() {
            gathered.take(COMMIT_FIELD_COST + "#text".len())?;
            fields.push(("#text".to_string(), t));
        }
        loose.clear();
        Ok(())
    };
    // `seconds`, a field of its own, with its name and its value (0.8.0).
    let seconds_cost = |seconds: &str| COMMIT_FIELD_COST + "seconds".len() + seconds.len();
    loop {
        match reader.read_event() {
            Err(e) => {
                return Err(NetconfError::protocol_with(
                    format!(
                        "commit information: {}",
                        crate::rpc::quoted(filter, &e.to_string())
                    ),
                    xml,
                ));
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if !in_entry && local_eq(name.as_bytes(), b"commit-information") {
                    has_information = true;
                    information_open += 1;
                } else if !in_entry
                    && information_open > 0
                    && local_eq(name.as_bytes(), b"commit-history")
                {
                    in_entry = true;
                } else if in_entry && field.is_none() {
                    take_loose(&mut loose, &mut fields, &mut gathered)?;
                    // The field and its name, kept when it closes (0.8.0).
                    gathered.take(COMMIT_FIELD_COST + name.len())?;
                    if local_eq(name.as_bytes(), b"date-time") {
                        seconds = date_time_seconds(&e);
                        if let Some(s) = &seconds {
                            gathered.take(seconds_cost(s))?;
                        }
                    }
                    field = Some(name);
                    value.clear();
                }
            }
            // An empty child is a field that is there and empty, and an empty entry
            // is an entry (0.5.13): both used to be skipped, and an empty first entry
            // left the next one to be taken for the last commit.
            Ok(Event::Empty(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if !in_entry && local_eq(name.as_bytes(), b"commit-information") {
                    has_information = true;
                } else if !in_entry
                    && information_open > 0
                    && local_eq(name.as_bytes(), b"commit-history")
                {
                    gathered.take(COMMIT_ENTRY_COST)?;
                    entries.push(CommitEntry { fields: Vec::new() });
                } else if in_entry && field.is_none() {
                    take_loose(&mut loose, &mut fields, &mut gathered)?;
                    let seconds = local_eq(name.as_bytes(), b"date-time")
                        .then(|| date_time_seconds(&e))
                        .flatten();
                    gathered.take(COMMIT_FIELD_COST + name.len())?;
                    fields.push((name, String::new()));
                    if let Some(seconds) = seconds {
                        gathered.take(seconds_cost(&seconds))?;
                        fields.push(("seconds".to_string(), seconds));
                    }
                }
            }
            Ok(Event::Text(t)) if in_entry => {
                let s = t.xml10_content();
                gathered.take(s.len())?;
                if field.is_some() {
                    value.push_str(&s);
                } else {
                    loose.push_str(&s);
                }
            }
            // A value in CDATA is a value (0.5.13); it used to be skipped.
            Ok(Event::CData(t)) if in_entry => {
                let s = t.into_inner();
                gathered.take(s.len())?;
                if field.is_some() {
                    value.push_str(&s);
                } else {
                    loose.push_str(&s);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                let s = crate::rpc::resolve_entity(&r, filter).map_err(|e| e.about(xml))?;
                if in_entry {
                    gathered.take(s.len())?;
                }
                if in_entry && field.is_some() {
                    value.push_str(&s);
                } else if in_entry {
                    loose.push_str(&s);
                }
            }
            Ok(Event::End(e)) if in_entry => {
                let name = e.local_name().as_ref().to_owned();
                if field.as_deref() == Some(name.as_str()) {
                    fields.push((name, collapse(&value)));
                    if let Some(seconds) = seconds.take() {
                        fields.push(("seconds".to_string(), seconds));
                    }
                    field = None;
                } else if field.is_none() && local_eq(name.as_bytes(), b"commit-history") {
                    take_loose(&mut loose, &mut fields, &mut gathered)?;
                    gathered.take(COMMIT_ENTRY_COST)?;
                    entries.push(CommitEntry {
                        fields: std::mem::take(&mut fields),
                    });
                    in_entry = false;
                }
            }
            Ok(Event::End(e))
                if local_eq(e.local_name().as_ref().as_bytes(), b"commit-information") =>
            {
                information_open = information_open.saturating_sub(1);
            }
            Ok(_) => {}
        }
    }
    if !has_information {
        return Err(NetconfError::protocol_with(
            "commit information: the reply has no <commit-information> — the device has not \
             given its commit history",
            xml,
        ));
    }
    Ok(entries)
}

/// [`commit_entries`], for where the device's last commit is what is asked for: a
/// reply whose first entry is missing or empty is `Protocol`, carrying the reply
/// (0.5.13) — a device that has committed has at least one.
fn commit_history(
    xml: &str,
    filter: crate::rpc::Filter<'_>,
) -> Result<Vec<CommitEntry>, NetconfError> {
    let entries = commit_entries(xml, filter)?;
    if entries.first().is_none_or(|e| e.fields.is_empty()) {
        return Err(NetconfError::protocol_with(
            "commit information: the reply has no <commit-history> entry — the device has not \
             said what its last commit is",
            xml,
        ));
    }
    Ok(entries)
}

/// Why the first entry of `after` can not be taken for the commit this session
/// just made, if it can not (0.7.0). `before` is the device's history read before
/// the commit, `after` the one read after it, and `user` the user the session is
/// logged in as, when it knows.
///
/// The commit is this session's when it is the one new entry above what was the
/// last commit before it, and — when the session knows who it is — the device has
/// that user on it. The first entry used to be taken as it stood: a commit by
/// someone else, landing between this session's commit and its read of the
/// history, was recorded as this session's, and the commit that confirms then
/// found the device unchanged.
fn not_own_commit(
    before: &[CommitEntry],
    after: &[CommitEntry],
    user: Option<&str>,
) -> Option<String> {
    let new = match before.first() {
        None => Some(after.len()),
        Some(last) => after.iter().position(|e| e.same_commit(last)),
    };
    match new {
        Some(1) => {}
        Some(0) => return Some("the history holds no commit that was not there before it".into()),
        Some(n) => {
            return Some(format!(
                "{n} commits have come since the history was read before it"
            ));
        }
        None => {
            return Some(
                "the commit that was the last one before it is no longer in the history".into(),
            );
        }
    }
    let by = after.first().and_then(|e| e.field("user"));
    match (user, by) {
        (Some(user), Some(by)) if user != by => Some(format!(
            "the one new commit was made by another user than this session's ({})",
            crate::wire::printable(user)
        )),
        (Some(user), None) => Some(format!(
            "the one new commit names no user, and this session's is {}",
            crate::wire::printable(user)
        )),
        _ => None,
    }
}

/// A `get_configuration` filter as the gate read it: the element names it checks, and
/// the filter serialized from exactly what was read, which is what goes to the
/// device.
struct ReadFilter {
    /// Every element name in the filter, nested ones included, by its local name —
    /// any namespace prefix removed — in lowercase; `configuration` itself is not
    /// among them. Empty means the whole configuration, which the gate treats most
    /// strictly — and so does a `<logical-systems>` or `<tenants>` with nothing in
    /// it but a `<name>`, a configuration whole (0.5.13).
    targets: Vec<String>,
    /// The filter as it will be sent.
    xml: String,
}

/// Read a `get_configuration` filter, strictly, and write it out again.
///
/// One parser does both the gate's reading and the device's. The gate used to read
/// the filter with a scanner of its own while the string went to the device
/// untouched, so the two could disagree about what the filter was — and markup that
/// closed `<get-configuration>`, or the end-of-message sequence, reached the device
/// as more than a filter. Then the filter had to be well-formed XML, but the text
/// still went to the device as written, and the parser is lenient in places the gate
/// is not: `<system\x0c/>` named a target `system\x0c`, which is on nobody's list,
/// while the device may well read it as `system`. Whether it does is beside the
/// point. What goes to the device is now **serialized from what was read** (0.5.11),
/// so the two cannot differ, and the reading is strict: elements, attributes and text
/// only — no declaration, doctype, processing instruction, comment or CDATA; every
/// element closed inside the filter; every element and attribute name an ASCII XML
/// name (`[A-Za-z_][A-Za-z0-9_.-]*`, with an optional prefix); every attribute
/// quoted, given once, and without `<`; only the five predefined entities and
/// character references; no control character in text. Whitespace between elements
/// is not kept.
fn read_filter(filter: &str) -> Result<ReadFilter, NetconfError> {
    let refuse = |why: String| NetconfError::Policy(format!("get_configuration filter: {why}"));
    if filter.contains("]]>]]>") {
        return Err(refuse(
            "it contains `]]>]]>`, which ends a message in end-of-message framing".into(),
        ));
    }
    let mut reader = Reader::from_str(filter);
    // An end tag with no element open is an error from quick-xml itself, so every
    // `End` that reaches the loop closes an element the filter opened. That is
    // quick-xml's default; it is set here because the loop relies on it.
    reader.config_mut().allow_unmatched_ends = false;
    let mut writer = Writer::new(Vec::new());
    let mut write = |event: Event<'_>| {
        writer
            .write_event(event)
            .map_err(|e| refuse(format!("could not write the filter back out: {e}")))
    };
    let mut depth = 0usize;
    let mut targets = Vec::new();
    // The elements open, and whether one has a child other than its `<name>`: a
    // `<logical-systems>` or `<tenants>` without one reads a whole configuration
    // (0.5.13).
    let mut open: Vec<(String, bool)> = Vec::new();
    let mut whole = false;
    let child = |open: &mut Vec<(String, bool)>, name: &str| {
        if let Some(parent) = open.last_mut()
            && !local_eq(name.as_bytes(), b"name")
        {
            parent.1 = true;
        }
    };
    loop {
        match reader.read_event() {
            Err(e) => {
                return Err(refuse(format!(
                    "not well-formed XML: {}",
                    printable(&e.to_string())
                )));
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                depth += 1;
                let name = element_name(e.name().into_inner().as_bytes(), &refuse)?;
                push_target(&mut targets, e.local_name().as_ref().as_bytes());
                let local = e.local_name().as_ref().to_ascii_lowercase();
                child(&mut open, &local);
                open.push((local, false));
                write(Event::Start(with_attributes(
                    BytesStart::new(name),
                    &e,
                    &refuse,
                )?))?;
            }
            Ok(Event::Empty(e)) => {
                let name = element_name(e.name().into_inner().as_bytes(), &refuse)?;
                push_target(&mut targets, e.local_name().as_ref().as_bytes());
                let local = e.local_name().as_ref().to_ascii_lowercase();
                child(&mut open, &local);
                whole |= crate::policy::NESTED_CONFIGURATIONS.contains(&local.as_str());
                write(Event::Empty(with_attributes(
                    BytesStart::new(name),
                    &e,
                    &refuse,
                )?))?;
            }
            Ok(Event::End(e)) => {
                depth -= 1;
                if let Some((local, has_child)) = open.pop() {
                    whole |= !has_child
                        && crate::policy::NESTED_CONFIGURATIONS.contains(&local.as_str());
                }
                let name = element_name(e.name().into_inner().as_bytes(), &refuse)?;
                write(Event::End(BytesEnd::new(name)))?;
            }
            Ok(Event::Text(t)) => {
                let text = t.xml10_content();
                if text.trim().is_empty() {
                    continue; // whitespace between elements is formatting, not filter
                }
                no_control(&text, &refuse)?;
                write(Event::Text(BytesText::new(&text)))?;
            }
            Ok(Event::GeneralRef(r)) => {
                // A character reference is text once resolved, and is held to the
                // same rule: `&#12;` is a form feed, not a way past the check.
                // The consumer's own filter, quoted back to it as written.
                let text = crate::rpc::resolve_entity(&r, &|t: &str| t.to_string())
                    .map_err(|e| refuse(format!("{e} (denied, fail-closed)")))?;
                no_control(&text, &refuse)?;
                write(Event::Text(BytesText::new(&text)))?;
            }
            Ok(Event::Decl(_) | Event::PI(_) | Event::DocType(_)) => {
                return Err(refuse("only elements and text belong in a filter".into()));
            }
            Ok(Event::Comment(_) | Event::CData(_)) => {
                return Err(refuse(
                    "only elements and text belong in a filter — no comment, no CDATA".into(),
                ));
            }
        }
    }
    if depth != 0 {
        return Err(refuse("an element is not closed".into()));
    }
    let xml = String::from_utf8(writer.into_inner())
        .map_err(|_| refuse("the filter written back out is not UTF-8".into()))?;
    Ok(ReadFilter {
        targets: if whole { Vec::new() } else { targets },
        xml,
    })
}

/// An element or attribute name the filter may use: an ASCII XML name, with an
/// optional prefix — `[A-Za-z_][A-Za-z0-9_.-]*`, once or twice around a colon. The
/// parser accepts far more; `system\x0c` is a name to it.
fn element_name<'a>(
    raw: &'a [u8],
    refuse: &dyn Fn(String) -> NetconfError,
) -> Result<&'a str, NetconfError> {
    let name = std::str::from_utf8(raw).unwrap_or("");
    let part_ok = |p: &str| {
        let mut chars = p.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    let mut parts = name.split(':');
    let ok = match (parts.next(), parts.next(), parts.next()) {
        (Some(local), None, _) => part_ok(local),
        (Some(prefix), Some(local), None) => part_ok(prefix) && part_ok(local),
        _ => false,
    };
    if !ok {
        return Err(refuse(format!(
            "`{}` is not a name a filter may use — letters, digits, `_`, `-` and `.`, with an \
             optional prefix (denied, fail-closed)",
            printable(name)
        )));
    }
    Ok(name)
}

/// Copy an element's attributes onto the one being written, strictly: each given
/// once, quoted, with a name the filter may use, and a value without `<` whose
/// entities are known, and with no control character, neither as written (0.8.0)
/// nor as read.
fn with_attributes<'a>(
    mut out: BytesStart<'a>,
    e: &BytesStart<'_>,
    refuse: &dyn Fn(String) -> NetconfError,
) -> Result<BytesStart<'a>, NetconfError> {
    for attr in e.attributes() {
        let attr = attr.map_err(|e| {
            refuse(format!(
                "attribute: {} (denied, fail-closed)",
                printable(&e.to_string())
            ))
        })?;
        let key = element_name(attr.key.as_ref().as_bytes(), refuse)?.to_string();
        if attr.value.contains('<') {
            return Err(refuse(format!(
                "not well-formed XML: `<` in the value of the attribute `{key}`"
            )));
        }
        let value = attr
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| {
                refuse(format!(
                    "attribute `{key}`: {} (denied, fail-closed)",
                    printable(&e.to_string())
                ))
            })?;
        // The value as written is checked too (0.8.0): the reader turns a tab, a
        // carriage return or a line feed written directly into a space.
        if let Some(c) = value
            .chars()
            .chain(attr.value.chars())
            .find(|c| c.is_control())
        {
            return Err(refuse(format!(
                "a control character, U+{:04X}, in the value of the attribute `{key}` \
                 (denied, fail-closed)",
                u32::from(c)
            )));
        }
        out.push_attribute((key.as_str(), value.as_ref()));
    }
    Ok(out)
}

/// Refuse a control character in a filter's text, written directly or as a
/// character reference.
fn no_control(text: &str, refuse: &dyn Fn(String) -> NetconfError) -> Result<(), NetconfError> {
    match text.chars().find(|c| c.is_control()) {
        Some(c) => Err(refuse(format!(
            "a control character, U+{:04X}, in the text (denied, fail-closed)",
            u32::from(c)
        ))),
        None => Ok(()),
    }
}

/// The text of the `<configuration-set>` in a `get-configuration` reply in set
/// format (0.5.13).
///
/// A reply without the element is `Protocol`, carrying the reply (0.7.0), as a
/// compare reply without `<configuration-output>` is: it used to read as an empty
/// candidate, and a target in a candidate the device never showed read as not there.
/// An element that is there and empty is an empty candidate. Text in a `CDATA`
/// section is text (0.7.0; it was skipped). The name of an entity it cannot resolve
/// goes through `filter` before it is made printable (0.8.0).
fn configuration_set(xml: &str, filter: crate::rpc::Filter<'_>) -> Result<String, NetconfError> {
    let mut reader = Reader::from_str(xml);
    let (mut inside, mut seen, mut out) = (false, false, String::new());
    let broken =
        |e: String| NetconfError::protocol_with(format!("candidate: {}", printable(&e)), xml);
    loop {
        match reader.read_event().map_err(|e| broken(e.to_string()))? {
            Event::Eof if seen => return Ok(out),
            Event::Eof => {
                return Err(NetconfError::protocol_with(
                    "candidate: the reply holds no <configuration-set>, so the candidate \
                     configuration was not read",
                    xml,
                ));
            }
            Event::Start(e)
                if local_eq(e.local_name().as_ref().as_bytes(), b"configuration-set") =>
            {
                (inside, seen) = (true, true)
            }
            // An empty candidate: `<configuration-set/>`.
            Event::Empty(e)
                if local_eq(e.local_name().as_ref().as_bytes(), b"configuration-set") =>
            {
                seen = true
            }
            Event::End(e) if local_eq(e.local_name().as_ref().as_bytes(), b"configuration-set") => {
                inside = false
            }
            Event::Text(t) if inside => out.push_str(&t.xml10_content()),
            Event::CData(t) if inside => out.push_str(&t),
            Event::GeneralRef(r) if inside => out.push_str(
                &crate::rpc::resolve_entity(&r, filter).map_err(|e| broken(e.to_string()))?,
            ),
            _ => {}
        }
    }
}

/// Record one element name as a read target: lowercase, and not `configuration`.
fn push_target(names: &mut Vec<String>, local: &[u8]) {
    let name = String::from_utf8_lossy(local).to_ascii_lowercase();
    if !local_eq(name.as_bytes(), b"configuration") {
        names.push(name);
    }
}

/// Whether a commit comment may be sent (0.7.0): one line of printable ASCII and a
/// tab — the rule a command is held to, by the same function,
/// [`outside_printable_ascii`](crate::policy::outside_printable_ascii) — and at
/// most [`MAX_COMMIT_COMMENT`] characters. The characters are checked first, then
/// the length. Refused, the text says why; the character itself is not in it.
pub(crate) fn check_commit_comment(comment: &str) -> Result<(), String> {
    if let Some(c) = crate::policy::outside_printable_ascii(comment) {
        let what = if c.is_control() {
            "a control character"
        } else {
            "a character outside printable ASCII"
        };
        return Err(format!(
            "{what}, U+{:04X}, in the commit comment — a comment is one line of printable \
             ASCII, and only a tab may appear in it besides (denied, fail-closed)",
            u32::from(c)
        ));
    }
    let n = comment.chars().count();
    if n > MAX_COMMIT_COMMENT {
        return Err(format!(
            "the commit comment is {n} characters — a comment is at most \
             {MAX_COMMIT_COMMENT} (denied, fail-closed)"
        ));
    }
    Ok(())
}

/// `reply` to `what` — `lock` or `unlock` — when it holds the device's `<ok/>`
/// (0.8.0); otherwise `Protocol`, carrying `reply`. The reply is the one
/// [`rpc`](NetconfSession::rpc) returned, so it carries it as the policy lets it out.
fn confirmed_by_ok(what: &str, reply: String) -> Result<String, NetconfError> {
    if holds_ok(&reply) {
        Ok(reply)
    } else {
        Err(NetconfError::protocol_with(
            format!("{what}: the reply holds no <ok/> — the device has not confirmed the {what}"),
            reply,
        ))
    }
}

/// Whether the `<rpc-reply>` in `xml` holds `<ok/>` as a child of its own (0.8.0),
/// any prefix. An `<ok/>` further down — inside an `<rpc-error>` — is not one, and a
/// reply the reader cannot read holds none.
fn holds_ok(xml: &str) -> bool {
    let mut reader = Reader::from_str(xml);
    // How many elements are open where the reader stands, and whether the root is
    // an `<rpc-reply>`.
    let mut depth: usize = 0;
    let mut in_reply = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name();
                let name = name.as_ref().as_bytes();
                if depth == 0 {
                    in_reply = local_eq(name, b"rpc-reply");
                } else if depth == 1 && in_reply && local_eq(name, b"ok") {
                    return true;
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                if depth == 1 && in_reply && local_eq(e.local_name().as_ref().as_bytes(), b"ok") {
                    return true;
                }
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

/// Minimal XML escaping for text embedded in RPCs (`&`, `<`, `>`).
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod commit_budget_tests {
    //! Commit RPCs wait under `Timeouts::per_commit`, everything else under
    //! `per_rpc` (0.5.7).
    //!
    //! `MockTransport` has no clock, and the hook that tells a transport which
    //! budget applies is sealed, so the transport here lives inside the crate. Each
    //! reply arrives a given time after it is waited for, and a wait longer than the
    //! per-read limit the session selected is `Timeout { op: "rpc-recv" }`, as in
    //! `RusshTransport`. No time passes.

    use std::collections::VecDeque;
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;

    use crate::error::NetconfError;
    use crate::framing::{Framing, encode};
    use crate::policy::ConfigPolicy;
    use crate::rpc::BASE_1_0;
    use crate::session::NetconfSession;
    use crate::transport::{ConnectOptions, NetconfTransport, ReplyBudget, Timeouts};
    use crate::{Access, Format, LoadAction};

    struct Delayed {
        timeouts: Timeouts,
        budget: ReplyBudget,
        /// Each reply, with how long after the read begins it arrives.
        inbound: VecDeque<(Duration, Vec<u8>)>,
    }

    #[async_trait]
    impl NetconfTransport for Delayed {
        async fn connect(_opts: &ConnectOptions) -> Result<Self, NetconfError> {
            unreachable!("built directly and handed to establish")
        }
        async fn send(&mut self, _bytes: &[u8]) -> Result<(), NetconfError> {
            Ok(())
        }
        async fn recv(&mut self) -> Result<Bytes, NetconfError> {
            let Some((after, reply)) = self.inbound.pop_front() else {
                return Ok(Bytes::new());
            };
            let per_read = self.timeouts.per_read(self.budget);
            if after > per_read {
                return Err(NetconfError::timeout("rpc-recv", per_read, ""));
            }
            Ok(Bytes::from(reply))
        }
        async fn close(self) -> Result<crate::error::SshMessages, NetconfError> {
            Ok(crate::error::SshMessages::default())
        }
        fn reply_budget(&mut self, budget: ReplyBudget) {
            self.budget = budget;
        }
    }

    const PER_RPC: Duration = Duration::from_secs(5);
    const PER_COMMIT: Duration = Duration::from_secs(120);
    /// Past `per_rpc`, well inside `per_commit`.
    const SLOW: Duration = Duration::from_secs(30);
    const QUICK: Duration = Duration::from_secs(1);

    fn eom(xml: &str) -> Vec<u8> {
        encode(Framing::Eom, xml.as_bytes())
    }

    fn ok() -> Vec<u8> {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><ok/></rpc-reply>"
        ))
    }

    fn commit_info() -> Vec<u8> {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information><commit-history>\
             <sequence-number>0</sequence-number><user>u</user><date-time>t</date-time>\
             </commit-history></commit-information></rpc-reply>"
        ))
    }

    /// The history of a device that has not committed: what a confirmed commit
    /// reads before it commits.
    fn no_commit_info() -> Vec<u8> {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information/></rpc-reply>"
        ))
    }

    fn diff() -> Vec<u8> {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-output>\
             +  set interfaces ge-0/0/1 unit 1</configuration-output></rpc-reply>"
        ))
    }

    async fn session(
        per_commit: Option<Duration>,
        replies: Vec<(Duration, Vec<u8>)>,
    ) -> NetconfSession<Delayed> {
        let hello = eom(&format!(
            "<hello xmlns=\"{0}\"><capabilities><capability>{0}</capability>\
             </capabilities></hello>",
            BASE_1_0
        ));
        let mut inbound = VecDeque::from(vec![(Duration::ZERO, hello)]);
        inbound.extend(replies);
        let t = Delayed {
            timeouts: Timeouts {
                per_rpc: PER_RPC,
                per_commit,
                ..Timeouts::default()
            },
            budget: ReplyBudget::PerRpc,
            inbound,
        };
        let mut s = NetconfSession::establish(t, false).await.unwrap();
        // Every helper passes the policy first; these tests are about the clock.
        s.set_policy(
            ConfigPolicy::with_default_floor().grant(crate::Scope::LogicalUnits, Access::Rw),
        );
        s
    }

    fn is_rpc_recv_timeout(e: &NetconfError) -> bool {
        matches!(e, NetconfError::Timeout { op: "rpc-recv", .. })
    }

    /// A commit answered after `per_rpc` and before `per_commit` goes through, for
    /// both commit helpers — and the request after it is back on `per_rpc`.
    #[tokio::test]
    async fn a_slow_commit_succeeds_under_per_commit() {
        let mut s = session(
            Some(PER_COMMIT),
            vec![
                (SLOW, ok()),
                (QUICK, no_commit_info()),
                (SLOW, ok()),
                (QUICK, commit_info()),
                (SLOW, ok()),
            ],
        )
        .await;
        s.commit(Some("job"))
            .await
            .expect("commit under per_commit");
        s.commit_confirmed(5, None)
            .await
            .expect("commit_confirmed under per_commit; its commit-information read is on per_rpc");
        let e = s
            .get_configuration(Some("<interfaces/>"))
            .await
            .expect_err("the next request is back on per_rpc");
        assert!(is_rpc_recv_timeout(&e), "{e:?}");
    }

    /// `per_commit` is not a longer `per_rpc`: a commit that outlasts it too is
    /// unanswered, as before.
    #[tokio::test]
    async fn a_commit_past_per_commit_is_unanswered() {
        let mut s = session(Some(PER_COMMIT), vec![(PER_COMMIT * 2, ok())]).await;
        match s.commit(None).await {
            Err(NetconfError::CommitUnanswered(inner)) if is_rpc_recv_timeout(&inner) => {}
            other => panic!("expected CommitUnanswered(Timeout {{ op: rpc-recv }}), got {other:?}"),
        }
    }

    /// Only the commits get the longer budget: a reply after `per_rpc` to
    /// `get_configuration`, `compare` or `commit_check` still times out.
    #[tokio::test]
    async fn everything_but_a_commit_stays_on_per_rpc() {
        let mut s = session(Some(PER_COMMIT), vec![(SLOW, ok())]).await;
        let e = s
            .get_configuration(Some("<interfaces/>"))
            .await
            .expect_err("get_configuration");
        assert!(is_rpc_recv_timeout(&e), "{e:?}");

        let mut s = session(Some(PER_COMMIT), vec![(SLOW, diff())]).await;
        let e = s.compare().await.expect_err("compare");
        assert!(is_rpc_recv_timeout(&e), "{e:?}");

        let mut s = session(Some(PER_COMMIT), vec![(SLOW, ok())]).await;
        let e = s.commit_check().await.expect_err("commit_check");
        assert!(is_rpc_recv_timeout(&e), "{e:?}");
    }

    /// Inside `confirm_commit` the compare runs under `per_rpc` and the commit under
    /// `per_commit`.
    #[tokio::test]
    async fn confirm_commit_commits_under_per_commit() {
        let mut s = session(
            Some(PER_COMMIT),
            vec![
                (QUICK, ok()),   // lock
                (QUICK, ok()),   // load
                (QUICK, diff()), // compare (prepare)
                (QUICK, diff()), // compare (confirm)
                (SLOW, ok()),    // commit
                (QUICK, ok()),   // unlock
            ],
        )
        .await;
        s.set_policy(
            ConfigPolicy::with_default_floor().grant(crate::Scope::LogicalUnits, Access::Rw),
        );
        let prepared = s
            .prepare_change(
                "set interfaces ge-0/0/1 unit 1 description x",
                Format::Set,
                LoadAction::Merge,
            )
            .await
            .unwrap();
        s.confirm_commit(&prepared, "job")
            .await
            .expect("the commit inside confirm_commit runs under per_commit");
    }

    /// `per_commit: None` is today's behaviour: a commit waits under `per_rpc`.
    #[tokio::test]
    async fn without_per_commit_a_commit_waits_under_per_rpc() {
        let mut s = session(None, vec![(QUICK, ok()), (SLOW, ok())]).await;
        s.commit(None).await.expect("inside per_rpc");
        match s.commit(None).await {
            Err(NetconfError::CommitUnanswered(inner)) if is_rpc_recv_timeout(&inner) => {}
            other => panic!("expected CommitUnanswered(Timeout {{ op: rpc-recv }}), got {other:?}"),
        }
    }
}

#[cfg(test)]
mod own_commit_tests {
    //! Which commit in the device's history is the one a session just made
    //! (0.7.0) — see `not_own_commit`.
    use super::{commit_entries, not_own_commit};

    fn history(entries: &[(&str, &str)]) -> Vec<super::CommitEntry> {
        let body: String = entries
            .iter()
            .enumerate()
            .map(|(n, (user, time))| {
                let user = if user.is_empty() {
                    String::new()
                } else {
                    format!("<user>{user}</user>")
                };
                format!(
                    "<commit-history><sequence-number>{n}</sequence-number>{user}\
                     <date-time>{time}</date-time></commit-history>"
                )
            })
            .collect();
        let xml = format!("<rpc-reply><commit-information>{body}</commit-information></rpc-reply>");
        commit_entries(&xml, &crate::rpc::no_policy).unwrap()
    }

    /// The one new entry is the session's when the device has it under the
    /// session's user — or when the session does not know who it is.
    #[test]
    fn the_one_new_commit_is_the_sessions_when_the_user_is() {
        let before = history(&[("other", "t0")]);
        let ours = history(&[("ops", "t1"), ("other", "t0")]);
        assert_eq!(not_own_commit(&before, &ours, Some("ops")), None);
        assert_eq!(not_own_commit(&before, &ours, None), None);
        // A device that had not committed before.
        assert_eq!(
            not_own_commit(&[], &history(&[("ops", "t1")]), Some("ops")),
            None
        );

        let theirs = history(&[("someone", "t1"), ("other", "t0")]);
        let why = not_own_commit(&before, &theirs, Some("ops")).expect("another user's");
        assert!(
            why.contains("another user than this session's (ops)"),
            "{why}"
        );
        // Whose it is, is not for the session to say when it knows no user.
        assert_eq!(not_own_commit(&before, &theirs, None), None);

        let nameless = history(&[("", "t1"), ("other", "t0")]);
        let why = not_own_commit(&before, &nameless, Some("ops")).expect("no user on it");
        assert!(why.contains("names no user"), "{why}");
    }

    /// Anything but one new entry is not one commit of this session's.
    #[test]
    fn anything_but_one_new_commit_cannot_be_told() {
        let before = history(&[("other", "t0")]);
        for (after, why) in [
            (history(&[("other", "t0")]), "holds no commit"),
            (
                history(&[("someone", "t2"), ("ops", "t1"), ("other", "t0")]),
                "2 commits have come",
            ),
            (history(&[("ops", "t1")]), "no longer in the history"),
        ] {
            let got = not_own_commit(&before, &after, Some("ops")).expect(why);
            assert!(got.contains(why), "{got}");
        }
        assert!(
            not_own_commit(&[], &history(&[("ops", "t2"), ("x", "t1")]), Some("ops")).is_some()
        );
    }
}

#[cfg(test)]
mod candidate_tests {
    //! The candidate a rename or a copy is checked against — see `configuration_set`.
    use super::configuration_set;

    /// The name of an unknown entity in the candidate passes the filter it is given
    /// (0.8.0), as in the other readers of what the device sent.
    #[test]
    fn an_unknown_entity_in_the_candidate_passes_the_filter() {
        let xml = "<rpc-reply><configuration-set>&$9$abcDEF;</configuration-set></rpc-reply>";
        match configuration_set(xml, &crate::rpc::no_policy) {
            Err(crate::NetconfError::Protocol { detail, .. }) => {
                assert!(detail.contains("unknown XML entity"), "{detail}");
                assert!(!detail.contains("abcDEF"), "{detail}");
            }
            other => panic!("expected a Protocol error, got {other:?}"),
        }
    }
}
