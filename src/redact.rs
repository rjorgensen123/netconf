// SPDX-License-Identifier: MIT OR Apache-2.0
//! **The read filter** — redacting the device's secrets out of configuration and
//! diff text. The behaviour is documented in `docs/Filter.md`.
//!
//! `ConfigPolicy` is the *write* side: what may be CHANGED. This is the *read* side.
//! When we fetch something from the device — a `show | compare` diff, a
//! `get-configuration`, the output of a `command` — the reply can carry **the
//! device's** secrets: `$9$`-obfuscated passwords, RADIUS and
//! TACACS+ secrets, IPsec and BGP keys, SSH keys, private keys in PEM blocks. That
//! text is shown to an operator, stored in an audit trail, and can end up in a log.
//! Without redaction we would leak the equipment's secrets.
//!
//! ## The design choice: conservative, but structure-preserving
//!
//! Redaction replaces the **value**, never the structure, as long as no line is longer
//! than the filter reads, no more elements are open at once than it keeps track of, the
//! filtered text stays within the most it gives out (see [`Redactor::redact`]) and no line
//! holds a `\"`: from one on, the line is hidden up to
//! the closing tags that end it. The path, the statement
//! name, the `;`, `{`, `}` and `]`, the `[edit ...]` banners and the Junos annotation
//! `## SECRET-DATA` all remain, so an operator can still read WHAT is changing —
//! just not the secret itself. In doubt we redact **too much** rather than too
//! little.
//!
//! ```text
//! [edit system login user drift authentication]
//! -  encrypted-password "$9$abc123XYZ"; ## SECRET-DATA
//! +  encrypted-password "$9$zyx987ABC"; ## SECRET-DATA
//! ```
//! becomes
//! ```text
//! [edit system login user drift authentication]
//! -  encrypted-password [SENSITIVE: hidden by netconf — allow_secrets() on the policy shows it]; ## SECRET-DATA
//! +  encrypted-password [SENSITIVE: hidden by netconf — allow_secrets() on the policy shows it]; ## SECRET-DATA
//! ```
//!
//! ## What the session filters (0.5.11)
//!
//! Every reply a [`NetconfSession`](crate::NetconfSession) returns — `show` output,
//! configuration, the compare diff, the raw `rpc` reply — and the device's text in an
//! error, the hello and what the device said over SSH pass this filter before they
//! leave the crate, unless the session's policy lets the device's secrets
//! through: [`allow_secrets`](crate::policy::ConfigPolicy::allow_secrets), or
//! `all_free`, which redacts nothing but what the device wrote on stderr, redacted
//! whatever the policy. The marker says what was there and how to read it, so an
//! operator sees that a value exists without seeing the value.
//!
//! The drift protection is unaffected: for a change the session prepared,
//! [`confirm_commit`](crate::NetconfSession::confirm_commit) compares the device's own
//! text, and for one built from a stored diff, it compares that diff with a fresh one
//! filtered under the session's policy. [`PreparedChange::diff`](crate::PreparedChange::diff)
//! is the diff as the policy let it through; under a policy that lets secrets
//! through, [`PreparedChange::redacted_diff`](crate::PreparedChange::redacted_diff) is
//! the one to **show, log and store**, and the crate emits a `secrets_in_diff`
//! warning, never the content. Until 0.5.11 the data was returned raw and the
//! redaction was the consumer's to apply.

/// The text a secret is replaced with. It says that something is there, that it is
/// hidden because it is sensitive, and how to read it (0.5.11; it was `[REDACTED]`).
pub const REDACTED: &str =
    "[SENSITIVE: hidden by netconf — allow_secrets() on the policy shows it]";

/// The longest line the filter reads, in bytes (0.8.0): the filter holds many times a
/// line in memory while it reads it. A line past this is not read: it and what follows
/// it in the text are hidden, see [`Redactor::redact`], and a session whose policy
/// filters refuses a reply that holds one.
///
/// A certificate written on one line grows with the signature it carries: one with
/// ML-DSA-65 is about 8 kB in base64, and a chain of larger post-quantum certificates on
/// one line can come near this bound. A line past it is not read, so future certificates
/// can become a problem here: the bound is this one number.
pub(crate) const MAX_FILTER_LINE: usize = 256 * 1024;

/// What a line longer than [`MAX_FILTER_LINE`], and everything after it in the text, are
/// replaced with outside a secret element, a secret PEM block and a public key block in
/// RFC 4716 form (0.8.0); `n` is the length of the line in bytes.
fn past_the_bound(n: usize) -> String {
    format!(
        "[SENSITIVE: a line of {n} B is over the {MAX_FILTER_LINE} B netconf's filter reads \
         in one line; it and what follows are hidden — allow_secrets() on the policy shows \
         them]"
    )
}

/// The length in bytes of the first line of `text` longer than [`MAX_FILTER_LINE`], if
/// it has one (0.8.0). A line is what stands between two `\n`, as the filter splits the
/// text; nothing is built from it.
pub(crate) fn line_past_the_bound(text: &str) -> Option<usize> {
    text.split('\n')
        .map(str::len)
        .find(|&n| n > MAX_FILTER_LINE)
}

/// The most XML elements the filter keeps open at once (0.8.0): a line that closes one of
/// them searches them all. A `<name>` written as it is counts as one, also in text and
/// inside quotes, until it is closed.
pub(crate) const MAX_OPEN_ELEMENTS: usize = 1024;

/// What the line that takes the elements open past [`MAX_OPEN_ELEMENTS`], and everything
/// after it in the text, are replaced with outside a secret element, a secret PEM block and
/// a public key block in RFC 4716 form (0.8.0).
fn past_the_open_bound() -> String {
    format!(
        "[SENSITIVE: more than {MAX_OPEN_ELEMENTS} elements are open at once, the most \
         netconf's filter keeps track of; this line and what follows are hidden — \
         allow_secrets() on the policy shows them]"
    )
}

/// Where the filter stops, in bytes of filtered text for one text (0.8.0): the line that
/// takes its output past this, and what follows, become one marker. Inside a secret
/// element or block every line becomes a marker, so what it gives out can be many times
/// what it reads.
pub(crate) const MAX_FILTERED: usize = 128 * 1024 * 1024;

/// What the line whose output would take the filtered text past [`MAX_FILTERED`], and
/// everything after it in the text, are replaced with outside a secret element, a secret
/// PEM block and a public key block in RFC 4716 form (0.8.0).
fn past_the_filtered_bound() -> String {
    format!(
        "[SENSITIVE: the filtered text passed {MAX_FILTERED} B, the most netconf's filter \
         gives out; this line and what follows are hidden — allow_secrets() on the policy \
         shows them]"
    )
}

/// A text as the filter lets it out, whether the filter stopped at the line that takes the
/// elements open past [`MAX_OPEN_ELEMENTS`], whether it stopped at the line whose output
/// would take the filtered text past its bound ([`MAX_FILTERED`] from every caller but a
/// test), whether a public key block in RFC 4716 form is open where the filter stopped
/// reading, and whether a PEM block whose body is hidden is open there, so that every line
/// from it on is hidden (0.8.0). A certificate block, whose body is shown, is not such a
/// PEM block.
pub(crate) struct Redaction {
    pub(crate) text: String,
    pub(crate) too_many_open: bool,
    pub(crate) too_large: bool,
    pub(crate) rfc4716_open: bool,
    pub(crate) pem_open: bool,
}

/// A statement that carries a secret, as Junos writes it (0.5.13). `docs/Filter.md`
/// lists them with where each is from.
struct Secret {
    /// The statement's name.
    name: &'static str,
    /// When the name alone does not say it: the words that stand right before it in
    /// set and text format, one of these — `*` is any one word, the name of a list
    /// entry. Empty: the name says it wherever it stands.
    after: &'static [&'static [&'static str]],
    /// In XML, the parent elements it carries a secret under, when `after` is not
    /// empty.
    parent: &'static [&'static str],
}

/// A statement whose name alone says that its value is a secret.
const fn named(name: &'static str) -> Secret {
    Secret {
        name,
        after: &[],
        parent: &[],
    }
}

/// **The statements that carry a secret** (0.5.13). A statement is one of these by
/// its exact name, in its context where the name alone does not say it; a word
/// that merely holds `key` or `password` is none of them. Junos marks these leaves
/// `## SECRET-DATA` in text format, and the net reads that mark as well.
const SECRETS: &[Secret] = &[
    named("encrypted-password"),
    named("plain-text-password-value"),
    named("authentication-key"),
    named("hello-authentication-key"),
    named("authentication-password"),
    named("privacy-key"),
    named("privacy-password"),
    named("simple-password"),
    named("pre-shared-key"),
    named("cak"),
    named("secret"),
    named("chap-secret"),
    named("default-chap-secret"),
    named("shared-secret"),
    named("pap-password"),
    named("local-password"),
    named("default-pap-password"),
    named("passphrase"),
    named("challenge-password"),
    // Tokens that authenticate to a service: a feed, an API.
    named("token"),
    named("api-token"),
    named("bearer-token"),
    named("access-token"),
    named("auth-token"),
    named("authentication-token"),
    named("refresh-token"),
    named("oauth-token"),
    // `authentication md5 1 key`, and the key of a manual security association.
    Secret {
        name: "key",
        after: &[&["md5", "*"], &["authentication"], &["encryption"]],
        parent: &["md5", "authentication", "encryption"],
    },
    // The key's form under `pre-shared-key` and under a manual SA's `key`.
    Secret {
        name: "ascii-text",
        after: &[&["pre-shared-key"], &["key"]],
        parent: &["pre-shared-key", "key"],
    },
    Secret {
        name: "hexadecimal",
        after: &[&["pre-shared-key"], &["key"]],
        parent: &["pre-shared-key", "key"],
    },
    // A password of a client, a proxy or an address; `system login password` is
    // the password policy, and no secret.
    Secret {
        name: "password",
        after: &[
            &["firewall-user"],
            &["admin-search"],
            &["authentication"],
            &["proxy"],
            &["client"],
            &["client", "*"],
            &["archive-sites", "*"],
            &["url", "*"],
        ],
        parent: &[
            "firewall-user",
            "admin-search",
            "authentication",
            "proxy",
            "client",
            "archive-sites",
            "url",
        ],
    },
    // `system ntp authentication-key N type T value V`.
    Secret {
        name: "value",
        after: &[
            &["authentication-key", "*", "type", "*"],
            &["authentication-key", "*"],
        ],
        parent: &["authentication-key"],
    },
];

/// Whether `before` ends with the words of `pattern`, `*` matching any one.
fn ends_with(before: &[&str], pattern: &[&str]) -> bool {
    before.len() >= pattern.len()
        && before[before.len() - pattern.len()..]
            .iter()
            .zip(pattern)
            .all(|(b, p)| *p == "*" || b == p)
}

/// The base64 prefixes SSH public keys begin with — the key-type field is part of the
/// blob — so key material is caught even when the statement name does not reveal it.
const SSH_BLOB_PREFIXES: &[&str] = &[
    "AAAAB3NzaC1",  // ssh-rsa / ssh-dss
    "AAAAC3NzaC1",  // ssh-ed25519
    "AAAAE2VjZHNh", // ecdsa-sha2-*
];

/// The redaction engine: the one redaction, which [`redact_secrets`] uses. A
/// community, SNMP or BGP, is not a secret, and no rule redacts it for being one.
///
/// It is built with [`Default`]; `#[non_exhaustive]` keeps a struct literal out of
/// other crates.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Redactor {}

impl Redactor {
    /// Redact secrets out of configuration, diff or command text.
    /// The line structure — the number of lines, the indentation, the line endings —
    /// is preserved exactly, as long as no line is longer than the filter reads, no
    /// more elements are open at once than it keeps track of, and the filtered text stays
    /// within the most it gives out.
    ///
    /// A line longer than 256 KiB (262144 bytes) is not read (0.8.0): it and
    /// everything after it in the text are replaced by one marker that gives its length
    /// in bytes, and what stands before it goes out as it would without it. Inside a
    /// secret element left open, a PEM block whose body is redacted or a public key block
    /// in RFC 4716 form, the marker is [`REDACTED`], as for any line there, so a second
    /// pass leaves it. The filter
    /// carries what it reads from one line to the next — the secret elements left open,
    /// the elements open, a PEM block — and cannot know what an unread line opened or
    /// closed, so the lines after it are hidden with it.
    ///
    /// The filter keeps at most 1024 elements open at once (0.8.0): a `<name>` written as
    /// it is counts as one, also in text and inside quotes, until it is closed. The line
    /// that takes the number past that, and everything after it, are replaced by one
    /// marker that says so, or by [`REDACTED`] where the line begins inside a secret
    /// element, a secret PEM block or a public key block in RFC 4716 form, as for a line
    /// past the length bound.
    ///
    /// The filter stops at 128 MiB (134217728 bytes) of filtered text (0.8.0): the line
    /// whose output would take the filtered text past that, and everything after it, are
    /// replaced by one marker that says so, or by [`REDACTED`] where the line begins inside
    /// a secret element, a secret PEM block or a public key block in RFC 4716 form, as for
    /// the other two bounds.
    ///
    /// Each line is read with its XML entities as the characters they stand for
    /// (0.5.13), so `&#x24;9&#x24;` is a `$9$` and `authentication-&#107;ey` a
    /// statement name; what is not redacted goes out as it came in, entities and
    /// all. The marker itself gets no treatment of its own: text that looks like it
    /// is redacted like any other.
    ///
    /// A second pass over the filter's own output of ordinary text changes nothing
    /// (0.5.13): each line is read until the rules find nothing more to redact in it,
    /// and the secret elements a line leaves open for the lines after it are read on
    /// the line as it goes out. On unusual input a second pass can hide more than the
    /// first.
    pub fn redact(&self, text: &str) -> String {
        self.redaction(text).text
    }

    /// [`redact`](Self::redact), with whether it stopped at the bound on open elements or
    /// at the bound on the filtered text (0.8.0), so a session learns it from the one pass.
    pub(crate) fn redaction(&self, text: &str) -> Redaction {
        self.redaction_hiding(text, &[], MAX_FILTERED)
    }

    /// [`redaction`](Self::redaction), with the parts `also` of `text`, in bytes of the
    /// text as given, hidden as well (0.8.0): after the rules, the state and the other
    /// additions have read each line, joined with what they hide ([`hide_parts`]). The
    /// reader of a device's errors gives the text that stood inside a secret element.
    /// `max_filtered` is the most filtered text it gives out, [`MAX_FILTERED`] from every
    /// caller but a test (0.8.0).
    pub(crate) fn redaction_hiding(
        &self,
        text: &str,
        also: &[std::ops::Range<usize>],
        max_filtered: usize,
    ) -> Redaction {
        let also = merged(also.to_vec());
        // The first part of `also` that does not end before the line being read.
        let mut next_part = 0;
        // Where the line being read begins in `text`.
        let mut line_start = 0;
        let mut out = String::with_capacity(text.len());
        let mut in_pem = Pem::Outside;
        // The names of the secret XML elements we are inside, opened on an earlier
        // line. Redaction is otherwise line by line, so a value written as
        //
        //     <authentication-key>
        //       hunter2
        //     </authentication-key>
        //
        // had no statement name on the line that carried it, and only the `$9$` and
        // key-blob heuristics could catch it. A cleartext value went out whole.
        let mut in_secret_xml: Vec<Open> = Vec::new();
        let mut path = Path::default();
        // The secret elements open whose start tag the element rules take for
        // self-closing (0.8.0).
        let mut overlay = Overlay::default();
        // Whether the line begins inside a public key block in RFC 4716 form (0.8.0).
        let mut rfc4716 = Rfc4716Block::default();
        // Whether a line can hold a `\`, written or from a character reference: a text
        // with neither has no line to search for a `\"` (0.8.0).
        let backslash = text.contains('\\') || text.contains("&#");
        let mut first = true;
        for raw in text.split('\n') {
            if !first {
                out.push('\n');
            }
            first = false;
            // A line past the bound is not read (0.8.0), and nothing is built for it:
            // it and the rest of the text are one marker. Inside a secret element, a
            // secret PEM block or a public key block in RFC 4716 form it is the marker a
            // line there is replaced by, which a second pass leaves as it is there too.
            if raw.len() > MAX_FILTER_LINE {
                if in_secret_xml.is_empty()
                    && overlay.open.is_empty()
                    && in_pem != Pem::Secret
                    && !rfc4716.open
                {
                    out.push_str(&past_the_bound(raw.len()));
                } else {
                    out.push_str(REDACTED);
                }
                break;
            }
            // Preserve CRLF: the \r belongs to the line ending, not to the content.
            let (line, cr) = match raw.strip_suffix('\r') {
                Some(l) => (l, true),
                None => (raw, false),
            };
            let view = View::of(line);
            // Whether the line begins inside a secret element, a secret PEM block or a public
            // key block in RFC 4716 form, for the marker of the bound on open elements and of
            // the bound on the filtered text (0.8.0).
            let in_secret = !in_secret_xml.is_empty()
                || !overlay.open.is_empty()
                || in_pem == Pem::Secret
                || rfc4716.open;
            // Whether the line begins inside a public key block in RFC 4716 form, for a stop
            // at the bound on the filtered text (0.8.0).
            let rfc4716_at_start = rfc4716.open;
            // Whether the line begins inside a PEM block whose body is hidden, for a stop at
            // either bound (0.8.0).
            let pem_at_start = in_pem == Pem::Secret;
            let mut misread = Vec::new();
            let mut doc =
                self.redact_line(&view, &mut in_pem, &mut in_secret_xml, &path, &mut misread);
            // The line that takes the elements open past the bound, and the rest of the
            // text, are one marker (0.8.0), chosen as for a line past the length bound.
            if !path.advance(&doc) {
                if in_secret {
                    out.push_str(REDACTED);
                } else {
                    out.push_str(&past_the_open_bound());
                }
                return Redaction {
                    text: out,
                    too_many_open: true,
                    too_large: false,
                    rfc4716_open: rfc4716.open,
                    pem_open: pem_at_start,
                };
            }
            // What the overlay hides is hidden after the rules and the state have read
            // the line, so they read it as they would without it (0.8.0).
            overlay.hide(&mut doc, &misread);
            // What follows a `\"` is hidden after the overlay, so the rules, the state and
            // the overlay read the line as they would without it (0.8.0).
            if backslash {
                hide_from_escaped_quote(&mut doc, &view);
            }
            // The password in a URL that holds a `;`, a `,` or a `'` is hidden after the `\"`
            // rule, so the rules, the state, the overlay and the `\"` rule read the line as
            // they would without it (0.8.0).
            hide_url_password(&mut doc);
            // A line inside a public key block in RFC 4716 form is hidden after the URL rule,
            // so the rules, the state and the other additions read the line as they would
            // without it (0.8.0).
            rfc4716.hide(&mut doc, &view.text);
            // The parts the caller gives are hidden last, so the rules, the state and the
            // other additions read the line as they would without them (0.8.0).
            let line_end = line_start + line.len();
            while next_part < also.len() && also[next_part].end <= line_start {
                next_part += 1;
            }
            let parts: Vec<std::ops::Range<usize>> = also[next_part..]
                .iter()
                .take_while(|p| p.start < line_end)
                .map(|p| p.start.max(line_start) - line_start..p.end.min(line_end) - line_start)
                .collect();
            hide_parts(&mut doc, &view, &parts);
            let before = out.len();
            doc.render(&view, &mut out);
            if cr {
                out.push('\r');
            }
            // The line whose output takes the filtered text past the bound, and the rest of
            // the text, are one marker in place of that output (0.8.0), chosen as for the
            // other two bounds.
            if out.len() > max_filtered {
                out.truncate(before);
                if in_secret {
                    out.push_str(REDACTED);
                } else {
                    out.push_str(&past_the_filtered_bound());
                }
                return Redaction {
                    text: out,
                    too_many_open: false,
                    too_large: true,
                    rfc4716_open: rfc4716_at_start,
                    pem_open: pem_at_start,
                };
            }
            line_start += raw.len() + 1;
        }
        Redaction {
            text: out,
            too_many_open: false,
            too_large: false,
            rfc4716_open: rfc4716.open,
            pem_open: in_pem == Pem::Secret,
        }
    }

    /// One line, read until the rules find nothing more to redact in it (0.5.13).
    /// A marker one rule puts in can make a word of what was glued to something
    /// else, or end a value another rule measured, so a single pass could leave a
    /// line that a second pass would still change. The rules are applied again
    /// until they leave the line as it is, and what goes out is a line the filter
    /// leaves alone. It ends: a pass that changes the line takes away at least one
    /// byte of the line's own text, or joins markers into one.
    ///
    /// `misread` gets the start tags on the line as it goes out that the element rules
    /// take for self-closing while XML reads them as start tags ([`Misread`], 0.8.0).
    fn redact_line(
        &self,
        view: &View<'_>,
        in_pem: &mut Pem,
        in_secret_xml: &mut Vec<Open>,
        path: &Path,
        misread: &mut Vec<Misread>,
    ) -> Doc {
        // The secret elements the line opens, as it came (0.5.13): a statement in
        // front of a tag can take it with its value, and the element's value on the
        // lines that follow is carried all the same. On a line inside secret
        // elements, only what follows the closing tags of all of them can open one.
        let mut doc = Doc::new(view);
        let after_closing = in_secret_xml.iter().try_fold(0, |from, o| {
            let at = closing_tag(&doc.text, &o.name)?;
            Some(
                from.max(
                    doc.text[at..]
                        .find('>')
                        .map_or(doc.text.len(), |gt| at + gt + 1),
                ),
            )
        });
        let opened = match after_closing {
            Some(from) => {
                let el = Elements::new(self, path, &doc.text, &doc.literal);
                unclosed_secret_openers(&doc.text, &doc.literal, from, &el, None)
            }
            None => Vec::new(),
        };
        // The elements the output does not show opening that the line closes, as it
        // came: their closing tags go with the value, so a later pass cannot see them.
        let closed_unshown: Vec<String> = in_secret_xml
            .iter()
            .filter(|o| !o.shown && closing_tag(&doc.text, &o.name).is_some())
            .map(|o| o.name.clone())
            .collect();
        let open = |name: String, shown: bool| Open { name, shown };
        // The PEM state a line leaves behind is read from the line as it came
        // (0.7.0), as the secret elements above are. A statement in front of a
        // `-----BEGIN` takes the marker with its value, so a later pass no longer
        // sees a block begin. The state used to be taken from the last pass, and
        // the key on the lines that followed went out as it was.
        let mut as_it_came = None;
        loop {
            let (mut pem, mut xml) = (*in_pem, in_secret_xml.clone());
            let before = doc.text.clone();
            self.apply_rules(&mut doc, &mut pem, &mut xml, &closed_unshown, path);
            let came = *as_it_came.get_or_insert(pem);
            if doc.text == before {
                // A certificate is public only while its `BEGIN` marker stands. When
                // a secret statement or a `SECRET-DATA` mark has taken the marker,
                // the device or the list has called the value a secret, and the
                // rest of the block is redacted with it.
                *in_pem = if came == Pem::Public && pem != Pem::Public {
                    Pem::Secret
                } else {
                    came
                };
                // Did this line OPEN secret elements without closing them? Then the
                // value is on the lines that follow, and the state carries into
                // them. Read on the line as it goes out, whichever rules applied,
                // so the filter's own output carries the same state.
                //
                // One whose tag the line no longer shows is carried as well, but
                // the filter's own output cannot carry it: its closing tag goes
                // with the value, as text the output does not mark.
                let el = Elements::new(self, path, &doc.text, &doc.literal);
                let shown = unclosed_secret_openers(&doc.text, &doc.literal, 0, &el, Some(misread));
                // The names shown, looked up in a set: looked up one by one in the list,
                // the time would grow with the square of the line (0.8.0).
                let shown_names: std::collections::HashSet<&str> =
                    shown.iter().map(String::as_str).collect();
                xml.extend(
                    opened
                        .into_iter()
                        .filter(|n| !shown_names.contains(n.as_str()))
                        .map(|n| open(n, false)),
                );
                xml.extend(shown.into_iter().map(|n| open(n, true)));
                xml.sort_by(|a, b| a.name.cmp(&b.name).then(b.shown.cmp(&a.shown)));
                xml.dedup_by(|a, b| a.name == b.name);
                *in_secret_xml = xml;
                return doc;
            }
        }
    }

    fn apply_rules(
        &self,
        doc: &mut Doc,
        in_pem: &mut Pem,
        in_secret_xml: &mut Vec<Open>,
        closed_unshown: &[String],
        path: &Path,
    ) {
        if in_secret_xml.is_empty() {
            self.line_rules(doc, in_pem, path);
            return;
        }
        // Inside secret XML elements opened on an earlier line: everything is the
        // value until their closing tags, whatever it looks like.
        //
        // A closing tag has to NAME its element, and nothing else. Accepting any
        // `</…>` that merely contained the name as a substring let a child close
        // the block: `</key-algorithm>` ended a `<key>`, and the secret on the
        // following line then walked out in cleartext. A prefixed close
        // (`</nc:authentication-key>`) still ends it, because both sides are
        // compared on the local name.
        //
        // When the line closes every one of them the output shows, it is read like
        // any other as well (0.5.13): what followed the closing tag used to go out
        // as it was.
        let open = in_secret_xml.clone();
        if open
            .iter()
            .filter(|o| o.shown)
            .all(|o| closing_tag(&doc.text, &o.name).is_some())
        {
            self.line_rules(doc, in_pem, path);
        }
        // Then the value goes: all but the closing tags, up to the last of them —
        // or to the end of the line while an element stays open. The closing tags
        // stay, so the filter's own output closes what the line closed; that of an
        // element the output does not show opening is part of the value.
        let text = doc.text.clone();
        let mut closing: Vec<(usize, usize, bool)> = open
            .iter()
            .filter_map(|o| closing_tag(&text, &o.name).map(|at| (at, o.shown)))
            .map(|(at, shown)| {
                (
                    at,
                    text[at..].find('>').map_or(text.len(), |gt| at + gt + 1),
                    shown,
                )
            })
            .collect();
        closing.sort_unstable();
        in_secret_xml.retain(|o| {
            if o.shown {
                closing_tag(&text, &o.name).is_none()
            } else {
                !closed_unshown.contains(&o.name)
            }
        });
        let limit = if in_secret_xml.is_empty() {
            closing
                .iter()
                .filter(|c| !c.2)
                .map(|c| c.1)
                .max()
                .unwrap_or(0)
        } else {
            text.len()
        };
        let mut ranges = Vec::new();
        let mut from = text.len() - text.trim_start().len();
        for &(at, end, shown) in &closing {
            if !shown {
                continue;
            }
            if at > from && !text[from..at].trim().is_empty() {
                ranges.push(from..at);
            }
            from = from.max(end);
        }
        if limit > from && !text[from..limit].trim().is_empty() {
            ranges.push(from..limit);
        }
        doc.replace(&ranges);
    }

    /// The rules for a line outside a secret XML element.
    fn line_rules(&self, doc: &mut Doc, in_pem: &mut Pem, path: &Path) {
        let line = doc.text.clone();
        let line = line.as_str();

        // Every rule reads the line as this pass found it, and what any of them
        // finds is redacted (0.5.13). One after the other, a rule read the markers
        // the rules before it had put in, and lost what they had taken: the tag of a
        // secret element in a statement's value, say, and with it the rest of the
        // line the element rule would have redacted.

        // 1. PEM blocks — private keys, and every block that is not a certificate —
        //    which can span several lines, and several of which can meet on one
        //    line. What stands outside a block on such a line is read by the other
        //    rules too (0.5.13): a line that went on past an `-----END …-----` went
        //    out as it was.
        let mut ranges = redact_pem(line, in_pem).unwrap_or_default();

        // 2. Statement-based redaction, in set format and in curly/text format.
        ranges.extend(self.statement_ranges(doc, path));

        // 3. XML leaves (`<secret>…</secret>`) — get-configuration in XML. A tag is
        //    read with its `<` and `>` as the entities decode, and as the line has
        //    them written, and both readings redact.
        let el = Elements::new(self, path, line, &doc.literal);
        ranges.extend(self.xml_leaf_ranges(line, None, &el));
        ranges.extend(self.xml_leaf_ranges(line, Some(&doc.literal), &el));

        // 4. A heuristic whatever the path: the `$9$`, `$8$`, `$6$`, `$5$`, `$1$`,
        //    `$0$` and `$sha1$` literals.
        ranges.extend(dollar_ranges(line));

        // 5. A heuristic that applies whatever the path: SSH key blobs.
        ranges.extend(ssh_blob_ranges(line));

        // 6. The password in a URL: `scp://user:password@host` (0.5.13).
        ranges.extend(url_password_ranges(line));

        // 7. A safety net: Junos marks secret leaves itself with `## SECRET-DATA`
        //    (or `/* SECRET-DATA */`). Unless a secret statement on the line is
        //    written as a word of its own with a value after it — read the way
        //    Junos writes a statement — we may have misread the statement, so the
        //    value is redacted regardless, from the second word on. It fires on what
        //    the line holds, not on whether another rule changed it, so text that
        //    looks like the marker gets no pass (0.5.13; a line holding the marker,
        //    or one another rule had changed, used to be skipped).
        if line.contains("SECRET-DATA") && !self.statement_word_with_value(doc, path) {
            //    A compare diff prefixes the line with its own marker, and that
            //    marker is a word of its own. Splicing at word 1 then cut from the
            //    STATEMENT NAME rather than from the value, so the operator was left
            //    with `-  [REDACTED]; ## SECRET-DATA` and no way to see which field
            //    had changed — in the very diff this crate exists to produce.
            let words = words(doc);
            let value = if words
                .first()
                .is_some_and(|t| matches!(t.text, "+" | "-" | "!"))
            {
                words.get(2)
            } else {
                words.get(1)
            };
            ranges.extend(value.and_then(|t| splice_range(line, t.start)));
        }
        doc.replace(&merged(ranges));
    }

    /// What the statement rule redacts: the value of each secret statement on the
    /// line — everything after its name, to a Junos annotation or the end of the
    /// line.
    ///
    /// The first statement decides what follows it, and that is a security choice:
    /// a secret *value* can itself look like a statement name (`... secret
    /// cleartext-secret`). Read as a
    /// statement, the value would pass through unredacted; inside the value of a
    /// statement before it, a name adds nothing. «First» at worst redacts slightly
    /// too much of the rest of the line — which is the right direction to err in.
    /// Past an annotation the line is read on (0.5.13).
    ///
    /// A name is read three ways, and each reading redacts: as a word and out of a
    /// token (0.5.13), and as a word split at every separator (0.7.0).
    ///
    /// - As a word, the way Junos writes a statement ([`statement_word`]), with the
    ///   words before it on the line and those of the blocks it is in ([`Path`]):
    ///   `key` is a secret after `md5 1`, and not after `key-chain kc`. The value
    ///   begins at the next word.
    /// - As a word of [`separated_words`], read with its context the same way: a
    ///   control character, or whitespace from a character reference, between a
    ///   name and its value separates them as a space does, so `key\u{7}hunter2`
    ///   after `md5 1` loses `hunter2`.
    /// - Out of a token, from whatever is glued to it that cannot be part of a
    ///   name — a control character, punctuation: `\u{7}secret` and `x(secret` are
    ///   `secret`, and what follows the name is the value. Only a name that says it
    ///   alone is read this way. A quoted token is one name, as written. A name
    ///   with a tag straight after it, `secret<x>`, is the text of an element, and
    ///   has no value.
    ///
    /// A word in a community's name place ([`community_name_places`]) is a name the
    /// user chose, and gives no hit (0.7.0): not as a word, in either word reading,
    /// and not as a token that is such a word of the first.
    ///
    /// A tag as XML writes it ([`tag_at`]) is markup: the element's name in it is
    /// no name out of a token; the element rule reads it. Everything else is text
    /// however it looks: an attribute's name and value, a comment, a CDATA section,
    /// a processing instruction, a tag that is not well formed, and a `<` that came
    /// from `&lt;`.
    fn statement_ranges(&self, doc: &Doc, path: &Path) -> Vec<std::ops::Range<usize>> {
        let line = doc.text.as_str();
        let b = line.as_bytes();
        let toks = tokens(line);
        let notes = annotations(&toks);
        let tags = tags(line, &doc.literal);
        let mut element_name = vec![false; line.len()];
        for g in &tags {
            element_name[g.name.clone()].fill(true);
        }
        let words = words(doc);
        let names = statement_words(doc, &words);
        let name_place = community_name_places(doc, &words);
        // Where the words that are a community's name begin and end.
        let community_spans: Vec<(usize, usize)> = words
            .iter()
            .zip(&name_place)
            .filter(|&(_, &place)| place)
            .map(|(w, _)| (w.start, w.start + w.text.len()))
            .collect();
        let is_name = |k: usize| !element_name[k] && (b[k].is_ascii_alphanumeric() || b[k] == b'-');
        // The tag that begins at `k`.
        let tag_at_k = |k: usize| tags.binary_search_by_key(&k, |g| g.start).is_ok();

        let mut hits = Vec::new();
        let mut before = path.words();
        for ((w, name), &place) in words.iter().zip(&names).zip(&name_place) {
            if !place && self.secret_word(name, &before) {
                hits.push(Hit {
                    at: w.start,
                    value: w.start + w.text.len(),
                    in_text: false,
                });
            }
            if !name.is_empty() && *name != "!" {
                before.push(name);
            }
        }
        for t in &toks {
            let end = t.start + t.text.len();
            // A token that is a community's name, word for word, holds no statement.
            if community_spans.binary_search(&(t.start, end)).is_ok() {
                continue;
            }
            // A quoted token is one name, as written.
            if t.text.starts_with('"') {
                if self.secret_name(normalize(t.text)) {
                    hits.push(Hit {
                        at: t.start,
                        value: end,
                        in_text: false,
                    });
                }
                continue;
            }
            // The names in the token: runs of what a name is made of.
            let mut k = t.start;
            while k < end {
                if !is_name(k) {
                    k += 1;
                    continue;
                }
                let s = k;
                while k < end && is_name(k) {
                    k += 1;
                }
                let name = line[s..k].trim_matches('-');
                if !name.is_empty() && self.secret_name(name) {
                    hits.push(Hit {
                        at: s,
                        value: k,
                        in_text: true,
                    });
                }
            }
        }
        // The words split at every separator, read with their context as the words
        // above are, community name places included (0.7.0).
        let separated = separated_words(doc);
        let separated_names = statement_words(doc, &separated);
        let separated_place = community_name_places(doc, &separated);
        let mut before = path.words();
        for ((w, name), &place) in separated.iter().zip(&separated_names).zip(&separated_place) {
            if !place && self.secret_word(name, &before) {
                hits.push(Hit {
                    at: w.start,
                    value: w.start + w.text.len(),
                    in_text: false,
                });
            }
            if !name.is_empty() && *name != "!" {
                before.push(name);
            }
        }
        hits.sort_by_key(|h| h.at);

        // Each statement redacts its own value. One inside the value of a statement
        // before it adds nothing.
        let mut out: Vec<std::ops::Range<usize>> = Vec::new();
        let mut covered = 0..0;
        for h in &hits {
            if covered.contains(&h.at) {
                continue;
            }
            let mut start = h.value;
            while start < line.len() && is_separator(b[start]) {
                start += 1;
            }
            // A name in the text of an element with markup straight after it: the
            // tag ends the text, and the name has no value.
            if h.in_text && tag_at_k(start) {
                continue;
            }
            let cut = next_annotation(&notes, start, line.len());
            let cut = before_closing_tags(line, &doc.literal, &tags, start, cut);
            if let Some(r) = value_range(line, start, cut) {
                if r.end > covered.end {
                    covered = r.clone();
                }
                out.push(r);
            }
        }
        merged(out)
    }

    /// Whether a secret statement on the line is written as a word of its own with a
    /// value after it, the way Junos writes a statement: the first such word, and
    /// the word after it up to the first `##` or `/*`. Then the `SECRET-DATA` net
    /// stands down. A word in a community's name place ([`community_name_places`])
    /// is no statement here either (0.7.0).
    fn statement_word_with_value(&self, doc: &Doc, path: &Path) -> bool {
        let words = words(doc);
        let names = statement_words(doc, &words);
        let name_place = community_name_places(doc, &words);
        let mut before = path.words();
        let mut first = None;
        for (i, name) in names.iter().enumerate() {
            if !name_place[i] && self.secret_word(name, &before) {
                first = Some(i);
                break;
            }
            if !name.is_empty() && *name != "!" {
                before.push(name);
            }
        }
        let Some(i) = first else {
            return false;
        };
        words.get(i + 1).is_some_and(|next| {
            let tail = &doc.text[next.start..];
            let cut = [tail.find("##"), tail.find("/*")]
                .into_iter()
                .flatten()
                .min();
            value_range(
                &doc.text,
                next.start,
                cut.map_or(doc.text.len(), |c| next.start + c),
            )
            .is_some()
        })
    }

    /// Whether the word `name`, with the words before it, is a secret statement.
    fn secret_word(&self, name: &str, before: &[&str]) -> bool {
        SECRETS.iter().any(|s| {
            s.name == name && (s.after.is_empty() || s.after.iter().any(|p| ends_with(before, p)))
        })
    }

    /// Whether the element `name`, under `parent`, is a secret statement. The name is
    /// read in lowercase, a byte at a time and no further than a statement name goes,
    /// so a long one costs no more than a short one (0.8.0).
    fn secret_element(&self, name: &str, parent: Option<&str>) -> bool {
        SECRETS.iter().any(|s| {
            s.name.len() == name.len()
                && name
                    .bytes()
                    .map(|c| c.to_ascii_lowercase())
                    .eq(s.name.bytes())
                && (s.after.is_empty() || parent.is_some_and(|p| s.parent.contains(&p)))
        })
    }

    /// Whether `name` alone, wherever it stands, is a secret statement.
    fn secret_name(&self, name: &str) -> bool {
        SECRETS.iter().any(|s| s.name == name && s.after.is_empty())
    }

    /// `<tag>value</tag>` on one line, where `tag` without its namespace prefix is a
    /// secret statement: the value goes, the tags stay.
    ///
    /// With `literal`, only a `<` and `>` the line has as written count.
    fn xml_leaf_ranges(
        &self,
        line: &str,
        literal: Option<&[bool]>,
        el: &Elements<'_>,
    ) -> Vec<std::ops::Range<usize>> {
        let mut out = Vec::new();
        if !line.contains('<') {
            return out;
        }
        let b = line.as_bytes();
        let is = |k: usize, c: u8| b[k] == c && literal.is_none_or(|l| l[k]);
        // The next `>`, and the next `</`, at or after each byte.
        let (mut next_gt, mut next_close) = (vec![None; b.len() + 1], vec![None; b.len() + 1]);
        for k in (0..b.len()).rev() {
            next_gt[k] = if is(k, b'>') { Some(k) } else { next_gt[k + 1] };
            let close = is(k, b'<') && b.get(k + 1) == Some(&b'/');
            next_close[k] = if close { Some(k) } else { next_close[k + 1] };
        }
        let find_close = |from: usize| next_close[from];
        let names = LooseNames::of(line);
        let mut i = 0usize;
        while i < b.len() {
            if is(i, b'<')
                && i + 1 < b.len()
                && b[i + 1] != b'/'
                && b[i + 1] != b'?'
                && let Some(gt) = next_gt[i]
            {
                let raw = &line[i + 1..gt];
                // The element name is what comes before the first whitespace.
                // Requiring the whole tag to be whitespace-free skipped every
                // element carrying an attribute — and Junos annotates freely,
                // so `<authentication-key junos:changed="changed">` walked
                // straight through with its value intact.
                if let Some(local) = names.first_word(i + 1, gt)
                    && !raw.ends_with('/')
                    && el.secret(local, i)
                {
                    if let Some(close) = find_close(gt + 1) {
                        if close > gt + 1 {
                            out.push(gt + 1..close);
                        }
                        i = close;
                        continue;
                    }
                    // Not closed on this line. The following lines are carried
                    // as value (`unclosed_secret_openers`), and so is
                    // whatever already follows the tag here — that part used
                    // to go out as it was.
                    if !line[gt + 1..].trim().is_empty() {
                        out.push(gt + 1..line.len());
                    }
                    return out;
                }
            }
            i += utf8_len(b[i]);
        }
        out
    }
}

/// Redact secrets out of configuration or diff text, using the default policy.
///
/// **Use this on everything that is displayed, logged or stored** — never on what is
/// to be hashed for the drift comparison; see the module documentation.
pub fn redact_secrets(text: &str) -> String {
    Redactor::default().redact(text)
}

/// Whether the text contains anything [`redact_secrets`] would redact. Used to
/// **warn**, without logging the content, that a diff carries the device's secrets.
pub fn contains_secrets(text: &str) -> bool {
    Redactor::default().redact(text) != text
}

/// [`redact_secrets`], with the parts `also` of `text`, in bytes of the text as given,
/// hidden as well (0.8.0): see [`Redactor::redaction_hiding`].
pub(crate) fn redact_secrets_hiding(text: &str, also: &[std::ops::Range<usize>]) -> String {
    Redactor::default()
        .redaction_hiding(text, also, MAX_FILTERED)
        .text
}

/// Whether the XML element `name`, standing in the element `parent`, is a secret
/// statement, by the rule the filter reads a secret element by (0.8.0): the names as
/// written in their tags, each read from past its last `:`, the parent in lowercase.
/// The reader of a device's errors asks it, since it takes the text out of the markup
/// before the filter reads it.
pub(crate) fn secret_element(name: &str, parent: Option<&str>) -> bool {
    fn local(n: &str) -> &str {
        n.rsplit(':').next().unwrap_or(n)
    }
    let parent = parent.map(|p| local(p).to_ascii_lowercase());
    Redactor::default().secret_element(local(name), parent.as_deref())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A line as the rules read it: its XML entities decoded to the characters they
/// stand for, with where each byte of that text came from in the line (0.5.13).
/// The rules find what to redact in `text`; what they leave goes out as the line
/// had it.
struct View<'a> {
    raw: &'a str,
    text: String,
    /// For each byte of `text`, and one past its end: the offset in `raw` of the
    /// character or entity it came from.
    map: Vec<usize>,
}

impl<'a> View<'a> {
    fn of(raw: &'a str) -> View<'a> {
        if !raw.contains('&') {
            return View {
                raw,
                text: raw.to_string(),
                map: (0..=raw.len()).collect(),
            };
        }
        let mut text = String::with_capacity(raw.len());
        let mut map = Vec::with_capacity(raw.len() + 1);
        let mut i = 0;
        while i < raw.len() {
            let (c, len) = entity_at(raw, i).unwrap_or_else(|| {
                // The line is a `&str`, so there is a character here.
                let c = raw[i..].chars().next().unwrap_or('\u{FFFD}');
                (c, c.len_utf8())
            });
            text.push(c);
            map.extend(std::iter::repeat_n(i, c.len_utf8()));
            i += len;
        }
        map.push(raw.len());
        View { raw, text, map }
    }

    /// The part of the line the bytes `a..b` of `text` came from.
    fn raw_of(&self, a: usize, b: usize) -> &'a str {
        &self.raw[self.map[a]..self.map[b]]
    }
}

/// The XML entity at `i` in `s`, if one begins there: the character it stands for,
/// and its length. The five predefined entities and character references, decimal
/// and hexadecimal.
///
/// A character reference is read however many digits it has (0.7.0). It used to be
/// read only when it was short, so `&#x0000000024;`, a `$` to every XML reader,
/// was no `$` here, and a `$9$` value written that way went out whole.
fn entity_at(s: &str, i: usize) -> Option<(char, usize)> {
    let rest = s[i..].strip_prefix('&')?;
    let Some(number) = rest.strip_prefix('#') else {
        return [
            ("amp;", '&'),
            ("lt;", '<'),
            ("gt;", '>'),
            ("quot;", '"'),
            ("apos;", '\''),
        ]
        .into_iter()
        .find(|(name, _)| rest.starts_with(name))
        .map(|(name, c)| (c, 1 + name.len()));
    };
    let (digits, radix) = match number.strip_prefix(['x', 'X']) {
        Some(hex) => (hex, 16),
        None => (number, 10),
    };
    // A sign is no part of a character reference, but a lenient reader takes a `+`
    // for one, and so does this: what any reader may decode is decoded here.
    let signed = digits.strip_prefix('+').unwrap_or(digits);
    let n = signed
        .bytes()
        .take_while(|c| char::from(*c).is_digit(radix))
        .count();
    if n == 0 || signed.as_bytes().get(n) != Some(&b';') {
        return None;
    }
    let code = u32::from_str_radix(&signed[..n], radix).ok()?;
    // `&`, then all of `rest` up to and including the `;`.
    let len = 1 + (rest.len() - signed.len()) + n + 1;
    Some((char::from_u32(code)?, len))
}

/// A line being redacted: its text as the rules see it, and where each byte came
/// from — the view, or the marker a rule put in (0.5.13). The rules work on text
/// and hand back ranges to replace; rendering puts back the line's own text
/// wherever nothing was replaced.
struct Doc {
    text: String,
    from: Vec<Option<usize>>,
    /// For each byte of `text`: whether the line has it as written, rather than
    /// decoded from an entity; the marker counts as written. Markup is read only
    /// where its `<`, `>`, `=` and quotes are written, and [`words`] splits only
    /// where the line has whitespace.
    literal: Vec<bool>,
}

impl Doc {
    fn new(view: &View<'_>) -> Doc {
        let (raw, text) = (view.raw.as_bytes(), view.text.as_bytes());
        Doc {
            text: view.text.clone(),
            from: (0..text.len()).map(Some).collect(),
            literal: (0..text.len())
                .map(|i| raw[view.map[i]] == text[i])
                .collect(),
        }
    }

    /// Replace each range of the current text with [`REDACTED`]. The ranges are in
    /// order and do not overlap; an empty one replaces nothing. A range never cuts a
    /// marker in two — one a rule put in, or text that reads as one: it takes the
    /// whole of a marker it reaches into, so a marker is only ever replaced whole,
    /// by itself.
    fn replace(&mut self, ranges: &[std::ops::Range<usize>]) {
        let marks: Vec<usize> = self.text.match_indices(REDACTED).map(|(i, _)| i).collect();
        let inside = |k: usize| {
            let i = marks.partition_point(|&m| m < k);
            i.checked_sub(1)
                .map(|i| marks[i])
                .filter(|&m| k < m + REDACTED.len())
        };
        let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
        for r in ranges.iter().filter(|r| !r.is_empty()) {
            let a = inside(r.start).unwrap_or(r.start);
            let b = inside(r.end).map_or(r.end, |m| m + REDACTED.len());
            match spans.last_mut() {
                Some(last) if a < last.end => last.end = last.end.max(b),
                _ => spans.push(a..b),
            }
        }
        if spans.is_empty() {
            return;
        }
        let mut text = String::with_capacity(self.text.len() + REDACTED.len());
        let mut from = Vec::with_capacity(self.from.len() + REDACTED.len());
        let mut literal = Vec::with_capacity(self.from.len() + REDACTED.len());
        let mut pos = 0;
        for r in &spans {
            text.push_str(&self.text[pos..r.start]);
            from.extend_from_slice(&self.from[pos..r.start]);
            literal.extend_from_slice(&self.literal[pos..r.start]);
            text.push_str(REDACTED);
            from.extend(std::iter::repeat_n(None, REDACTED.len()));
            // The marker reads as it is written, like text that looks like it, so
            // the rules cannot tell the two apart.
            literal.extend(std::iter::repeat_n(true, REDACTED.len()));
            pos = r.end;
        }
        text.push_str(&self.text[pos..]);
        from.extend_from_slice(&self.from[pos..]);
        literal.extend_from_slice(&self.literal[pos..]);
        self.text = text;
        self.from = from;
        self.literal = literal;
    }

    /// The line as it goes out: the line's own text where the view's is kept, the
    /// marker where it was put in.
    fn render(&self, view: &View<'_>, out: &mut String) {
        let mut i = 0;
        while i < self.text.len() {
            match self.from[i] {
                None => {
                    let mut j = i;
                    while j < self.text.len() && self.from[j].is_none() {
                        j += 1;
                    }
                    out.push_str(&self.text[i..j]);
                    i = j;
                }
                Some(v) => {
                    let mut j = i + 1;
                    while j < self.text.len() && self.from[j] == Some(v + (j - i)) {
                        j += 1;
                    }
                    out.push_str(view.raw_of(v, v + (j - i)));
                    i = j;
                }
            }
        }
    }
}

/// The length of the marker if it begins at `i` in `s`. The marker holds spaces; a
/// token, a word, a `$tag$` value, a URL's authority and the attributes of a tag
/// take it as one unit (0.5.13). It earns nothing by that: what follows it is read
/// like any text.
fn marker_at(s: &str, i: usize) -> Option<usize> {
    s.as_bytes()[i..]
        .starts_with(REDACTED.as_bytes())
        .then_some(REDACTED.len())
}

/// The ranges in order, those that overlap or touch joined into one.
fn merged(mut ranges: Vec<std::ops::Range<usize>>) -> Vec<std::ops::Range<usize>> {
    ranges.sort_by_key(|r| r.start);
    let mut out: Vec<std::ops::Range<usize>> = Vec::new();
    for r in ranges.into_iter().filter(|r| !r.is_empty()) {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// A secret element the lines that follow are inside, and whether the filter's
/// output shows the tag that opened it.
#[derive(Clone)]
struct Open {
    name: String,
    shown: bool,
}

/// A start tag of a secret element that the element rules take for self-closing,
/// while XML reads it as a start tag (0.8.0): the first `>` after it is that of a
/// `/>` inside a quoted attribute value. Where its `<` is, where it ends (one past
/// its own `>`), and the element's local name.
struct Misread {
    at: usize,
    end: usize,
    name: String,
}

/// The content of the elements whose start tag is a [`Misread`] (0.8.0), hidden
/// beside what the rules hide: after the tag on its own line, and on the lines after
/// it as on a line inside a secret element, up to the first closing tag of its name.
/// It is hidden after the rules and the state have read the line, so it adds to what
/// they hide and changes nothing they read.
#[derive(Default)]
struct Overlay {
    /// The local names of such elements open where the line begins.
    open: Vec<String>,
}

impl Overlay {
    /// Hide in `doc`, a line as the rules let it out, the content of such elements:
    /// those open where it begins, and those whose tags `misread` gives.
    fn hide(&mut self, doc: &mut Doc, misread: &[Misread]) {
        if self.open.is_empty() && misread.is_empty() {
            return;
        }
        let ranges = self.ranges(&doc.text, misread);
        doc.replace(&merged(ranges));
    }

    /// What [`Overlay::hide`] hides in `text`; the elements still open go on to the
    /// next line.
    fn ranges(&mut self, text: &str, misread: &[Misread]) -> Vec<std::ops::Range<usize>> {
        let closing = closing_tags(text);
        let end_of = |at: usize| text[at..].find('>').map_or(text.len(), |gt| at + gt + 1);
        let mut ranges = Vec::new();
        let mut from = text.len() - text.trim_start().len();
        // The elements open where the line begins: all but their closing tags goes, up
        // to the last of them, or to the end of the line while one stays open.
        if !self.open.is_empty() {
            let mut closed = Vec::new();
            self.open.retain(
                |name| match closing.iter().find(|&&(_, n)| n == name.as_str()) {
                    Some(&(at, _)) => {
                        closed.push((at, end_of(at)));
                        false
                    }
                    None => true,
                },
            );
            closed.sort_unstable();
            for (at, end) in closed {
                if at > from && !text[from..at].trim().is_empty() {
                    ranges.push(from..at);
                }
                from = from.max(end);
            }
            if !self.open.is_empty() {
                if !text[from..].trim().is_empty() {
                    ranges.push(from..text.len());
                }
                return ranges;
            }
        }
        // The elements the line opens after that: the value after each tag goes, up to
        // the element's own closing tag, or to the end of the line, and then the
        // element is open on the lines that follow.
        for m in misread {
            if m.at < from {
                continue;
            }
            match closing
                .iter()
                .find(|&&(at, n)| at >= m.end && n == m.name.as_str())
            {
                Some(&(at, _)) => {
                    if at > m.end {
                        ranges.push(m.end..at);
                    }
                    from = end_of(at);
                }
                None => {
                    if !text[m.end..].trim().is_empty() {
                        ranges.push(m.end..text.len());
                    }
                    self.open.push(m.name.clone());
                    break;
                }
            }
        }
        ranges
    }
}

/// Hide in `doc`, a line as the rules and the overlay let it out, the line from the first
/// `\` directly followed by a `"` to its end, or to the closing tags written at its end,
/// both characters read as the entities decode the line, a marker that holds that `\` or
/// ends where it stands included (0.8.0). The rules do not read `\"` as a character of a
/// string, so after one they can be out of step with it.
fn hide_from_escaped_quote(doc: &mut Doc, view: &View<'_>) {
    let Some(at) = view.text.find("\\\"") else {
        return;
    };
    // The first byte of `doc` past what it shows of the line before `at`.
    let start = doc
        .from
        .iter()
        .rposition(|from| from.is_some_and(|v| v < at))
        .map_or(0, |i| i + 1);
    let end = closing_tags_at_end(doc).max(start);
    doc.replace(std::slice::from_ref(&(start..end)));
}

/// Where the closing tags that end `doc`'s text begin, its trailing spaces and tabs set
/// aside: end tags as the line has them written ([`tag_at`]), with spaces and tabs written
/// between them. The end of the text when it ends in none (0.8.0).
fn closing_tags_at_end(doc: &Doc) -> usize {
    let (text, b) = (doc.text.as_str(), doc.text.as_bytes());
    let without_space = |mut end: usize| {
        while end > 0 && doc.literal[end - 1] && matches!(b[end - 1], b' ' | b'\t') {
            end -= 1;
        }
        end
    };
    let mut run = text.len();
    let mut end = without_space(text.len());
    while let Some(lt) = text[..end].rfind('<') {
        match tag_at(text, &doc.literal, lt) {
            Some(tag) if tag.kind == TagKind::End && tag.end == end => {
                run = lt;
                end = without_space(lt);
            }
            _ => break,
        }
    }
    run
}

/// A secret statement the statement rule found: where it stands, and where its
/// value begins.
struct Hit {
    at: usize,
    value: usize,
    /// A name read inside a token, rather than a word: a tag straight after it is
    /// not its value.
    in_text: bool,
}

#[derive(PartialEq)]
enum TagKind {
    Start,
    End,
    Empty,
}

/// A well-formed XML tag in the line, its `<`, `>`, `=` and quotes as written.
struct Tag {
    start: usize,
    end: usize,
    name: std::ops::Range<usize>,
    kind: TagKind,
}

/// The well-formed tags in the line, in order.
fn tags(line: &str, literal: &[bool]) -> Vec<Tag> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(p) = line[i..].find('<') {
        match tag_at(line, literal, i + p) {
            Some(t) => {
                i = t.end;
                out.push(t);
            }
            None => i += p + 1,
        }
    }
    out
}

/// The tag that begins at `i`, if a well-formed one does: `<name>`, `</name>` or
/// `<name/>`, with attributes `name="value"` or `name='value'` in a start tag. Its
/// `<`, `>`, `=`, quotes, names and the whitespace between them are as written in
/// the line; an attribute value holds no `<`. The marker may stand where
/// attributes were, so a tag reads the same once they are redacted. Comments, CDATA
/// sections and processing instructions are not tags.
fn tag_at(line: &str, literal: &[bool], i: usize) -> Option<Tag> {
    let b = line.as_bytes();
    let is = |k: usize, c: u8| b.get(k) == Some(&c) && literal[k];
    let space = |mut k: usize| {
        while k < b.len() && literal[k] && matches!(b[k], b' ' | b'\t') {
            k += 1;
        }
        k
    };
    let name = |k: usize| -> Option<usize> {
        let first = |c: u8| c.is_ascii_alphabetic() || matches!(c, b'_' | b':');
        if !(k < b.len() && literal[k] && first(b[k])) {
            return None;
        }
        let mut e = k + 1;
        while e < b.len()
            && literal[e]
            && (first(b[e]) || b[e].is_ascii_digit() || matches!(b[e], b'-' | b'.'))
        {
            e += 1;
        }
        Some(e)
    };
    if !is(i, b'<') {
        return None;
    }
    let end_tag = is(i + 1, b'/');
    let n0 = i + 1 + usize::from(end_tag);
    let n1 = name(n0)?;
    let tag = |end: usize, kind: TagKind| Tag {
        start: i,
        end,
        name: n0..n1,
        kind,
    };
    let mut k = n1;
    // After the marker, which stands where attributes were, the next attribute
    // needs no space in front of it.
    let mut after_marker = false;
    loop {
        let w = space(k);
        if is(w, b'>') {
            let kind = if end_tag {
                TagKind::End
            } else {
                TagKind::Start
            };
            return Some(tag(w + 1, kind));
        }
        if !end_tag && is(w, b'/') && is(w + 1, b'>') {
            return Some(tag(w + 2, TagKind::Empty));
        }
        if end_tag || (w == k && !after_marker) {
            return None;
        }
        if let Some(n) = marker_at(line, w).filter(|_| w > n1) {
            k = w + n;
            after_marker = true;
            continue;
        }
        after_marker = false;
        let eq = space(name(w)?);
        if !is(eq, b'=') {
            return None;
        }
        let q = space(eq + 1);
        let quote = *b.get(q)?;
        if !(literal[q] && matches!(quote, b'"' | b'\'')) {
            return None;
        }
        let mut c = q + 1;
        loop {
            if c >= b.len() || is(c, b'<') {
                return None;
            }
            if is(c, quote) {
                break;
            }
            c += 1;
        }
        k = c + 1;
    }
}

/// What separates tokens: whitespace and the ASCII control characters (0.5.13). A
/// control character glued to a name hid it from the filter.
fn is_separator(c: u8) -> bool {
    c.is_ascii_whitespace() || c.is_ascii_control()
}

struct Tok<'a> {
    text: &'a str,
    start: usize,
}

/// Separator-delimited tokens with their byte positions. A double-quoted sequence
/// is one token, since a value can contain spaces, and so is the marker. With an
/// unbalanced quote the rest of the line becomes one token — conservative, and it
/// never panics.
fn tokens(line: &str) -> Vec<Tok<'_>> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && is_separator(b[i]) {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut in_quote = false;
        while i < b.len() {
            if let Some(n) = marker_at(line, i) {
                i += n;
                continue;
            }
            match b[i] {
                b'"' => in_quote = !in_quote,
                c if !in_quote && is_separator(c) => break,
                _ => {}
            }
            i += utf8_len(b[i]);
        }
        out.push(Tok {
            text: &line[start..i],
            start,
        });
    }
    out
}

/// Normalise a token to a statement name: without whatever is not part of a name
/// at either end — quotes, `;{}[],`, a diff or banner marker, a control character.
/// Junos statements are always lower case, so no case conversion happens here.
fn normalize(tok: &str) -> &str {
    tok.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .trim_matches('-')
}

/// The words of the line as Junos writes them: split where the line itself has
/// whitespace, with a double-quoted sequence — its quotes as written — one word, and
/// the rest of the line one word after an unbalanced quote. What an entity stands
/// for separates nothing, and the marker is one word.
fn words(doc: &Doc) -> Vec<Tok<'_>> {
    let (line, b) = (doc.text.as_str(), doc.text.as_bytes());
    let space = |k: usize| doc.literal[k] && b[k].is_ascii_whitespace();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && space(i) {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut in_quote = false;
        while i < b.len() && (in_quote || !space(i)) {
            if let Some(n) = marker_at(line, i) {
                i += n;
                continue;
            }
            if b[i] == b'"' && doc.literal[i] {
                in_quote = !in_quote;
            }
            i += 1;
        }
        // A word ends at whitespace, which is ASCII, so `i` is on a char boundary.
        out.push(Tok {
            text: &line[start..i],
            start,
        });
    }
    out
}

/// The words of the line split at every separator ([`is_separator`]), whether the
/// line has it written or it comes from a character reference (0.7.0), with quotes
/// and the marker as [`words`] reads them. A control character, or whitespace from
/// a character reference, then separates a name from its value as a space does.
fn separated_words(doc: &Doc) -> Vec<Tok<'_>> {
    let (line, b) = (doc.text.as_str(), doc.text.as_bytes());
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && is_separator(b[i]) {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut in_quote = false;
        while i < b.len() && (in_quote || !is_separator(b[i])) {
            if let Some(n) = marker_at(line, i) {
                i += n;
                continue;
            }
            if b[i] == b'"' && doc.literal[i] {
                in_quote = !in_quote;
            }
            i += 1;
        }
        // A word ends at a separator, which is ASCII, so `i` is on a char boundary.
        out.push(Tok {
            text: &line[start..i],
            start,
        });
    }
    out
}

/// A word read as a statement name the way Junos writes one: without its quotes,
/// then `;`, braces, brackets or a comma after it, then a diff marker or an opening
/// bracket in front — each as the line has it written; what an entity stands for
/// is part of the word.
fn statement_word<'a>(doc: &Doc, w: &Tok<'a>) -> &'a str {
    let b = w.text.as_bytes();
    let trims = |k: usize, set: &[u8]| doc.literal[w.start + k] && set.contains(&b[k]);
    let (mut a, mut e) = (0, b.len());
    while a < e && trims(a, b"\"'") {
        a += 1;
    }
    while e > a && trims(e - 1, b"\"'") {
        e -= 1;
    }
    while e > a && trims(e - 1, b";{}[],") {
        e -= 1;
    }
    while a < e && trims(a, b"[+-") {
        a += 1;
    }
    &w.text[a..e]
}

/// The words of the line read as statement names ([`statement_word`]).
fn statement_words<'a>(doc: &Doc, words: &[Tok<'a>]) -> Vec<&'a str> {
    words.iter().map(|w| statement_word(doc, w)).collect()
}

/// The words a community statement goes on with after a plain name: a BGP
/// community's, and an SNMP community's.
const COMMUNITY_CONTINUATIONS: &[&str] = &[
    "members",
    "invert-match",
    "authorization",
    "clients",
    "client-list-name",
    "view",
    "routing-instance",
    "logical-system",
];

/// Which words of the line stand in a community's name place (0.7.0): where the word
/// `community` begins a statement, the name, or each name of a `[ … ]` list, right
/// after it or after `community add`, `set`, `delete` or `=`, when the statement
/// ends right after it, or a plain name opens a block or goes on with one of
/// [`COMMUNITY_CONTINUATIONS`]. Such a word is a name the user chose, never a secret
/// statement; in doubt, a word is none.
fn community_name_places(doc: &Doc, words: &[Tok<'_>]) -> Vec<bool> {
    let text = doc.text.as_bytes();
    // Whether the byte at `k` is one of `set`, as the line has it written.
    let written = |k: usize, set: &[u8]| doc.literal[k] && set.contains(&text[k]);
    // The length of the word `w` without the statement ends in `ends` it closes with.
    let body = |w: &Tok<'_>, ends: &[u8]| {
        let mut e = w.text.len();
        while e > 0 && written(w.start + e - 1, ends) {
            e -= 1;
        }
        e
    };
    // A quote left open runs the word to the end of the line.
    let open_quote = |w: &Tok<'_>| {
        (w.start..w.start + w.text.len())
            .filter(|&k| written(k, b"\""))
            .count()
            % 2
            == 1
    };
    let mut out = vec![false; words.len()];
    // The name at word `at`, or the list of names that opens there: the statement
    // ends after it with one of `ends`, or a plain name goes on when `goes_on` says so.
    let mut mark = |at: usize, ends: &[u8], goes_on: bool| {
        let Some(w) = words.get(at) else {
            return;
        };
        if w.text.starts_with('[') {
            // The list closes at its first `]`, written, with no statement end and no
            // list in it; the word that holds the `]` ends after it with no more than
            // the statement's end.
            let open = w.start;
            let Some(close) = doc.text[open + 1..]
                .find([']', ';', '{', '}', '['])
                .map(|k| open + 1 + k)
                .filter(|&k| written(k, b"]"))
            else {
                return;
            };
            let Some(last) = words[at..]
                .iter()
                .position(|w| close < w.start + w.text.len())
                .map(|j| at + j)
            else {
                return;
            };
            let end = words[last].start + words[last].text.len();
            if !(close + 1..end).all(|k| written(k, b";}")) {
                return;
            }
            if end == close + 1 && words.get(last + 1).is_some_and(|n| body(n, b";}") > 0) {
                return;
            }
            for (j, w) in words.iter().enumerate().take(last + 1).skip(at) {
                out[j] = !open_quote(w);
            }
            return;
        }
        let len = body(w, ends);
        if w.text[..len].contains([';', '{', '}']) || open_quote(w) {
            return;
        }
        let next = words.get(at + 1);
        let ended = len < w.text.len() || next.is_none_or(|n| body(n, ends) == 0);
        let continued = goes_on
            && next.is_some_and(|n| COMMUNITY_CONTINUATIONS.contains(&&n.text[..body(n, b";{}")]));
        out[at] = ended || continued;
    };
    // Where a statement begins: the first word of the line, past a leading diff marker
    // and `inactive:` or `protect:`; a word after one that ends a statement or opens a
    // block; and a word after one that a community statement stands under in set
    // format.
    let mut first = usize::from(
        words
            .first()
            .is_some_and(|w| matches!(w.text, "+" | "-" | "!")),
    );
    if words
        .get(first)
        .is_some_and(|w| matches!(w.text, "inactive:" | "protect:"))
    {
        first += 1;
    }
    let begins_statement = |i: usize| {
        i == first
            || i.checked_sub(1).is_some_and(|p| {
                let w = &words[p];
                written(w.start + w.text.len() - 1, b";{}")
                    || matches!(w.text, "policy-options" | "snmp" | "from" | "then")
            })
    };
    for (i, w) in words.iter().enumerate() {
        if w.text != "community" || !begins_statement(i) {
            continue;
        }
        mark(i + 1, b";{}", true);
        if words
            .get(i + 1)
            .is_some_and(|op| matches!(op.text, "add" | "set" | "delete" | "="))
        {
            mark(i + 2, b";}", false);
        }
    }
    out
}

/// What to replace with [`REDACTED`] when the value starts at `start` and runs to
/// the end of the line: the value, but not the trailing punctuation (`;`, `}`,
/// `]`) or the Junos annotation (`## ...` or `/* ... */`) after it, which are the
/// structure an operator reads the diff by. `None` when there is no value.
///
/// A value that is, or begins with, the marker is a value like any other (0.5.13):
/// it used to be taken for one already redacted and left whole, so `secret
/// [marker]hunter2` went out. The marker replacing itself changes nothing, so the
/// filter's own output still passes unchanged.
fn splice_range(line: &str, start: usize) -> Option<std::ops::Range<usize>> {
    // The annotation is a word of its own, as Junos writes it: `## ...` or `/* ...`
    // where a word begins (0.5.13). One glued to the value, or inside a quoted one,
    // is part of the value.
    let notes = annotations(&tokens(line));
    value_range(line, start, next_annotation(&notes, start, line.len()))
}

/// Where the Junos annotations on the line begin: the tokens that begin with `##`
/// or `/*`.
fn annotations(toks: &[Tok<'_>]) -> Vec<usize> {
    toks.iter()
        .filter(|t| t.text.starts_with("##") || t.text.starts_with("/*"))
        .map(|t| t.start)
        .collect()
}

/// The first annotation at or after `start`, or `end`.
fn next_annotation(notes: &[usize], start: usize, end: usize) -> usize {
    notes
        .get(notes.partition_point(|&n| n < start))
        .copied()
        .unwrap_or(end)
}

/// Where the value that begins at `start` ends, when closing tags stand between the
/// statement and `cut`: at the first of them, otherwise at `cut` (0.7.0). A
/// statement written on the line of the tag that closes the element around it,
/// `secret "abc";</configuration-text>`, used to take the tag with it, and what
/// went out was no longer XML.
///
/// The tags are structure only where the statement has ended before them: after a
/// `;` or a `}`, as the line has it written, and with every quote before them
/// closed. A value that runs up to the tag, `secret abc</x>` or
/// `secret "abc"</x>`, may hold the tag's text itself, and is redacted to `cut` as
/// before.
fn before_closing_tags(
    line: &str,
    literal: &[bool],
    tags: &[Tag],
    start: usize,
    cut: usize,
) -> usize {
    let b = line.as_bytes();
    // `end` without the whitespace the line has written before it.
    let without_space = |mut end: usize| {
        while end > start && literal[end - 1] && matches!(b[end - 1], b' ' | b'\t') {
            end -= 1;
        }
        end
    };
    let mut first = None;
    let mut end = without_space(cut);
    // The tags are in order, so those that end by `cut` are found by a search: a walk
    // past every tag after the cut, for each statement, would take time that grows with
    // the square of the line (0.8.0).
    let by_cut = tags.partition_point(|g| g.end <= cut);
    for g in tags[..by_cut].iter().rev() {
        if g.kind != TagKind::End || g.end != end || g.start <= start {
            break;
        }
        first = Some(g.start);
        end = without_space(g.start);
    }
    let Some(first) = first else {
        return cut;
    };
    let written = |k: usize, c: u8| literal[k] && b[k] == c;
    let quotes = (start..end).filter(|&k| written(k, b'"')).count();
    let ended = end > start && (written(end - 1, b';') || written(end - 1, b'}'));
    if ended && quotes % 2 == 0 { first } else { cut }
}

/// The value from `start` to `cut`, without trailing whitespace and the statement's
/// own closing punctuation. `None` when there is no value.
fn value_range(line: &str, start: usize, cut: usize) -> Option<std::ops::Range<usize>> {
    let value = line[start..cut].trim_end();
    // A `{` at the end opens a block: it is the structure, not the value (0.5.13).
    let stripped = value.trim_end_matches([';', '{', '}', ']', ')']);
    let mut punct = &value[stripped.len()..];
    // A closing bracket that balances an opening one INSIDE the value belongs to the
    // value, not to the statement. A list secret, `[ "$9$a" "$9$b" ];`, ends in a `]`
    // that closes the list and a `;` that ends the statement; keeping the `]` as
    // punctuation gave `[REDACTED]];`. Only as many closers are handed back to the
    // value as it has unmatched openers, so the statement's own punctuation stays.
    for (open, close) in [('[', ']'), ('(', ')'), ('{', '}')] {
        let unmatched = stripped
            .matches(open)
            .count()
            .saturating_sub(stripped.matches(close).count());
        for _ in 0..unmatched {
            match punct.strip_prefix(close) {
                Some(rest) => punct = rest,
                None => break,
            }
        }
    }
    let len = value[..value.len() - punct.len()].trim_end().len();
    (len > 0).then_some(start..start + len)
}

/// Where a line stands with the PEM blocks before it (0.7.0; a `bool` before, which
/// could not tell a certificate from a key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pem {
    /// In no block.
    Outside,
    /// In a block whose body is redacted: a private key, and every block that is
    /// not known to be public.
    Secret,
    /// In a certificate, which is public: its body is left as it is.
    Public,
}

/// The PEM labels whose blocks are public (0.7.0): a certificate is made to be
/// shown. Nothing else is here. A private key is the secret; a public key on its
/// own cannot be told from an SSH key in PEM form, and SSH public keys are
/// redacted; a label this list does not know is redacted like a key.
const PUBLIC_PEM_LABELS: &[&str] = &["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];

/// PEM blocks — private keys, certificates and the rest. Returns what to redact
/// when the line touches PEM at all (it continues a block, or begins one), and
/// `None` otherwise. The other rules read the line either way.
///
/// **The private key is the secret, and a certificate is not** (0.7.0). The body
/// of a block is redacted unless its label says it is a certificate
/// ([`PUBLIC_PEM_LABELS`]); every body was redacted before, and the certificate a
/// change was about went out as a marker.
///
/// The line is walked marker by marker. Inside a block, everything up to an END
/// marker is body; outside one, text is kept up to the next BEGIN marker. Any number
/// of blocks can therefore end and begin on one line — a chain whose newlines were
/// lost, say — and the state carried to the next line is the state at the end of
/// this one. That is what the earlier per-case handling could not do: seeing an END
/// while inside a block, it returned, and a block beginning later on the same line
/// was never noticed, so its body on the following lines went out as it was.
///
/// Markers stay, and so does a plain label. Body text goes wherever on the line it
/// sits. A BEGIN marker without its closing hyphens fails closed: what follows it
/// is taken as the body of a secret block unless it is a plain label, and the
/// block is a secret one whatever the label says.
fn redact_pem(line: &str, in_pem: &mut Pem) -> Option<Vec<std::ops::Range<usize>>> {
    const BEGIN: &str = "-----BEGIN";
    const END: &str = "-----END";
    const DASHES: &str = "-----";

    if *in_pem == Pem::Outside && !line.contains(BEGIN) {
        return None;
    }
    let mut ranges = Vec::new();
    let mut pos = 0;
    loop {
        let rest = &line[pos..];
        if *in_pem != Pem::Outside {
            // Inside a block: everything up to the END marker is body.
            let secret = *in_pem == Pem::Secret;
            let Some(es) = rest.find(END) else {
                if secret {
                    push_pem_body(&mut ranges, line, pos, line.len());
                }
                return Some(ranges);
            };
            if secret {
                push_pem_body(&mut ranges, line, pos, pos + es);
            }
            // The END marker runs to its closing hyphens, or to the end of the line.
            let close = rest[es + END.len()..]
                .find(DASHES)
                .map_or(rest.len(), |i| es + END.len() + i + DASHES.len());
            pos += close;
            *in_pem = Pem::Outside;
        } else {
            // Outside a block: text is kept up to the next BEGIN marker.
            let Some(bs) = rest.find(BEGIN) else {
                return Some(ranges);
            };
            let after = bs + BEGIN.len();
            match rest[after..].find(DASHES).map(|i| after + i) {
                // A well-formed marker: its closing hyphens are its own, not the
                // start of an END marker. Its label says what the block is.
                Some(c) if !rest[c..].starts_with(END) => {
                    *in_pem = if PUBLIC_PEM_LABELS.contains(&rest[after..c].trim()) {
                        Pem::Public
                    } else {
                        Pem::Secret
                    };
                    pos += c + DASHES.len();
                }
                // No closing hyphens before an END marker or the end of the line. A
                // plain label is kept; anything else may be body, and goes.
                c => {
                    let stop = c.unwrap_or(rest.len());
                    if !rest[after..stop].chars().all(is_pem_label_char) {
                        ranges.push(pos + after..pos + stop);
                    }
                    pos += stop;
                    *in_pem = Pem::Secret;
                }
            }
        }
    }
}

/// A stretch of PEM body, `start..end` of the line. Indentation, a diff marker or a
/// quote in front of it is kept; the rest is key material and is redacted.
fn push_pem_body(ranges: &mut Vec<std::ops::Range<usize>>, line: &str, start: usize, end: usize) {
    let body = &line[start..end];
    let text = body.trim_start_matches(is_pem_markup);
    if !text.is_empty() {
        ranges.push(end - text.len()..end);
    }
}

/// What may stand in front of PEM body on a line and is not body: indentation, a
/// diff marker, a quote. Base64 never contains any of these.
fn is_pem_markup(c: char) -> bool {
    c.is_whitespace() || matches!(c, '+' | '-' | '!' | '"')
}

/// What a plain PEM label is made of: `RSA PRIVATE KEY`, `CERTIFICATE`.
fn is_pem_label_char(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_whitespace() || c == '"'
}

/// The marker that begins a public key block in RFC 4716 form, as RFC 4716 writes it (0.8.0).
const RFC4716_BEGIN: &str = "---- BEGIN SSH2 PUBLIC KEY ----";

/// The marker that ends a public key block in RFC 4716 form, as RFC 4716 writes it (0.8.0).
const RFC4716_END: &str = "---- END SSH2 PUBLIC KEY ----";

/// A public key block in RFC 4716 form (0.8.0): a line that holds [`RFC4716_BEGIN`], header
/// lines and base64 lines, and a line that holds [`RFC4716_END`]. Every line between the two
/// marker lines is hidden as a line inside a secret PEM block is ([`push_pem_body`]), and to
/// the end of the text when no END line comes; the marker lines stay. It is hidden after the
/// rules and the state have read the line, so it adds to what they hide and changes nothing
/// they read.
#[derive(Default)]
struct Rfc4716Block {
    /// Whether the line begins inside such a block.
    open: bool,
}

impl Rfc4716Block {
    /// Hide in `doc`, a line as the rules and the other additions let it out, the whole line
    /// but the indentation, diff marker or quote in front of it, when the line begins inside
    /// a block and holds no END marker. The markers are read in `text`, the line as it came
    /// with its entities decoded, so a rule that takes a marker with a value neither ends nor
    /// hides the block; a block opened on the line goes on to the next.
    fn hide(&mut self, doc: &mut Doc, text: &str) {
        let inside = self.open;
        let mut marker = false;
        let mut pos = 0;
        loop {
            let find = if self.open {
                RFC4716_END
            } else {
                RFC4716_BEGIN
            };
            let Some(at) = text[pos..].find(find) else {
                break;
            };
            pos += at + find.len();
            self.open = !self.open;
            marker = true;
        }
        if inside && !marker {
            let mut ranges = Vec::new();
            push_pem_body(&mut ranges, &doc.text, 0, doc.text.len());
            doc.replace(&ranges);
        }
    }
}

/// The Junos hash and obfuscation literals (`$9$...`, `$8$...`, `$6$...`, `$5$...`,
/// `$1$...`, `$0$...`, `$2a$...`, `$sha1$...`): the value after `$<tag>$` is
/// redacted, and the tag stays, so an operator can see WHICH form it is. A tag is
/// one to four letters or digits (0.5.13; one to three before, which missed
/// `$sha1$`).
///
/// The `$junos-...` variables used in dynamic profiles are not matched: they have no
/// short alphanumeric tag terminated by `$`.
fn dollar_ranges(s: &str) -> Vec<std::ops::Range<usize>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if let Some(n) = marker_at(s, i) {
            i += n;
            continue;
        }
        if b[i] == b'$' {
            let mut j = i + 1;
            let mut tag_len = 0usize;
            while j < b.len() && tag_len <= 4 && b[j].is_ascii_alphanumeric() {
                j += 1;
                tag_len += 1;
            }
            if (1..=4).contains(&tag_len) && j < b.len() && b[j] == b'$' {
                let mut k = j + 1;
                while k < b.len() {
                    // The marker is one unit of the value, so the filter's own
                    // `$9$` and marker read as one value on a second pass, and are
                    // replaced by the same (0.5.13).
                    if let Some(n) = marker_at(s, k) {
                        k += n;
                        continue;
                    }
                    if matches!(
                        b[k],
                        b' ' | b'\t'
                            | b'"'
                            | b'\''
                            | b';'
                            | b'<'
                            | b'>'
                            | b'\r'
                            | b'}'
                            // Junos writes sets as `[ "$9$a" "$9$b" ]`, and a value
                            // can be followed directly by `]` or `,`. Without these
                            // the closing bracket was swallowed into the secret and
                            // replaced, so the list lost its structure.
                            | b']'
                            | b','
                    ) {
                        break;
                    }
                    k += utf8_len(b[k]);
                }
                if k > j + 1 {
                    out.push(j + 1..k);
                    i = k;
                    continue;
                }
            }
        }
        i += utf8_len(b[i]);
    }
    out
}

/// SSH key blobs — base64 beginning with a known key-type prefix.
fn ssh_blob_ranges(s: &str) -> Vec<std::ops::Range<usize>> {
    let b = s.as_bytes();
    let mut starts: Vec<usize> = SSH_BLOB_PREFIXES
        .iter()
        .flat_map(|p| s.match_indices(p).map(|(i, _)| i))
        .collect();
    starts.sort_unstable();
    let mut out = Vec::new();
    let mut from = 0;
    for pos in starts {
        if pos < from {
            continue;
        }
        let mut end = pos;
        while end < b.len() && is_base64(b[end]) {
            end += 1;
        }
        out.push(pos..end);
        from = end;
    }
    out
}

/// The password in a URL's user information — `scp://user:password@host/path`, an
/// archive site, say (0.5.13). The user, the host and the rest stay.
fn url_password_ranges(s: &str) -> Vec<std::ops::Range<usize>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = s[from..].find("://") {
        let auth = from + p + 3;
        // The authority runs to the path, a separator, or what cannot be in it.
        let mut end = auth;
        while end < b.len() {
            if let Some(n) = marker_at(s, end) {
                end += n;
                continue;
            }
            if is_separator(b[end])
                || matches!(
                    b[end],
                    b'/' | b'"' | b'\'' | b';' | b'<' | b'>' | b'{' | b'}' | b',' | b'?' | b'#'
                )
            {
                break;
            }
            end += utf8_len(b[end]);
        }
        if let Some(at) = s[auth..end].rfind('@')
            && let Some(colon) = s[auth..auth + at].find(':')
            && colon + 1 < at
        {
            out.push(auth + colon + 1..auth + at);
        }
        from = end.max(auth);
    }
    out
}

/// Hide in `doc`, a line as the rules, the overlay and the `\"` rule let it out, the
/// password in a URL that holds a `;`, a `,` or a `'`, which [`url_password_ranges`] stops
/// at (0.8.0). From every `://` on the line, also one in what was read from an earlier one,
/// the line is read as that rule reads it, but on past those three characters, up to the
/// first `@`. When one of them and a `:` stand in what was read, the part from after the
/// first `:` to the `@` is hidden, and what stands before and after it stays. A reading
/// ends at the `/` of the next `://` at the latest, so no part of the line is read twice.
/// It only adds to what the rules hide, and a URL without one of those three characters
/// between its `://` and its `@` is left as the rules let it out.
fn hide_url_password(doc: &mut Doc) {
    if !doc.text.contains("://") {
        return;
    }
    let (s, b) = (doc.text.as_str(), doc.text.as_bytes());
    let mut ranges = Vec::new();
    for (p, _) in s.match_indices("://") {
        let auth = p + 3;
        // The first `:`, and whether a `;`, a `,` or a `'` was read, up to the first `@`.
        let (mut end, mut colon, mut held) = (auth, None, false);
        while end < b.len() {
            if let Some(n) = marker_at(s, end) {
                end += n;
                continue;
            }
            if b[end] == b'@'
                || is_separator(b[end])
                || matches!(
                    b[end],
                    b'/' | b'"' | b'<' | b'>' | b'{' | b'}' | b'?' | b'#'
                )
            {
                break;
            }
            if b[end] == b':' && colon.is_none() {
                colon = Some(end);
            }
            held |= matches!(b[end], b';' | b',' | b'\'');
            end += utf8_len(b[end]);
        }
        if held
            && b.get(end) == Some(&b'@')
            && let Some(colon) = colon
            && colon + 1 < end
        {
            ranges.push(colon + 1..end);
        }
    }
    doc.replace(&merged(ranges));
}

/// Hide in `doc`, a line as the rules and the other additions let it out, the `parts` of
/// the line, in bytes of the line as written, in order and apart (0.8.0): every character
/// the line has from a byte of them, an entity that reaches into one included, and a
/// marker that stands between two such characters with it. It only adds to what the rules
/// and the other additions hide, and is applied after them.
fn hide_parts(doc: &mut Doc, view: &View<'_>, parts: &[std::ops::Range<usize>]) {
    if parts.is_empty() {
        return;
    }
    // For each byte of the view's text: where the character or entity it came from ends
    // in the line.
    let n = view.text.len();
    let mut end = vec![view.raw.len(); n];
    for v in (0..n).rev() {
        end[v] = if view.map[v + 1] != view.map[v] || v + 1 == n {
            view.map[v + 1]
        } else {
            end[v + 1]
        };
    }
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    // The first part that does not end before the character read, and whether the last
    // character read was hidden, with only markers after it.
    let (mut p, mut joined) = (0, false);
    for (i, from) in doc.from.iter().enumerate() {
        let Some(v) = *from else {
            continue;
        };
        let (start, stop) = (view.map[v], end[v]);
        while p < parts.len() && parts[p].end <= start {
            p += 1;
        }
        if p < parts.len() && parts[p].start < stop {
            match ranges.last_mut() {
                Some(last) if joined => last.end = i + 1,
                _ => ranges.push(i..i + 1),
            }
            joined = true;
        } else {
            joined = false;
        }
    }
    doc.replace(&ranges);
}

/// Where the first closing tag of the element `tag` (a local name) begins.
fn closing_tag(line: &str, tag: &str) -> Option<usize> {
    closing_tags(line)
        .into_iter()
        .find(|&(_, n)| n == tag)
        .map(|(i, _)| i)
}

/// The closing tags on the line: where each `</` begins, and the local name of the
/// element it closes, with any namespace prefix removed — `</nc:authentication-key>`
/// names `authentication-key`. The name is what stands between the `</` and the
/// next `>`, without the whitespace around it; a `</` with no `>` after it, or only
/// whitespace before it, closes nothing. The line is read once for all of them
/// (0.8.0): each `</` read on its own to the next `>` made the time grow with the
/// square of the line.
fn closing_tags(line: &str) -> Vec<(usize, &str)> {
    if !line.contains("</") {
        return Vec::new();
    }
    let b = line.as_bytes();
    let mut next_gt = vec![None; b.len() + 1];
    for k in (0..b.len()).rev() {
        next_gt[k] = if b[k] == b'>' {
            Some(k)
        } else {
            next_gt[k + 1]
        };
    }
    let names = LooseNames::of(line);
    line.match_indices("</")
        .filter_map(|(i, _)| Some((i, names.trimmed(i + 2, next_gt[i + 2]?)?)))
        .collect()
}

/// Where the words of a line begin and end, and where its `:` stand, found once for
/// the line (0.8.0), so that the name after each `<` is read in constant time.
/// Reading each `<` on its own, to the next `>`, made the time grow with the square
/// of the line.
struct LooseNames<'a> {
    line: &'a str,
    /// For each offset a char begins at, and the end: where the next char that is
    /// not whitespace begins, or the end of the line.
    next_text: Vec<usize>,
    /// For each offset a char begins at, and the end: where the next whitespace
    /// begins, or the end of the line.
    next_space: Vec<usize>,
    /// For each offset a char begins at, and the end: where the last char before it
    /// that is not whitespace ends, or 0.
    text_end: Vec<usize>,
    /// For each offset: one past the last `:` before it, or 0.
    after_colon: Vec<usize>,
}

impl<'a> LooseNames<'a> {
    fn of(line: &'a str) -> LooseNames<'a> {
        let n = line.len();
        let (mut next_text, mut next_space) = (vec![n; n + 1], vec![n; n + 1]);
        for (k, c) in line.char_indices().rev() {
            let after = k + c.len_utf8();
            let space = c.is_whitespace();
            next_text[k] = if space { next_text[after] } else { k };
            next_space[k] = if space { k } else { next_space[after] };
        }
        let (mut text_end, mut end) = (vec![0; n + 1], 0);
        for (k, c) in line.char_indices() {
            text_end[k] = end;
            if !c.is_whitespace() {
                end = k + c.len_utf8();
            }
        }
        text_end[n] = end;
        let mut after_colon = vec![0; n + 1];
        for (k, &c) in line.as_bytes().iter().enumerate() {
            after_colon[k + 1] = if c == b':' { k + 1 } else { after_colon[k] };
        }
        LooseNames {
            line,
            next_text,
            next_space,
            text_end,
            after_colon,
        }
    }

    /// The first word of `line[from..to]`, as `split_whitespace` gives it, from past
    /// its last `:`: `nc:secret a="b"` names `secret`. `None` when there is no word.
    fn first_word(&self, from: usize, to: usize) -> Option<&'a str> {
        let start = self.next_text[from];
        if start >= to {
            return None;
        }
        let end = self.next_space[start].min(to);
        Some(&self.line[self.after_colon[end].max(start)..end])
    }

    /// `line[from..to]` without the whitespace around it, as `trim` gives it, from
    /// past its last `:`. `None` when only whitespace is there.
    fn trimmed(&self, from: usize, to: usize) -> Option<&'a str> {
        let (start, end) = (self.next_text[from], self.text_end[to]);
        if start >= end {
            return None;
        }
        Some(&self.line[self.after_colon[end].max(start)..end])
    }
}

/// The local names of the secret elements this line opens and does not close,
/// from `from` on.
///
/// `<authentication-key>` on its own line means the value is on the next ones, with
/// no statement name to recognise it by. The local names are returned so the
/// closing tags can be matched, prefix or not. A tag is read as XML writes it, and
/// the last `<` on the line also as loosely as before. With `misread`, it gets the
/// start tags of secret elements taken for self-closing that XML reads as start tags
/// ([`Misread`], 0.8.0).
fn unclosed_secret_openers(
    line: &str,
    literal: &[bool],
    from: usize,
    el: &Elements<'_>,
    misread: Option<&mut Vec<Misread>>,
) -> Vec<String> {
    let mut out = secret_openers(line, literal, el, misread);
    for literal in [None, Some(literal)] {
        out.extend(last_tag_opener(line, literal, el));
        out.extend(first_loose_opener(line, literal, el));
    }
    out.into_iter()
        .filter(|&(at, _)| at >= from)
        .map(|(_, name)| name)
        .collect()
}

/// The first `<` on the line read loosely, as the element rule reads it, that names
/// a secret element and has no `</` after it: the element rule takes the rest of
/// the line as its value. With `literal`, only a `<` and `>` the line has as
/// written count.
fn first_loose_opener(
    line: &str,
    literal: Option<&[bool]>,
    el: &Elements<'_>,
) -> Option<(usize, String)> {
    if !line.contains('<') {
        return None;
    }
    let b = line.as_bytes();
    let is = |k: usize, c: u8| b[k] == c && literal.is_none_or(|l| l[k]);
    let (mut next_gt, mut close_after) = (vec![None; b.len() + 1], vec![false; b.len() + 1]);
    for k in (0..b.len()).rev() {
        next_gt[k] = if is(k, b'>') { Some(k) } else { next_gt[k + 1] };
        close_after[k] = close_after[k + 1] || (is(k, b'<') && b.get(k + 1) == Some(&b'/'));
    }
    let names = LooseNames::of(line);
    (0..b.len()).find_map(|i| {
        if !is(i, b'<') || matches!(b.get(i + 1), None | Some(b'/' | b'?')) {
            return None;
        }
        let gt = next_gt[i]?;
        let raw = &line[i + 1..gt];
        let local = names.first_word(i + 1, gt)?;
        (!raw.ends_with('/') && el.secret(local, i) && !close_after[gt])
            .then(|| (i, local.to_string()))
    })
}

/// The start tags of secret elements, their names XML names, with no closing tag
/// of their own after them on the line. A start tag the line ends inside, its
/// attributes going on on the next line, is one too: its value is there. With
/// `misread`, it gets those taken for self-closing here that XML reads as start
/// tags ([`Misread`], 0.8.0).
fn secret_openers(
    line: &str,
    literal: &[bool],
    el: &Elements<'_>,
    mut misread: Option<&mut Vec<Misread>>,
) -> Vec<(usize, String)> {
    let b = line.as_bytes();
    // The next `>` at or after each byte, and where each element is last closed.
    let mut next_gt = vec![b.len(); b.len() + 1];
    for k in (0..b.len()).rev() {
        next_gt[k] = if b[k] == b'>' { k } else { next_gt[k + 1] };
    }
    // Only the name of a secret statement is looked up, so a longer name is left out,
    // and sorting compares no long names (0.8.0).
    let mut last_close: Vec<(&str, usize)> = closing_tags(line)
        .into_iter()
        .filter(|&(_, n)| n.len() <= LONGEST_NAME)
        .map(|(i, n)| (n, i))
        .collect();
    last_close.sort_unstable();
    let closed_after = |name: &str, at: usize| {
        let i = last_close.partition_point(|&(n, _)| n <= name);
        i.checked_sub(1)
            .is_some_and(|i| last_close[i].0 == name && last_close[i].1 > at)
    };
    let mut out = Vec::new();
    for (open, _) in line.match_indices('<') {
        let rest = &line[open + 1..];
        let name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-')))
            .unwrap_or(rest.len());
        let name = &rest[..name_len];
        let after = rest[name_len..].chars().next();
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | ':'))
            || !after.is_none_or(|c| c.is_whitespace() || matches!(c, '>' | '/'))
        {
            continue;
        }
        let local = name.rsplit(':').next().unwrap_or(name);
        if !el.secret(local, open) {
            continue;
        }
        let gt = next_gt[open];
        // Self-closing: no value follows. Closed again on this same line: there is
        // nothing to carry.
        if gt < b.len() && (line[..gt].ends_with('/') || closed_after(local, gt)) {
            // The first `>` is that of a `/>` inside a quoted attribute value when XML
            // reads a start tag here (0.8.0).
            if let Some(misread) = misread.as_deref_mut()
                && line[..gt].ends_with('/')
                && let Some(tag) = tag_at(line, literal, open)
                && tag.kind == TagKind::Start
            {
                misread.push(Misread {
                    at: open,
                    end: tag.end,
                    name: local.to_string(),
                });
            }
            continue;
        }
        out.push((open, local.to_string()));
    }
    out
}

/// The last `<` on the line, read loosely: its name is what follows it up to
/// whitespace, when that names a secret element and nothing closes after it. With
/// `literal`, the tag ends at a `>` the line has as written.
fn last_tag_opener(
    line: &str,
    literal: Option<&[bool]>,
    el: &Elements<'_>,
) -> Option<(usize, String)> {
    let open = line.rfind('<')?;
    if line[open..].starts_with("</") {
        return None;
    }
    let gt =
        (open..line.len()).find(|&k| line.as_bytes()[k] == b'>' && literal.is_none_or(|l| l[k]))?;
    let raw = &line[open + 1..gt];
    if raw.ends_with('/') {
        return None;
    }
    let name = raw.split_whitespace().next()?;
    let local = name.rsplit(':').next().unwrap_or(name);
    if !el.secret(local, open) || line[gt..].contains("</") {
        return None;
    }
    Some((open, local.to_string()))
}

/// Where a line stands (0.5.13): the XML elements open where it begins, and the
/// text-format blocks — or the `[edit …]` banner of a diff — it is inside. Read on
/// the lines as they go out, so the filter's own output stands where the line did.
#[derive(Clone, Default)]
struct Path {
    xml: Vec<String>,
    /// How many times each name stands in `xml`, so that an end tag that names no open
    /// element is known as one without a search through them all (0.8.0).
    xml_names: std::collections::HashMap<String, usize>,
    /// The words of the text-format blocks the line is inside, outermost first, in
    /// one list, so the last of them are read without collecting every block for
    /// every line (0.8.0).
    text: Vec<String>,
    /// Where the words of each of those blocks begin in `text`.
    blocks: Vec<usize>,
}

/// The longest name of a statement that carries a secret.
const LONGEST_NAME: usize = {
    let (mut longest, mut i) = (0, 0);
    while i < SECRETS.len() {
        if SECRETS[i].name.len() > longest {
            longest = SECRETS[i].name.len();
        }
        i += 1;
    }
    longest
};

/// The most words a statement's context ([`Secret::after`]) has: as many of the
/// words before a statement as the rules read.
const LONGEST_CONTEXT: usize = {
    let (mut longest, mut i) = (0, 0);
    while i < SECRETS.len() {
        let mut j = 0;
        while j < SECRETS[i].after.len() {
            if SECRETS[i].after[j].len() > longest {
                longest = SECRETS[i].after[j].len();
            }
            j += 1;
        }
        i += 1;
    }
    longest
};

impl Path {
    /// The last words of the blocks the line is inside, outermost first: as many as
    /// a statement's context has ([`LONGEST_CONTEXT`]), which is all the rules read
    /// of them (0.8.0).
    fn words(&self) -> Vec<&str> {
        self.text[self.text.len().saturating_sub(LONGEST_CONTEXT)..]
            .iter()
            .map(String::as_str)
            .collect()
    }

    /// Step past `doc`, a line as it goes out. Whether the elements open stay within
    /// [`MAX_OPEN_ELEMENTS`] at every tag on it (0.8.0); when they do not, the path is
    /// left part-way and is not to be read again.
    fn advance(&mut self, doc: &Doc) -> bool {
        for g in tags(&doc.text, &doc.literal) {
            step(&mut self.xml, &mut self.xml_names, &doc.text, &g);
            if self.xml.len() > MAX_OPEN_ELEMENTS {
                return false;
            }
        }
        let trimmed = doc.text.trim();
        if let Some(banner) = trimmed
            .strip_prefix("[edit")
            .and_then(|b| b.strip_suffix(']'))
        {
            self.text = banner.split_whitespace().map(String::from).collect();
            self.blocks = vec![0];
            return true;
        }
        let words = words(doc);
        let mut header = Vec::new();
        for (w, name) in words.iter().zip(statement_words(doc, &words)) {
            if !name.is_empty() && name != "!" {
                header.push(name.to_string());
            }
            if w.text.ends_with('{') {
                self.blocks.push(self.text.len());
                self.text.append(&mut header);
            } else if w.text.ends_with('}') || w.text.ends_with("};") {
                if let Some(start) = self.blocks.pop() {
                    self.text.truncate(start);
                }
                header.clear();
            } else if w.text.ends_with(';') {
                header.clear();
            }
        }
        true
    }
}

/// The local name of the element the tag `g` of `line` names, in lowercase.
fn tag_name(line: &str, g: &Tag) -> String {
    let name = &line[g.name.clone()];
    name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase()
}

/// `stack`, the elements open, past the tag `g` of `line`. `names` counts the names in
/// `stack`: an end tag that names none of them changes nothing, and is passed without a
/// search through the whole stack (0.8.0).
fn step(
    stack: &mut Vec<String>,
    names: &mut std::collections::HashMap<String, usize>,
    line: &str,
    g: &Tag,
) {
    let local = tag_name(line, g);
    match g.kind {
        TagKind::Start => {
            count(names, &local);
            stack.push(local);
        }
        TagKind::End => {
            // The innermost element is what a search would find first.
            if stack.last() == Some(&local) {
                stack.pop();
                uncount(names, &local);
            } else if counted(names, &local)
                && let Some(i) = stack.iter().rposition(|n| *n == local)
            {
                for n in stack.drain(i..) {
                    uncount(names, &n);
                }
            }
        }
        TagKind::Empty => {}
    }
}

/// One more of `name` in `names`, which counts the names in a list. The name is copied
/// only the first time it is counted.
fn count(names: &mut std::collections::HashMap<String, usize>, name: &str) {
    match names.get_mut(name) {
        Some(n) => *n += 1,
        None => {
            names.insert(name.to_string(), 1);
        }
    }
}

/// One less of `name` in `names`, which counts the names in a list. A name counted no
/// more stays, at zero, so that it is not copied again when it comes back.
fn uncount(names: &mut std::collections::HashMap<String, usize>, name: &str) {
    if let Some(n) = names.get_mut(name) {
        *n = n.saturating_sub(1);
    }
}

/// Whether `names`, which counts the names in a list, counts `name` at least once.
fn counted(names: &std::collections::HashMap<String, usize>, name: &str) -> bool {
    names.get(name).is_some_and(|&n| n > 0)
}

/// What the element rules know of a line: the element each position of it is in,
/// from the elements open where it begins and the tags on it as XML writes them.
/// The elements open where it begins are read where the path keeps them, and not
/// copied for each line (0.8.0): a copy made the time grow with the depth times the
/// lines.
struct Elements<'a> {
    redactor: &'a Redactor,
    /// The elements open where the line begins, outermost first.
    open: &'a [String],
    /// The local names of the start tags on the line, in order.
    names: Vec<String>,
    starts: Vec<usize>,
    /// For each tag, and after the last: the element it stands in.
    parents: Vec<Option<Parent>>,
}

/// Where the name of an element a tag stands in is kept: among the elements open
/// where the line begins, or among the start tags on the line.
#[derive(Clone, Copy)]
enum Parent {
    Open(usize),
    Line(usize),
}

impl<'a> Elements<'a> {
    fn new(redactor: &'a Redactor, path: &'a Path, line: &str, literal: &[bool]) -> Elements<'a> {
        let open = path.xml.as_slice();
        // The stack of open elements is the first `kept` of `open`, and above them
        // the start tags of the line in `above`, as indices into `names`.
        let (mut kept, mut above, mut names) = (open.len(), Vec::<usize>::new(), Vec::new());
        // How many times each name stands in `above`, and in `open` past `kept`. With the
        // path's count of `open`, an end tag that names no element open is passed without
        // a search through them all (0.8.0). They are counted from the first end tag that
        // closes neither the innermost element on the line nor, with none open on it, the
        // innermost open where it begins, and kept up to date after it.
        let mut above_names: Option<std::collections::HashMap<String, usize>> = None;
        let mut dropped_names: Option<std::collections::HashMap<&str, usize>> = None;
        let top = |kept: usize, above: &[usize]| match above.last() {
            Some(&k) => Some(Parent::Line(k)),
            None => kept.checked_sub(1).map(Parent::Open),
        };
        let (mut starts, mut parents) = (Vec::new(), Vec::new());
        for g in tags(line, literal) {
            starts.push(g.start);
            parents.push(top(kept, &above));
            let local = tag_name(line, &g);
            match g.kind {
                TagKind::Start => {
                    if let Some(above_names) = &mut above_names {
                        count(above_names, &local);
                    }
                    above.push(names.len());
                    names.push(local);
                }
                // The innermost element is what a search would find first.
                TagKind::End if above.last().is_some_and(|&k| names[k] == local) => {
                    above.pop();
                    if let Some(above_names) = &mut above_names {
                        uncount(above_names, &local);
                    }
                }
                TagKind::End
                    if above.is_empty()
                        && kept.checked_sub(1).is_some_and(|i| open[i] == local) =>
                {
                    kept -= 1;
                    if let Some(dropped_names) = &mut dropped_names {
                        *dropped_names.entry(open[kept].as_str()).or_default() += 1;
                    }
                }
                TagKind::End => {
                    let above_names = above_names.get_or_insert_with(|| {
                        let mut counts = std::collections::HashMap::new();
                        for &k in &above {
                            count(&mut counts, &names[k]);
                        }
                        counts
                    });
                    let dropped_names = dropped_names.get_or_insert_with(|| {
                        let mut counts = std::collections::HashMap::new();
                        for n in &open[kept..] {
                            *counts.entry(n.as_str()).or_default() += 1;
                        }
                        counts
                    });
                    if counted(above_names, &local)
                        && let Some(i) = above.iter().rposition(|&k| names[k] == local)
                    {
                        for &k in &above[i..] {
                            uncount(above_names, &names[k]);
                        }
                        above.truncate(i);
                    } else if path.xml_names.get(&local).copied().unwrap_or(0)
                        > dropped_names.get(local.as_str()).copied().unwrap_or(0)
                        && let Some(i) = open[..kept].iter().rposition(|n| *n == local)
                    {
                        for n in &open[i..kept] {
                            *dropped_names.entry(n.as_str()).or_default() += 1;
                        }
                        kept = i;
                        for &k in &above {
                            uncount(above_names, &names[k]);
                        }
                        above.clear();
                    }
                }
                TagKind::Empty => {}
            }
        }
        parents.push(top(kept, &above));
        Elements {
            redactor,
            open,
            names,
            starts,
            parents,
        }
    }

    /// Whether the element `name`, whose tag begins at `at`, is a secret statement.
    fn secret(&self, name: &str, at: usize) -> bool {
        let parent = self.parents[self.starts.partition_point(|&s| s < at)].map(|p| match p {
            Parent::Open(i) => self.open[i].as_str(),
            Parent::Line(k) => self.names[k].as_str(),
        });
        self.redactor.secret_element(name, parent)
    }
}

fn is_base64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod filtered_bound_tests {
    //! The most filtered text the filter gives out (0.8.0), with a small bound in place of
    //! `MAX_FILTERED` — see `Redactor::redaction_hiding`.
    use super::{REDACTED, Redaction, Redactor};

    /// What the filter gives for the line whose output takes the filtered text past the
    /// bound, and all that follows it, outside anything secret.
    const PAST_THE_FILTERED_BOUND: &str = "[SENSITIVE: the filtered text passed 134217728 B, \
         the most netconf's filter gives out; this line and what follows are hidden — \
         allow_secrets() on the policy shows them]";

    /// `text` through the filter, which gives out at most `max` bytes.
    fn filtered(text: &str, max: usize) -> Redaction {
        Redactor::default().redaction_hiding(text, &[], max)
    }

    /// **Filtered text of exactly the bound goes out as it does without the bound** (0.8.0).
    #[test]
    fn filtered_text_of_exactly_the_bound_is_unchanged() {
        let input =
            "set system host-name r1\nset system radius-server 192.0.2.1 secret \"hunter2\"";
        let out = Redactor::default().redact(input);
        let at = filtered(input, out.len());
        assert_eq!(at.text, out);
        assert!(!at.too_large);
    }

    /// **The line whose output takes the filtered text past the bound, and everything after
    /// it, are one marker** (0.8.0): what stands before it goes out as it does alone, and a
    /// secret after it goes with it.
    #[test]
    fn the_line_past_the_filtered_bound_and_what_follows_it_are_one_marker() {
        let first = "set system host-name r1";
        let second = "set system location building b1";
        let input =
            format!("{first}\n{second}\nset system radius-server 192.0.2.1 secret \"hunter2\"");
        let out = filtered(&input, first.len() + 1 + second.len() - 1);
        assert_eq!(out.text, format!("{first}\n{PAST_THE_FILTERED_BOUND}"));
        assert!(out.too_large && !out.too_many_open);
    }

    /// **Where that line begins inside something secret, the marker is the ordinary one**
    /// (0.8.0), as for the other two bounds: in a secret element left open, a private-key
    /// block and a public key block in RFC 4716 form. After an ordinary line it is the
    /// marker that names the bound.
    #[test]
    fn the_line_past_the_filtered_bound_inside_something_secret_is_the_ordinary_marker() {
        for (before, hidden) in [
            ("<secret>", REDACTED),
            ("-----BEGIN RSA PRIVATE KEY-----", REDACTED),
            ("---- BEGIN SSH2 PUBLIC KEY ----", REDACTED),
            ("set system host-name r1", PAST_THE_FILTERED_BOUND),
        ] {
            let out = filtered(
                &format!("{before}\nx\nset system host-name r2"),
                before.len(),
            );
            assert_eq!(out.text, format!("{before}\n{hidden}"), "after {before:?}");
            assert!(out.too_large, "after {before:?}");
        }
    }

    /// **A second pass with the same bound changes nothing** (0.8.0): the marker that names
    /// the bound, where it fits within the bound and where it does not, and the ordinary
    /// marker.
    #[test]
    fn a_second_pass_over_the_filtered_bound_changes_nothing() {
        let first = "set system host-name r1";
        let lines = format!(
            "{first}\nset system location building {}\nset system host-name r2",
            "b".repeat(300)
        );
        for (input, max) in [
            (lines.as_str(), first.len() + 200),
            (lines.as_str(), first.len()),
            ("<secret>\nx\nx", "<secret>".len()),
        ] {
            let once = filtered(input, max);
            assert!(once.too_large, "{input:.40}");
            assert_eq!(filtered(&once.text, max).text, once.text, "{input:.40}");
        }
    }
}
