// SPDX-License-Identifier: MIT OR Apache-2.0
//! Building and parsing NETCONF messages (RFC 6241). The parser is **lenient**: it
//! matches on the local element name, ignoring prefix and namespace, so that both
//! the classic non-RFC replies from Junos and its `rfc-compliant` mode are
//! understood. It never panics on malformed input — a fault gives
//! [`NetconfError::Protocol`] for parsing, or [`NetconfError::Device`] for an
//! `<rpc-error>`.

use quick_xml::Reader;
use quick_xml::events::{BytesRef, BytesStart, Event};

use crate::error::{DeviceError, NetconfError};
use crate::wire::{printable, strict_u32, strict_u64};

/// Resolve an entity reference (`&amp;`, `&#10;`, ...) to the text it stands for.
///
/// quick-xml 0.40 and later delivers references as their OWN events
/// (`Event::GeneralRef`) rather than expanding them inline the way the older
/// `unescape()` did. We resolve character references and the five predefined XML
/// entities, and refuse everything else — fail-closed. An unknown entity from a
/// device is a protocol deviation, not something to guess at.
///
/// The error carries no document; a caller reading one the device sent puts it in
/// with [`NetconfError::about`] (0.5.13). What it quotes of the document — the
/// entity's name, the parser's text — goes through `filter` before it is made
/// printable (0.5.13).
pub(crate) fn resolve_entity(r: &BytesRef<'_>, filter: Filter<'_>) -> Result<String, NetconfError> {
    if let Some(c) = r.resolve_char_ref().map_err(|e| {
        NetconfError::protocol(format!(
            "XML character reference: {}",
            quoted(filter, &e.to_string())
        ))
    })? {
        return Ok(c.to_string());
    }
    let name: &str = r;
    Ok(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "apos" => "'",
        "quot" => "\"",
        other => {
            return Err(NetconfError::protocol(format!(
                "unknown XML entity &{};",
                quoted(filter, other)
            )));
        }
    }
    .to_string())
}

/// The filter the device's text passes before it goes into an error's text: the
/// session's policy, or [`redact_secrets`](crate::redact::redact_secrets) where no
/// policy is bound (0.5.13).
pub(crate) type Filter<'a> = &'a dyn Fn(&str) -> String;

/// The filter where no policy is bound: the device's secrets redacted.
pub(crate) fn no_policy(text: &str) -> String {
    crate::redact::redact_secrets(text)
}

/// An error from one of the parsers a consumer calls itself, with the document a
/// `Protocol` error carries redacted (0.7.0). The parsers build the error with the
/// document as it came, for a session to pass through its policy; called without a
/// session, no policy is bound, and the document used to go out as it came.
fn without_policy(e: NetconfError) -> NetconfError {
    match e {
        NetconfError::Protocol { detail, received } => NetconfError::Protocol {
            detail,
            received: received.map(|r| no_policy(&r)),
        },
        other => other,
    }
}

/// Text the error quotes from the document — a parser's message, a name — through
/// `filter` as the document wrote it, then made printable (0.5.13; it was made
/// printable and never filtered).
pub(crate) fn quoted(filter: Filter<'_>, text: &str) -> String {
    printable(&filter(text))
}

/// NETCONF base:1.0 capability-URI.
pub const BASE_1_0: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
/// NETCONF base:1.1 capability-URI (chunked framing).
pub const BASE_1_1: &str = "urn:ietf:params:xml:ns:netconf:base:1.1";

/// Build the client's `<hello>`. Announces 1.1 alongside 1.0 when `offer_1_1`.
pub fn client_hello(offer_1_1: bool) -> String {
    let extra = if offer_1_1 {
        format!("<capability>{BASE_1_1}</capability>")
    } else {
        String::new()
    };
    format!(
        "<hello xmlns=\"{BASE_1_0}\"><capabilities>\
         <capability>{BASE_1_0}</capability>{extra}\
         </capabilities></hello>"
    )
}

/// Whether `inner` is one request (0.7.0): one XML element, with nothing but
/// whitespace around it. `Err` says what it is instead.
///
/// A call sends one request and reads one answer. Text that is two elements, or
/// that closes the `<rpc>` it is sent in and opens another, is two requests to the
/// device and one to the caller, and the answer to the second would be read as the
/// answer to whatever is sent next. That is an error whatever the request is for,
/// so this reads the form of the text and nothing of what it means. With `eom`,
/// end-of-message framing, `]]>]]>` ends the message wherever it stands, and what
/// follows it is a message of its own.
pub(crate) fn one_request(inner: &str, eom: bool) -> Result<(), String> {
    if eom && inner.contains("]]>]]>") {
        return Err(
            "it holds `]]>]]>`, which ends a message in end-of-message framing, and what \
             follows it would reach the device as a second message"
                .into(),
        );
    }
    // The XML reader skips a byte order mark at the start, so the check below would
    // pass text that is not what is sent: the mark goes inside the `<rpc>` (0.8.0).
    if inner.starts_with('\u{feff}') {
        return Err(
            "it begins with a byte order mark, which a NETCONF message does not have".into(),
        );
    }
    let outside = "there is something other than one element in it: text, a comment, a \
                   declaration or the like, outside the request's element";
    let mut reader = Reader::from_str(inner);
    // The end tags are matched here, so one that closes nothing can be told from
    // one that closes the wrong element.
    reader.config_mut().check_end_names = false;
    reader.config_mut().allow_unmatched_ends = true;
    let mut open: Vec<Vec<u8>> = Vec::new();
    let mut elements = 0_usize;
    loop {
        match reader.read_event() {
            Err(e) => {
                return Err(format!(
                    "it is not well-formed XML: {}",
                    quoted(&no_policy, &e.to_string())
                ));
            }
            // The reader takes a `<` inside an attribute value as part of the value,
            // and XML does not allow one there (0.8.0): `<get a="/><commit/><x b=">`
            // is one tag to the reader, and what a device reads in it is not known.
            Ok(Event::Start(e) | Event::Empty(e)) if e.attributes_raw().contains('<') => {
                return Err("it is not well-formed XML: an attribute in it holds `<`".into());
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                if open.is_empty() {
                    elements += 1;
                }
                open.push(e.name().as_ref().as_bytes().to_vec());
            }
            Ok(Event::Empty(_)) => {
                if open.is_empty() {
                    elements += 1;
                }
            }
            Ok(Event::End(e)) => match open.pop() {
                None => {
                    return Err(
                        "an end tag in it closes an element it did not open: it would close \
                         the `<rpc>` the request is sent in, and what follows would be a \
                         second request"
                            .into(),
                    );
                }
                Some(name) if name != e.name().as_ref().as_bytes() => {
                    return Err(
                        "it is not well-formed XML: an end tag in it closes another \
                         element than the one that is open"
                            .into(),
                    );
                }
                Some(_) => {}
            },
            Ok(Event::Text(t)) if open.is_empty() => {
                if !t.as_bytes().iter().all(u8::is_ascii_whitespace) {
                    return Err(outside.into());
                }
            }
            Ok(_) if open.is_empty() => return Err(outside.into()),
            Ok(_) => {}
        }
    }
    if !open.is_empty() {
        return Err(
            "an element in it is left open: the request would run on into the end of the \
             `<rpc>` it is sent in"
                .into(),
        );
    }
    match elements {
        1 => Ok(()),
        0 => Err("there is no request in it: no XML element".into()),
        n => Err(format!(
            "it is {n} requests, {n} elements side by side, and a call sends one request \
             and reads one answer: send each in its own call"
        )),
    }
}

/// Wrap an RPC body in an `<rpc>` envelope with the given `message-id`.
pub fn wrap_rpc(message_id: u64, inner: &str) -> String {
    format!("<rpc xmlns=\"{BASE_1_0}\" message-id=\"{message_id}\">{inner}</rpc>")
}

/// Take the capability URIs out of a `<hello>` document. What a `Protocol` error
/// quotes of the document, and the document it carries, are redacted with
/// [`redact_secrets`](crate::redact::redact_secrets): no policy is bound here
/// (0.5.13; the document it carries since 0.7.0).
///
/// The document must be a `<hello>` (0.7.0), and a capability is read where RFC
/// 6241 puts it: a `<capability>` in the `<capabilities>` of the hello. A
/// `<capability>` used to be read wherever it stood in whatever document came, so
/// a message that was no hello chose the session's framing. A document with
/// another root is `Protocol`, as a reply that is no `<rpc-reply>` is. So is one
/// that ends with an element left open (0.8.0), as a reply is, and one with anything
/// outside its root but whitespace, comments, processing instructions, the
/// declaration and a doctype (0.8.0). So is a hello whose elements and capabilities
/// hold more than 1 MiB, counted while it is read (0.8.0).
pub fn parse_hello_capabilities(xml: &str) -> Result<Vec<String>, NetconfError> {
    hello_capabilities(xml).map_err(without_policy)
}

/// [`parse_hello_capabilities`], with the document a `Protocol` error carries as it
/// came.
fn hello_capabilities(xml: &str) -> Result<Vec<String>, NetconfError> {
    let mut reader = Reader::from_str(xml);
    let filter: Filter<'_> = &no_policy;
    // What the hello holds, held to `MAX_HELLO` (0.8.0).
    let mut gathered = HelloGathered {
        used: 0,
        hello: xml,
    };
    let mut caps = Vec::new();
    let mut in_cap = false;
    let mut cur = String::new();
    // The local names of the elements that are open, the root first.
    let mut open: Vec<Vec<u8>> = Vec::new();
    // Whether the root has opened.
    let mut root_seen = false;
    let not_a_hello = |root: &[u8]| {
        NetconfError::protocol_with(
            format!(
                "the document is not a <hello> but a <{}> — refusing to read it as one",
                quoted(filter, &String::from_utf8_lossy(root))
            ),
            xml,
        )
    };
    loop {
        let event = reader.read_event();
        // Outside the root, only whitespace, comments, processing instructions, the
        // declaration and a doctype may stand (0.8.0): a second `<hello>` added its
        // capabilities.
        if open.is_empty()
            && let Ok(ev) = &event
            && let Some(what) = outside_root(ev, root_seen, filter)
        {
            return Err(NetconfError::protocol_with(
                format!("hello has {what} outside its root element — refusing to read it"),
                xml,
            ));
        }
        match event {
            Err(e) => {
                return Err(NetconfError::protocol_with(
                    format!("hello XML parse error: {}", quoted(filter, &e.to_string())),
                    xml,
                ));
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                let ln = e.local_name();
                let name = ln.as_ref().as_bytes();
                if open.is_empty() && !local_eq(name, b"hello") {
                    return Err(not_a_hello(name));
                }
                root_seen = true;
                // The element counts its fixed cost, its name as written, which the XML
                // reader keeps, and its local name, which is kept here (0.8.0).
                gathered.take(OPEN_ELEMENT_COST + e.name().as_ref().len() + name.len())?;
                open.push(name.to_vec());
                // `<hello><capabilities><capability>`, and nowhere else.
                in_cap = open.len() == 3
                    && local_eq(&open[1], b"capabilities")
                    && local_eq(&open[2], b"capability");
                if in_cap {
                    cur.clear();
                }
            }
            Ok(Event::Empty(e)) if open.is_empty() => {
                let ln = e.local_name();
                let name = ln.as_ref().as_bytes();
                if !local_eq(name, b"hello") {
                    return Err(not_a_hello(name));
                }
                root_seen = true;
            }
            Ok(Event::Text(t)) if in_cap => {
                let s = t.xml10_content();
                gathered.take(s.len())?;
                cur.push_str(&s);
            }
            Ok(Event::GeneralRef(r)) if in_cap => {
                let s = resolve_entity(&r, filter).map_err(|e| e.about(xml))?;
                gathered.take(s.len())?;
                cur.push_str(&s);
            }
            // A capability in CDATA is a capability (0.5.13); it used to be skipped.
            Ok(Event::CData(t)) if in_cap => {
                gathered.take(t.len())?;
                cur.push_str(&t);
            }
            // An entity anywhere else in the hello must still be one we know.
            Ok(Event::GeneralRef(r)) => {
                resolve_entity(&r, filter).map_err(|e| e.about(xml))?;
            }
            Ok(Event::End(_)) => {
                if in_cap {
                    // Made printable, as the device's text is wherever the crate
                    // hands it on (0.5.13); a capability holds nothing secret.
                    let text = cur.trim();
                    let v = printable(text);
                    if !v.is_empty() {
                        // The text was counted as it was read; the capability is
                        // counted with what making it printable added (0.8.0).
                        gathered.take(CAPABILITY_COST + v.len().saturating_sub(text.len()))?;
                        caps.push(v);
                    }
                }
                open.pop();
                // An element inside a capability has ended, and its text goes on.
                in_cap = open.len() == 3
                    && local_eq(&open[1], b"capabilities")
                    && local_eq(&open[2], b"capability");
            }
            _ => {}
        }
    }
    // A hello that ends with an element left open is refused, as a reply is (0.8.0).
    if !open.is_empty() {
        return Err(NetconfError::protocol_with(
            "hello: incomplete XML (unclosed elements at EOF)",
            xml,
        ));
    }
    if caps.is_empty() {
        // What the device sent instead goes with it (0.5.13).
        return Err(NetconfError::protocol_with(
            "hello without capabilities",
            xml,
        ));
    }
    Ok(caps)
}

/// Check an `<rpc-reply>` for `<rpc-error>`. When any of them is an error, the first
/// error is returned as [`NetconfError::Device`], carrying every other `<rpc-error>`
/// of the reply — errors and warnings — in [`DeviceError::also`], and what the reply
/// held besides in [`DeviceError::rest`]. Warnings alone are not a fault: `Ok` with
/// the warnings, in the device's order (0.5.13; `Ok(())` before, and the warnings
/// were dropped), and the caller keeps the raw XML. Malformed XML gives
/// [`NetconfError::Protocol`].
///
/// The device's text in an error — every field of a `DeviceError`, `other` and
/// `rest`, and what a `Protocol` error quotes of the document — comes redacted with
/// [`redact_secrets`](crate::redact::redact_secrets): no policy is bound here, and
/// without one that lets the device's secrets through, they are redacted (0.5.13).
/// In an error, the text that stood inside a secret element is hidden as well (0.8.0).
/// So does the document a `Protocol` error carries (0.7.0; it went out as it came).
pub fn parse_rpc_reply(xml: &str) -> Result<Vec<DeviceError>, NetconfError> {
    let read = read_rpc_reply(xml, &no_policy, true).map_err(without_policy)?;
    split_reply_errors(read.finish(|text, also| crate::redact::redact_secrets_hiding(&text, also)))
}

/// Whether an `<rpc-error>` is fatal: `error`, `fatal`, or no severity at all. A
/// `warning` is not — Junos returns commit warnings that must not stop the RPC.
fn is_fatal(e: &DeviceError) -> bool {
    e.severity.as_deref() != Some("warning")
}

/// What [`read_rpc_reply`] read: every `<rpc-error>`, and the rest of the reply.
///
/// The text in each error's `other` is as the device wrote it until
/// [`finish`](Self::finish) has filtered it and made it printable.
pub(crate) struct ReplyRead {
    /// Every `<rpc-error>`, errors and warnings alike, in the device's order.
    pub(crate) errors: Vec<DeviceError>,
    /// The reply with every `<rpc-error>` cut out, when what is left is more than
    /// `<ok/>` and one of them is fatal — see [`DeviceError::rest`].
    pub(crate) rest: Option<String>,
    /// For each of `errors`, in the same order: the parts of its text that stood
    /// inside a secret element (0.8.0).
    pub(crate) hidden: Vec<Hidden>,
}

/// The parts of an error's text that stood inside an element the filter takes for a
/// secret one (0.8.0), in bytes of the text as it was read, for
/// [`ReplyRead::finish`] to hide beside what the filter hides.
#[derive(Default)]
pub(crate) struct Hidden {
    /// For each field, in the order of [`DeviceError`]'s: `error-type`, `-tag`,
    /// `-severity`, `-path`, `-message`, `-app-tag` and `-info`.
    fields: [Vec<std::ops::Range<usize>>; 7],
    /// For the entries of `other` that have any, in order: the entry's place, and its
    /// parts.
    other: Vec<(usize, Vec<std::ops::Range<usize>>)>,
}

impl ReplyRead {
    /// The device's text in every error — every field and `other` — through
    /// `filter`, then made printable; and the rest of the reply through `filter`,
    /// kept as the device wrote it. `filter` is also given the parts of each text to
    /// hide beside what it hides (0.8.0): those that stood inside a secret element,
    /// none for the rest of the reply.
    ///
    /// In that order: the filter reads the device's text as it wrote it — its
    /// lines and its words. Made printable first, a line break is the two
    /// characters `\n`, and a secret's name at the start of the next line is no
    /// longer a word of its own. A session passes its policy's redaction, so the
    /// policy decides, both ways (0.5.13; `path`, `message` and `info` used to be
    /// redacted whatever the policy said, and `error-type`, `-tag`, `-severity` and
    /// `-app-tag` were made printable and never filtered).
    pub(crate) fn finish(
        mut self,
        filter: impl Fn(String, &[std::ops::Range<usize>]) -> String,
    ) -> Self {
        let shown = |text: &mut String, also: &[std::ops::Range<usize>]| {
            *text = printable(&filter(std::mem::take(text), also));
        };
        let none: &[std::ops::Range<usize>] = &[];
        for (k, e) in self.errors.iter_mut().enumerate() {
            let hidden = self.hidden.get(k);
            for (i, field) in [
                &mut e.error_type,
                &mut e.tag,
                &mut e.severity,
                &mut e.path,
                &mut e.message,
                &mut e.app_tag,
                &mut e.info,
            ]
            .into_iter()
            .enumerate()
            {
                if let Some(text) = field.as_mut() {
                    shown(text, hidden.map_or(none, |h| &h.fields[i]));
                }
            }
            let mut entries = hidden.map_or(&[][..], |h| &h.other).iter().peekable();
            for (j, (_, text)) in e.other.iter_mut().enumerate() {
                let also = entries
                    .next_if(|(at, _)| *at == j)
                    .map_or(none, |(_, parts)| parts);
                shown(text, also);
            }
        }
        self.hidden.clear();
        self.rest = self.rest.map(|rest| filter(rest, none));
        self
    }
}

/// The result a reply's `<rpc-error>`s make. When any is fatal: `Err(Device)` with the
/// first fatal one, every other — errors and warnings, in the device's order — in
/// its `also`, and the rest of the reply in its `rest`. Otherwise `Ok` with the
/// warnings, which are not errors and are still reported.
pub(crate) fn split_reply_errors(read: ReplyRead) -> Result<Vec<DeviceError>, NetconfError> {
    let ReplyRead {
        mut errors, rest, ..
    } = read;
    match errors.iter().position(is_fatal) {
        Some(i) => {
            let mut first = errors.remove(i);
            first.also = errors;
            first.rest = rest;
            Err(NetconfError::Device(Box::new(first)))
        }
        None => Ok(errors),
    }
}

/// The field of an `<rpc-error>` being read: which field, the local name of the
/// element that opened it, and — for `error-info` — the element names inside it.
struct OpenField {
    field: Field,
    /// The element that opened the field; only its own end tag closes it.
    name: Vec<u8>,
    /// How many elements are open inside the field, so that an end tag of the
    /// field's own name nested in it does not close it (0.8.0).
    nested: usize,
    /// For `Info`: the elements open inside it, outermost first, so its text keeps
    /// their names (0.5.13). `bad-element` opening the field directly is the first.
    path: Vec<String>,
    /// For `Info`: the parts read so far — `name: text`, or bare text.
    parts: Vec<String>,
    /// The local names of the elements open inside the field, outermost first: the
    /// element each one in it stands in (0.8.0).
    inside: Vec<String>,
    /// The secret element whose text is hidden, while one is open (0.8.0).
    secret: Option<SecretRun>,
    /// The parts of the text read since the field opened, or for `Info` since the last
    /// part was taken, that stood inside a secret element (0.8.0).
    runs: Vec<std::ops::Range<usize>>,
    /// For `Info`: the parts of the parts taken so far, joined with ` · `, that stood
    /// inside a secret element, and the length of those parts joined (0.8.0).
    hidden: Vec<std::ops::Range<usize>>,
    joined: usize,
}

/// A secret element open in a field, whose text is hidden beside what the filter
/// hides (0.8.0).
struct SecretRun {
    /// How deep in the field it stands: 0 is the element that opened the field.
    depth: usize,
    /// Where its text begins in the field's text being read.
    from: usize,
}

/// `parts` with `part` added at its end: joined with the last one where the two meet.
fn push_part(parts: &mut Vec<std::ops::Range<usize>>, part: std::ops::Range<usize>) {
    match parts.last_mut() {
        Some(last) if part.start <= last.end => last.end = last.end.max(part.end),
        _ => parts.push(part),
    }
}

/// `parts`, places in a text, as places in `text[lead..lead + len]` moved to `at`:
/// what of each falls inside it, shifted, added to `out` (0.8.0).
fn moved_parts(
    parts: &[std::ops::Range<usize>],
    lead: usize,
    len: usize,
    at: usize,
    out: &mut Vec<std::ops::Range<usize>>,
) {
    for p in parts {
        let (start, end) = (p.start.max(lead), p.end.min(lead + len));
        if start < end {
            push_part(out, at + start - lead..at + end - lead);
        }
    }
}

impl OpenField {
    /// A field that the element `name` has opened (0.8.0 for what is new): with
    /// `secret`, the element is a secret one, and the field's text is hidden.
    fn new(field: Field, name: &[u8], path: Vec<String>, secret: bool) -> OpenField {
        OpenField {
            field,
            name: name.to_vec(),
            nested: 0,
            path,
            parts: Vec::new(),
            inside: Vec::new(),
            secret: secret.then_some(SecretRun { depth: 0, from: 0 }),
            runs: Vec::new(),
            hidden: Vec::new(),
            joined: 0,
        }
    }

    /// The element `name` has opened inside the field, as the `nested`-th: it is the
    /// element what follows stands in, and with `hide`, when no secret element is open
    /// already and the filter takes it for a secret one by its name and the element it
    /// stands in, its text from `from` on is hidden (0.8.0).
    fn open_inside(&mut self, name: &[u8], hide: bool, from: usize) {
        let name = String::from_utf8_lossy(name).into_owned();
        if hide && self.secret.is_none() {
            let parent = match self.inside.last() {
                Some(parent) => parent.clone(),
                None => String::from_utf8_lossy(&self.name).into_owned(),
            };
            if crate::redact::secret_element(&name, Some(&parent)) {
                self.secret = Some(SecretRun {
                    depth: self.nested,
                    from,
                });
            }
        }
        self.inside.push(name);
    }

    /// The element `depth` deep in the field has closed: when it is the secret element
    /// open, its text in `text` is a part to hide (0.8.0).
    fn close_inside(&mut self, depth: usize, text: &str) {
        self.inside.pop();
        if self.secret.as_ref().is_some_and(|run| run.depth == depth) {
            self.take_run(text);
            self.secret = None;
        }
    }

    /// The text of the secret element open, read into `text` since it opened or since
    /// the last part of `Info` was taken, as a part to hide, when it is more than
    /// whitespace (0.8.0).
    fn take_run(&mut self, text: &str) {
        let Some(run) = &self.secret else {
            return;
        };
        match text.get(run.from..) {
            Some(t) if t.trim().is_empty() => {}
            Some(_) => push_part(&mut self.runs, run.from..text.len()),
            // Not a place in the text: all of it is hidden.
            None => push_part(&mut self.runs, 0..text.len()),
        }
    }

    /// The value of a field that is not `Info`, taken from `text`, with the parts of it
    /// to hide (0.8.0).
    fn value(&mut self, text: &str) -> (String, Vec<std::ops::Range<usize>>) {
        self.take_run(text);
        let value = text.trim();
        let lead = text.len() - text.trim_start().len();
        let mut parts = Vec::new();
        moved_parts(&self.runs, lead, value.len(), 0, &mut parts);
        (value.to_string(), parts)
    }

    /// Add `part` to the parts of `Info`, and say where it begins in them joined with
    /// ` · ` (0.8.0).
    fn push_info_part(&mut self, part: String) -> usize {
        let at = if self.parts.is_empty() {
            0
        } else {
            self.joined + " · ".len()
        };
        self.joined = at + part.len();
        self.parts.push(part);
        at
    }

    /// Take the text read since the last element boundary as one part of `Info`,
    /// named by the elements it stands in. The part and its names are counted in
    /// `gathered` before it is made (0.8.0); the text was counted as it was read.
    /// What of it stood inside a secret element is a part to hide, and what the
    /// secret element open holds after it begins the next (0.8.0).
    fn flush_info(
        &mut self,
        text: &mut String,
        gathered: &mut Gathered<'_>,
    ) -> Result<(), NetconfError> {
        self.take_run(text);
        if let Some(run) = &mut self.secret {
            run.from = 0;
        }
        let t = text.trim();
        if !t.is_empty() {
            gathered.take(INFO_PART_COST)?;
            if !self.path.is_empty() {
                // The names, a `/` between each two, and `: `.
                gathered.take(self.names_len() + 1)?;
            }
            let (part, names) = if self.path.is_empty() {
                (t.to_string(), 0)
            } else {
                let names = self.path.join("/");
                let len = names.len() + ": ".len();
                (format!("{names}: {t}"), len)
            };
            let (lead, len) = (text.len() - text.trim_start().len(), t.len());
            let at = self.push_info_part(part);
            let runs = std::mem::take(&mut self.runs);
            moved_parts(&runs, lead, len, at + names, &mut self.hidden);
        }
        self.runs.clear();
        text.clear();
        Ok(())
    }

    /// The bytes of the names in `path`, with one more for each name.
    fn names_len(&self) -> usize {
        self.path.iter().map(|n| n.len() + 1).sum()
    }
}

/// The most the errors of one reply may gather, in bytes (0.8.0): the text of every
/// field of every `<rpc-error>`, what `other` holds and the names it and `info`
/// keep, counted as they are read, and a fixed cost for each `<rpc-error>` and each
/// entry kept in `other` or in the parts of `info`; every element that opens inside a
/// field counts its name and a fixed cost for each place it is kept. Each element
/// nested in `<error-info>` carries the names of every element it stands in, so
/// without a bound a small reply nested deep asked for memory in proportion to the
/// square of its depth, and one of empty elements for many times its length.
const MAX_ERROR_TEXT: usize = 1024 * 1024;

/// What each `<rpc-error>` costs against [`MAX_ERROR_TEXT`] besides its text
/// (0.8.0): the `DeviceError` it is kept in, and its place in the list of what is
/// cut out of the reply.
const ERROR_COST: usize = size_of::<DeviceError>() + size_of::<(usize, usize)>();

/// What each entry in `other` costs against [`MAX_ERROR_TEXT`] besides its text
/// (0.8.0): the name and the text it is kept as.
const OTHER_ENTRY_COST: usize = size_of::<(String, String)>();

/// What each part of `info` costs against [`MAX_ERROR_TEXT`] besides its text
/// (0.8.0): the string it is kept as.
const INFO_PART_COST: usize = size_of::<String>();

/// What each element that opens inside a field of an `<rpc-error>` costs against
/// [`MAX_ERROR_TEXT`] besides its name, for each place it is kept (0.8.0): the string
/// its name is kept as.
const OPEN_INSIDE_COST: usize = size_of::<String>();

/// The most the commit history of one `<get-commit-information>` reply may hold, in
/// bytes (0.8.0): the text of every field of every `<commit-history>` entry and the
/// text kept outside its fields, counted as they are read, the names of the fields,
/// `seconds` with its value, and a fixed cost for each entry and each field — see
/// `commit_entries` in `junos.rs`. Each element in an entry is kept as a field, so
/// without the bound a reply of empty elements would make the reader hold many times
/// its length.
pub(crate) const MAX_COMMIT_HISTORY: usize = 1024 * 1024;

/// The most the elements and capabilities of one `<hello>` may hold, in bytes
/// (0.8.0): for every element that opens, its name as written and its local name, the
/// text of every capability, counted as they are read, what making a capability
/// printable adds, and a fixed cost for each element and each capability kept. Every
/// element that opens is kept by its names, by the reader of the hello and by the XML
/// reader, so without the bound a hello of open elements would make them hold many
/// times its length.
const MAX_HELLO: usize = 1024 * 1024;

/// What each element that opens in a hello costs against [`MAX_HELLO`] besides its
/// names (0.8.0): the list of bytes its local name is kept in.
const OPEN_ELEMENT_COST: usize = size_of::<Vec<u8>>();

/// What each capability kept costs against [`MAX_HELLO`] besides its text (0.8.0):
/// the string it is kept as.
const CAPABILITY_COST: usize = size_of::<String>();

/// How much the errors of a reply have gathered, their text and the fixed costs,
/// held to [`MAX_ERROR_TEXT`].
struct Gathered<'a> {
    /// The bytes counted so far.
    used: usize,
    /// The reply, for the refusal to carry.
    reply: &'a str,
}

impl Gathered<'_> {
    /// Count `n` more bytes before they are gathered: `Protocol`, carrying the
    /// reply, when that would take the errors past [`MAX_ERROR_TEXT`].
    fn take(&mut self, n: usize) -> Result<(), NetconfError> {
        match self.used.checked_add(n) {
            Some(used) if used <= MAX_ERROR_TEXT => {
                self.used = used;
                Ok(())
            }
            _ => Err(NetconfError::protocol_with(
                format!(
                    "rpc-reply: the device's error text exceeds the maximum ({MAX_ERROR_TEXT} B) \
                     the errors of one reply may hold"
                ),
                self.reply,
            )),
        }
    }
}

/// How much the reader of a hello has gathered, the names, the text and the fixed
/// costs, held to [`MAX_HELLO`] (0.8.0).
struct HelloGathered<'a> {
    /// The bytes counted so far.
    used: usize,
    /// The hello, for the refusal to carry.
    hello: &'a str,
}

impl HelloGathered<'_> {
    /// Count `n` more bytes before they are gathered: `Protocol`, carrying the hello,
    /// when that would take what the hello holds past [`MAX_HELLO`].
    fn take(&mut self, n: usize) -> Result<(), NetconfError> {
        match self.used.checked_add(n) {
            Some(used) if used <= MAX_HELLO => {
                self.used = used;
                Ok(())
            }
            _ => Err(NetconfError::protocol_with(
                format!(
                    "hello: the device's hello exceeds the maximum ({MAX_HELLO} B) the elements \
                     and capabilities of one hello may hold"
                ),
                self.hello,
            )),
        }
    }
}

/// What stands outside the root element of a message and may not (0.8.0), in words
/// for the refusal: anything but whitespace, a comment, a processing instruction,
/// the declaration and a doctype. `root_seen` is whether the root has opened, so an
/// element is a second one; the caller asks only while no element is open.
fn outside_root(event: &Event<'_>, root_seen: bool, filter: Filter<'_>) -> Option<String> {
    match event {
        Event::Start(e) | Event::Empty(e) if root_seen => {
            let ln = e.local_name();
            Some(format!(
                "a second element, <{}>,",
                quoted(filter, &String::from_utf8_lossy(ln.as_ref().as_bytes()))
            ))
        }
        Event::Text(t) if !t.as_bytes().iter().all(u8::is_ascii_whitespace) => Some("text".into()),
        Event::CData(_) => Some("a CDATA section".into()),
        Event::GeneralRef(_) => Some("a reference".into()),
        _ => None,
    }
}

/// Read an `<rpc-reply>`: every `<rpc-error>` in it, errors and warnings alike, in the
/// order the device sent them, and what the reply holds besides. `Err` only when the
/// reply itself cannot be read — malformed XML, or a document that is not an
/// `<rpc-reply>` — or is refused (0.8.0): something outside its root element, a byte
/// order mark at its start, or errors that gather more than [`MAX_ERROR_TEXT`].
///
/// Only the first error used to be kept, and every other `<rpc-error>` of the reply
/// — further errors, and all warnings — was dropped. Until 0.5.13 so was the rest
/// of the reply, a child of `<rpc-error>` that is not one of its fields, text
/// outside its fields, and the element names inside `<error-info>`.
///
/// `hide` is whether the errors' text is filtered after it is read, as
/// [`ReplyRead::finish`] does under a policy that does not let the device's secrets
/// through (0.8.0). The filter reads the text taken out of the markup, so with `hide`
/// the reader keeps where the text of an element in a field that the filter takes for
/// a secret one, by its name and the element it stands in, stands in the field's text,
/// in [`ReplyRead::hidden`], and `finish` hands it to the filter to hide beside what
/// it hides. The text itself is read as without it. A comment or a processing
/// instruction inside such an element is kept in `other` as any is.
pub(crate) fn read_rpc_reply(
    xml: &str,
    filter: Filter<'_>,
    hide: bool,
) -> Result<ReplyRead, NetconfError> {
    // The XML reader skips a byte order mark, and the places it gives are then three
    // bytes off the text the rest of the reply is cut from. A NETCONF message has
    // none (0.8.0).
    if xml.starts_with('\u{feff}') {
        return Err(NetconfError::protocol_with(
            "reply begins with a byte order mark, which a NETCONF message does not have — \
             refusing to read it",
            xml,
        ));
    }
    let mut reader = Reader::from_str(xml);
    // The text the errors have gathered, held to `MAX_ERROR_TEXT` (0.8.0).
    let mut gathered = Gathered {
        used: 0,
        reply: xml,
    };
    let mut in_error = false;
    // The field being read, together with the local name of the element that
    // opened it. The name matters: without it, a nested tag inside the field — and
    // Junos does emit markup inside `<error-message>` — closed the field early, and
    // its opening cleared the text accumulated so far. The message came out `None`.
    let mut cur_field: Option<OpenField> = None;
    let mut de = DeviceError::default();
    let mut errors: Vec<DeviceError> = Vec::new();
    // For the error being read, and for each in `errors`: the parts of its text that
    // stood inside a secret element (0.8.0).
    let mut hid = Hidden::default();
    let mut hidden: Vec<Hidden> = Vec::new();
    let mut cur = String::new();
    // Text inside an `<rpc-error>` and outside every element in it.
    let mut loose = String::new();
    // Comments and processing instructions inside the open field, kept in `other`
    // after it when it closes (0.8.0).
    let mut within_field: Vec<(String, String)> = Vec::new();
    let mut depth: i32 = 0;
    // The root element has to BE an `<rpc-reply>`.
    //
    // This function only ever scanned for `<rpc-error>`, so anything without one
    // came back `Ok(())` — a `<hello>`, a notification, an unrelated document. The
    // caller then read it as a successful answer to its request.
    let mut root_seen: Option<Vec<u8>> = None;
    // The rest of the reply (0.5.13): where each `<rpc-error>` stands, to cut it
    // out, and whether what is left says more than `<ok/>` — text, or an element
    // with nothing in it other than `ok` and the root. `outside` holds, for every
    // element open outside an `<rpc-error>`, whether it has had a child.
    let mut cut: Vec<(usize, usize)> = Vec::new();
    let mut error_start = 0usize;
    let mut outside: Vec<bool> = Vec::new();
    let mut more = false;
    loop {
        let before = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
        let event = reader.read_event();
        let after = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
        // Before the root opens and after it has closed, only whitespace, comments,
        // processing instructions, the declaration and a doctype may stand (0.8.0): a
        // second root was read past, and went with the first as its answer.
        if depth == 0
            && let Ok(ev) = &event
            && let Some(what) = outside_root(ev, root_seen.is_some(), filter)
        {
            return Err(NetconfError::protocol_with(
                format!("reply has {what} outside its root element — refusing to read it"),
                xml,
            ));
        }
        match event {
            Err(e) => {
                return Err(NetconfError::protocol_with(
                    format!(
                        "rpc-reply XML parse error: {}",
                        quoted(filter, &e.to_string())
                    ),
                    xml,
                ));
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => {
                depth += 1;
                let ln = e.local_name();
                let name = ln.as_ref().as_bytes();
                if root_seen.is_none() {
                    root_seen = Some(name.to_vec());
                }
                if !in_error && let Some(parent) = outside.last_mut() {
                    *parent = true;
                }
                if !in_error && local_eq(name, b"rpc-error") {
                    gathered.take(ERROR_COST)?;
                    in_error = true;
                    de = DeviceError::default();
                    hid = Hidden::default();
                    error_start = before;
                } else if in_error {
                    // Anything that is NOT a field element is markup nested inside
                    // one we may already be reading. It is not a field of its own,
                    // and it must neither end nor erase the one in progress — the
                    // text around it is the message.
                    //
                    // The same holds for an element that IS a field name, once a
                    // field is already open. `bad-element` is the info under
                    // `error-info`, but Junos also marks the offending token inside
                    // the message itself — `<error-message>bad <bad-element>unit
                    // </bad-element> here</error-message>` — and treating that as a
                    // new field threw away «bad » and never closed the message. An
                    // open field keeps collecting until its own closing tag.
                    //
                    // Inside `error-info` the nested names are kept (0.5.13).
                    match cur_field.as_mut() {
                        Some(open) if matches!(open.field, Field::Info) => {
                            // Its name is kept twice, in `path` and in `inside`, and
                            // counted so before it is kept (0.8.0).
                            gathered.take(2 * (OPEN_INSIDE_COST + name.len()))?;
                            open.nested += 1;
                            open.flush_info(&mut cur, &mut gathered)?;
                            open.path.push(String::from_utf8_lossy(name).into_owned());
                            open.open_inside(name, hide, cur.len());
                        }
                        Some(open) => {
                            // Its name is kept in `inside`, and counted so before it is
                            // kept (0.8.0).
                            gathered.take(OPEN_INSIDE_COST + name.len())?;
                            open.nested += 1;
                            open.open_inside(name, hide, cur.len());
                        }
                        None => {
                            take_loose(&mut de, &mut loose, &mut gathered)?;
                            // A child that is not one of the known fields is kept by
                            // its name (0.5.13); it used to be dropped.
                            let field = field_of(name).unwrap_or(Field::Other);
                            let path = match field {
                                Field::Info if !local_eq(name, b"error-info") => {
                                    vec![String::from_utf8_lossy(name).into_owned()]
                                }
                                _ => Vec::new(),
                            };
                            // A field whose element the filter takes for a secret one
                            // in the `<rpc-error>` has its text hidden (0.8.0).
                            let secret = hide
                                && crate::redact::secret_element(
                                    &String::from_utf8_lossy(name),
                                    Some("rpc-error"),
                                );
                            cur_field = Some(OpenField::new(field, name, path, secret));
                            cur.clear();
                        }
                    }
                } else {
                    outside.push(false);
                }
            }
            Ok(Event::Empty(e)) => {
                let ln = e.local_name();
                let name = ln.as_ref().as_bytes();
                // An empty reply arrives as `<rpc-reply/>`, which quick-xml reports
                // as Empty and never as Start. Recording the root only on Start made
                // the root check conclude that the document held no elements at all,
                // so a device answering a request with nothing to say was read as a
                // protocol violation.
                if root_seen.is_none() {
                    root_seen = Some(name.to_vec());
                }
                if in_error {
                    match cur_field.as_mut() {
                        Some(open) if matches!(open.field, Field::Info) => {
                            open.flush_info(&mut cur, &mut gathered)?;
                            let name = String::from_utf8_lossy(name).into_owned();
                            // The names, a `/` between each two, and `:`, and the part
                            // (0.8.0).
                            gathered.take(open.names_len() + name.len() + 1 + INFO_PART_COST)?;
                            let mut path = open.path.clone();
                            path.push(name);
                            open.push_info_part(format!("{}:", path.join("/")));
                        }
                        Some(_) => {}
                        None => {
                            take_loose(&mut de, &mut loose, &mut gathered)?;
                            // An empty child is there, and empty (0.5.13): a known
                            // field is `Some("")`, not absent, and any other is kept
                            // by its name. An empty `bad-element` reads `bad-element:`,
                            // as one inside `error-info` does.
                            let field = field_of(name).unwrap_or(Field::Other);
                            let value = match field {
                                Field::Info if !local_eq(name, b"error-info") => {
                                    gathered.take(name.len() + 1)?;
                                    format!("{}:", String::from_utf8_lossy(name))
                                }
                                _ => String::new(),
                            };
                            let open = OpenField::new(field, name, Vec::new(), false);
                            set_field(
                                &mut de,
                                &mut hid,
                                &open,
                                (value, Vec::new()),
                                &mut gathered,
                            )?;
                        }
                    }
                } else {
                    if let Some(parent) = outside.last_mut() {
                        *parent = true;
                    }
                    // A self-closing `<rpc-error/>` is still an error, not a silent
                    // success: it has no severity, so it is fatal.
                    if local_eq(name, b"rpc-error") {
                        gathered.take(ERROR_COST)?;
                        errors.push(DeviceError::default());
                        hidden.push(Hidden::default());
                        cut.push((before, after));
                    } else if !local_eq(name, b"ok") && !local_eq(name, b"rpc-reply") {
                        more = true;
                    }
                }
            }
            Ok(Event::Text(t)) if in_error => {
                let s = t.xml10_content();
                gathered.take(s.len())?;
                if cur_field.is_some() {
                    cur.push_str(&s);
                } else {
                    loose.push_str(&s);
                }
            }
            Ok(Event::GeneralRef(r)) if in_error => {
                let s = resolve_entity(&r, filter).map_err(|e| e.about(xml))?;
                gathered.take(s.len())?;
                if cur_field.is_some() {
                    cur.push_str(&s);
                } else {
                    loose.push_str(&s);
                }
            }
            Ok(Event::CData(t)) if in_error => {
                // CDATA is raw and unescaped, so take the content directly.
                gathered.take(t.len())?;
                let s = t.into_inner().into_owned();
                if cur_field.is_some() {
                    cur.push_str(&s);
                } else {
                    loose.push_str(&s);
                }
            }
            // An entity anywhere in a reply must be one we know — the five predefined
            // ones or a character reference. It used to be checked only inside an
            // `<rpc-error>`'s fields, while `&nbsp;` in `<data>` passed through.
            Ok(Event::GeneralRef(r)) => {
                resolve_entity(&r, filter).map_err(|e| e.about(xml))?;
                more = true;
            }
            Ok(Event::Text(t)) => {
                if t.as_bytes().iter().any(|b| !b.is_ascii_whitespace()) {
                    more = true;
                }
            }
            Ok(Event::CData(t)) => {
                if !t.is_empty() {
                    more = true;
                }
            }
            // A comment or a processing instruction is something the device wrote
            // (0.5.13): inside an `<rpc-error>` it is kept in `other` as `#comment`
            // or `#pi`, and outside one it makes the rest of the reply worth
            // carrying. Both used to be dropped. In `other` it stands in the device's
            // order (0.8.0): after the loose text before it, and after the field it
            // stands in.
            Ok(Event::Comment(t)) => {
                if in_error {
                    let text = t.trim();
                    gathered.take(OTHER_ENTRY_COST + "#comment".len() + text.len())?;
                    let entry = ("#comment".to_string(), text.to_string());
                    if cur_field.is_some() {
                        within_field.push(entry);
                    } else {
                        take_loose(&mut de, &mut loose, &mut gathered)?;
                        de.other.push(entry);
                    }
                } else {
                    more = true;
                }
            }
            Ok(Event::PI(t)) => {
                if in_error {
                    let text = t.trim();
                    gathered.take(OTHER_ENTRY_COST + "#pi".len() + text.len())?;
                    let entry = ("#pi".to_string(), text.to_string());
                    if cur_field.is_some() {
                        within_field.push(entry);
                    } else {
                        take_loose(&mut de, &mut loose, &mut gathered)?;
                        de.other.push(entry);
                    }
                } else {
                    more = true;
                }
            }
            Ok(Event::End(e)) => {
                depth -= 1;
                let ln = e.local_name();
                let name = ln.as_ref().as_bytes();
                if in_error && cur_field.is_none() && local_eq(name, b"rpc-error") {
                    in_error = false;
                    take_loose(&mut de, &mut loose, &mut gathered)?;
                    // Every `<rpc-error>` is kept, warnings included. Which of them
                    // fail the call is `split_reply_errors`' decision.
                    errors.push(std::mem::take(&mut de));
                    hidden.push(std::mem::take(&mut hid));
                    cut.push((error_start, after));
                } else if in_error {
                    // Only the element that opened the field closes it. Any other
                    // end tag belongs to markup nested inside, and the field goes on.
                    let closes = cur_field
                        .as_ref()
                        .is_some_and(|open| open.nested == 0 && open.name == name);
                    if closes {
                        if let Some(mut open) = cur_field.take() {
                            let value = if matches!(open.field, Field::Info) {
                                open.flush_info(&mut cur, &mut gathered)?;
                                // The ` · ` between each two parts (0.8.0).
                                gathered.take(" · ".len() * open.parts.len().saturating_sub(1))?;
                                (open.parts.join(" · "), std::mem::take(&mut open.hidden))
                            } else {
                                open.value(&cur)
                            };
                            set_field(&mut de, &mut hid, &open, value, &mut gathered)?;
                            de.other.append(&mut within_field);
                        }
                    } else if let Some(open) = cur_field.as_mut() {
                        let closing = open.nested;
                        open.nested = open.nested.saturating_sub(1);
                        if matches!(open.field, Field::Info)
                            && open.path.last().is_some_and(|n| n.as_bytes() == name)
                        {
                            open.flush_info(&mut cur, &mut gathered)?;
                            open.path.pop();
                        }
                        open.close_inside(closing, &cur);
                    }
                } else {
                    let had_child = outside.pop().unwrap_or(true);
                    if !had_child && !local_eq(name, b"ok") && !local_eq(name, b"rpc-reply") {
                        more = true;
                    }
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(NetconfError::protocol_with(
            "rpc-reply: incomplete XML (unclosed elements at EOF)",
            xml,
        ));
    }
    // A fatal `<rpc-error>` is reported as such whatever wrapped it — the error is
    // the more specific answer, and a device that sends one has told us what is
    // wrong. The rest of the reply goes with it; a reply that succeeds is handed
    // over whole, so its rest is not cut out.
    if errors.iter().any(is_fatal) {
        let rest = more.then(|| without(xml, &cut));
        return Ok(ReplyRead {
            errors,
            rest,
            hidden,
        });
    }
    match root_seen {
        Some(root) if local_eq(&root, b"rpc-reply") => Ok(ReplyRead {
            errors,
            rest: None,
            hidden,
        }),
        // The root's name goes into the text, and the document with it (0.5.13).
        Some(root) => Err(NetconfError::protocol_with(
            format!(
                "reply is not an <rpc-reply> but a <{}> — refusing to read it as one",
                quoted(filter, &String::from_utf8_lossy(&root))
            ),
            xml,
        )),
        None => Err(NetconfError::protocol_with(
            "reply contains no elements at all",
            xml,
        )),
    }
}

/// Text inside an `<rpc-error>` and outside every element in it, kept as an entry
/// of its own in `other` under the name `#text` (0.5.13). The entry and its name are
/// counted in `gathered` (0.8.0); the text was counted as it was read.
fn take_loose(
    de: &mut DeviceError,
    loose: &mut String,
    gathered: &mut Gathered<'_>,
) -> Result<(), NetconfError> {
    let t = loose.trim();
    if !t.is_empty() {
        gathered.take(OTHER_ENTRY_COST + "#text".len())?;
        // As the device wrote it: `ReplyRead::finish` filters it, then makes it
        // printable.
        de.other.push(("#text".to_string(), t.to_string()));
    }
    loose.clear();
    Ok(())
}

/// `xml` with every range in `cut` taken out. The ranges are in order and do not
/// overlap.
fn without(xml: &str, cut: &[(usize, usize)]) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut from = 0;
    for &(start, end) in cut {
        out.push_str(xml.get(from..start).unwrap_or_default());
        from = end;
    }
    out.push_str(xml.get(from..).unwrap_or_default());
    out
}

/// The server's `<session-id>` from its `<hello>`.
///
/// RFC 6241 §8.1 makes it mandatory in the server's hello, and it is the only way
/// a client can name its own session — to `<kill-session>` it later, or simply to
/// put it in a log line beside the device's own. It used to be parsed past and
/// dropped, so a consumer had no way to obtain it at all.
///
/// `None` if the element is absent or not a number; that is the device deviating,
/// and it is not worth refusing the session over. A number is what RFC 6241's
/// `unsignedInt` writes (0.5.11): decimal digits, no sign, no leading zero, at most
/// 4294967295. `007`, `+7` and `" 7 "` used to be read as 7; they are `None` now,
/// as the same reader says everywhere a number from the device is read. The
/// whitespace XML allows around an element's content is still trimmed.
pub fn hello_session_id(xml: &str) -> Option<u64> {
    let mut reader = Reader::from_str(xml);
    let mut in_id = false;
    let mut cur = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) if local_eq(e.local_name().as_ref().as_bytes(), b"session-id") => {
                in_id = true;
                cur.clear();
            }
            Ok(Event::Text(t)) if in_id => {
                cur.push_str(&t);
            }
            Ok(Event::End(e)) if local_eq(e.local_name().as_ref().as_bytes(), b"session-id") => {
                return strict_u32(cur.trim()).map(u64::from);
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Extract the `message-id` attribute from the first `<rpc-reply>` element.
/// `None` if the attribute is absent: Junos leaves it out now and then, and we
/// tolerate that quirk rather than failing. Used to correlate replies.
///
/// A `message-id` that is present but not a number is also `None` here — and a
/// number is what this crate writes into a request (0.5.11): decimal digits, no
/// sign, no whitespace, no leading zero, anything a `u64` holds. `007` is not 7. The session does not read
/// the attribute as a number at all: it compares the text with the one it sent,
/// byte for byte, and tolerates only one that is absent.
pub fn reply_message_id(xml: &str) -> Option<u64> {
    let tag = first_rpc_reply(xml)?;
    let attr = tag
        .attributes()
        .flatten()
        .find(|attr| local_eq(attr.key.local_name().as_ref().as_bytes(), b"message-id"))?;
    strict_u64(&attr.value)
}

/// What the first `<rpc-reply>` says of its `message-id` — see
/// [`reply_message_id_raw`].
pub(crate) enum ReplyMessageId {
    /// The tag's attributes all read and none is `message-id` — the Junos quirk we
    /// tolerate — or the reader finds no `<rpc-reply>`.
    Absent,
    /// The attribute's text as the device wrote it, whether or not it is a number.
    Read(String),
    /// An attribute of the tag cannot be read (0.7.0), so whether a `message-id` is
    /// among them cannot be told.
    Unreadable,
}

/// The `message-id` attribute of the first `<rpc-reply>`, as the device wrote it.
///
/// [`Absent`](ReplyMessageId::Absent) is the Junos quirk we tolerate.
/// [`Read`](ReplyMessageId::Read) is the raw text whether or not it is a number,
/// so a caller can tell a `message-id` that is missing from one that is there and
/// malformed. Collapsing the two let a malformed id pass as a missing one, and a
/// missing one is let through.
///
/// An attribute of the tag that the XML reader cannot read — a value without
/// quotes, an attribute written twice — is
/// [`Unreadable`](ReplyMessageId::Unreadable) (0.7.0), not absent: once one cannot
/// be read, it cannot be told whether a `message-id` is there.
pub(crate) fn reply_message_id_raw(xml: &str) -> ReplyMessageId {
    let Some(tag) = first_rpc_reply(xml) else {
        return ReplyMessageId::Absent;
    };
    let mut found = None;
    for attr in tag.attributes() {
        let Ok(attr) = attr else {
            return ReplyMessageId::Unreadable;
        };
        if found.is_none() && local_eq(attr.key.local_name().as_ref().as_bytes(), b"message-id") {
            found = Some(attr.value.into_owned());
        }
    }
    match found {
        Some(raw) => ReplyMessageId::Read(raw),
        None => ReplyMessageId::Absent,
    }
}

/// The start tag of the first `<rpc-reply>` in `xml`; `None` when the reader finds
/// none before the end or an error.
fn first_rpc_reply(xml: &str) -> Option<BytesStart<'_>> {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if local_eq(e.local_name().as_ref().as_bytes(), b"rpc-reply") =>
            {
                return Some(e);
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Extract the diff text itself from a `show | compare` reply — the content of
/// `<configuration-output>`. This is **deterministic**, unlike the raw
/// `<rpc-reply>`, which carries a per-call `message-id`, so it is what the drift
/// comparison in compare-then-commit rests on.
///
/// An empty element — `<configuration-output/>`, or one holding only whitespace —
/// is `""`: the device answered, and the diff is empty. A reply with **no**
/// `<configuration-output>` is [`NetconfError::Protocol`] (0.5.7): the device has
/// not said what the diff is, and an absent answer is not an empty one. It used to
/// read as `""` too, so a reply holding only `<ok/>`, or only warnings, passed the
/// drift check as «no change» and the candidate was committed.
///
/// What a `Protocol` error quotes of the document, and the document it carries, are
/// redacted with [`redact_secrets`](crate::redact::redact_secrets): no policy is
/// bound here (0.5.13; the document it carries since 0.7.0).
pub fn extract_compare_diff(xml: &str) -> Result<String, NetconfError> {
    compare_diff(xml, &no_policy).map_err(without_policy)
}

/// [`extract_compare_diff`], with what a `Protocol` error quotes of the document
/// through `filter` (0.5.13).
pub(crate) fn compare_diff(xml: &str, filter: Filter<'_>) -> Result<String, NetconfError> {
    let mut reader = Reader::from_str(xml);
    let mut present = false;
    let mut in_output = false;
    let mut out = String::new();
    loop {
        match reader.read_event() {
            Err(e) => {
                return Err(NetconfError::protocol_with(
                    format!(
                        "compare XML parse error: {}",
                        quoted(filter, &e.to_string())
                    ),
                    xml,
                ));
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(e))
                if local_eq(e.local_name().as_ref().as_bytes(), b"configuration-output") =>
            {
                present = true;
                in_output = true;
            }
            Ok(Event::Empty(e))
                if local_eq(e.local_name().as_ref().as_bytes(), b"configuration-output") =>
            {
                present = true;
            }
            Ok(Event::End(e))
                if local_eq(e.local_name().as_ref().as_bytes(), b"configuration-output") =>
            {
                in_output = false;
            }
            Ok(Event::Text(t)) if in_output => {
                out.push_str(&t.xml10_content());
            }
            Ok(Event::GeneralRef(r)) if in_output => {
                out.push_str(&resolve_entity(&r, filter).map_err(|e| e.about(xml))?);
            }
            Ok(Event::GeneralRef(r)) => {
                resolve_entity(&r, filter).map_err(|e| e.about(xml))?;
            }
            Ok(Event::CData(t)) if in_output => {
                // Some devices put the diff in CDATA. Without this the diff would come
                // back empty, and the drift check would read «no change» and commit
                // something nobody saw.
                out.push_str(&t);
            }
            _ => {}
        }
    }
    // Absent is not empty (finding B2, Roger 2026-09-26: netconf reports what it
    // gets from the device, without judgement of its own). An empty element is the
    // device saying the diff is empty. No element is the device not saying — and
    // reading that as «no change» is a judgement this crate does not make.
    if !present {
        // What the device sent instead goes with it (0.5.13).
        return Err(NetconfError::protocol_with(
            "compare reply has no <configuration-output> — the device did not say what \
             the diff is, and an absent diff is not an empty one",
            xml,
        ));
    }
    Ok(out.trim().to_string())
}

#[derive(Clone, Copy)]
enum Field {
    Type,
    Tag,
    Severity,
    Path,
    Message,
    AppTag,
    Info,
    /// A child of `<rpc-error>` that is none of the above, kept by its name in
    /// `other` (0.5.13).
    Other,
}

fn field_of(name: &[u8]) -> Option<Field> {
    match name {
        b"error-type" => Some(Field::Type),
        b"error-tag" => Some(Field::Tag),
        b"error-severity" => Some(Field::Severity),
        b"error-path" => Some(Field::Path),
        b"error-message" => Some(Field::Message),
        b"error-app-tag" => Some(Field::AppTag),
        // `error-info` wraps free-form children. We take its text with the names of
        // the elements it stands in (0.5.13): the specific cause Junos puts in
        // `<bad-element>` is the point, and the name says what the text is.
        // Modelling the shape further would be guessing at a structure the standard
        // leaves open.
        b"error-info" | b"bad-element" | b"bad-attribute" => Some(Field::Info),
        _ => None,
    }
}

/// Put `v`, the text of the field `open` that has closed, where it belongs in `de`,
/// and the parts of it to hide where they belong in `hid` (0.8.0). An entry that goes
/// into `other`, and its name, are counted in `gathered` (0.8.0); the text was counted
/// as it was read.
fn set_field(
    de: &mut DeviceError,
    hid: &mut Hidden,
    open: &OpenField,
    (v, parts): (String, Vec<std::ops::Range<usize>>),
    gathered: &mut Gathered<'_>,
) -> Result<(), NetconfError> {
    let f = open.field;
    // A child that is not a known field is kept by its name, made printable like
    // the fields; what the device wrote in it is kept as written here, and
    // `ReplyRead::finish` redacts it under the session's policy, as a reply is,
    // before it makes it printable (0.5.13).
    if let Field::Other = f {
        gathered.take(OTHER_ENTRY_COST + open.name.len())?;
        if !parts.is_empty() {
            hid.other.push((de.other.len(), parts));
        }
        de.other
            .push((printable(&String::from_utf8_lossy(&open.name)), v));
        return Ok(());
    }
    // Sanitising the output: Junos often echoes the offending configuration line in
    // `<error-message>` and `<error-path>`, and a `DeviceError` ends up in the
    // consumer's error text and log. Secrets must not travel that way, and neither
    // may a control character (0.5.11): every field is made printable, so the
    // device's text stays on its own line and shows what it holds. Every field is
    // kept as the device wrote it here; `ReplyRead::finish` filters it under the
    // session's policy and then makes it printable (0.5.13). The filter reads the
    // text taken out of the field's markup, not the markup, so the text that stood
    // inside a secret element — `<authentication-key>` as a child here, or inside
    // the message — is handed to it as parts to hide beside what it hides, when the
    // text is filtered (0.8.0). `error-type`, `-tag` and `-severity` are meant to be
    // fixed values, but nothing makes the device keep to that, so they pass the
    // filter like the rest.
    let (slot, index) = match f {
        Field::Type => (&mut de.error_type, 0),
        Field::Tag => (&mut de.tag, 1),
        Field::Severity => (&mut de.severity, 2),
        Field::Path => (&mut de.path, 3),
        Field::Message => (&mut de.message, 4),
        Field::AppTag => (&mut de.app_tag, 5),
        Field::Info => (&mut de.info, 6),
        Field::Other => return Ok(()),
    };
    // A field the device sent again: the first stays where it is, and this one is
    // kept by its name in `other`, as the device wrote it — `ReplyRead::finish`
    // filters it and makes it printable (0.5.13). It used to overwrite the first.
    if slot.is_some() {
        gathered.take(OTHER_ENTRY_COST + open.name.len())?;
        if !parts.is_empty() {
            hid.other.push((de.other.len(), parts));
        }
        de.other
            .push((printable(&String::from_utf8_lossy(&open.name)), v));
        return Ok(());
    }
    *slot = Some(v);
    hid.fields[index] = parts;
    Ok(())
}

/// Whether the local name of an element or an attribute — its name without a
/// namespace prefix — is `want`.
///
/// It is one comparison, and it is a function on purpose: a place that asks
/// whether an element or an attribute is a given one asks it here where it can,
/// so the rule stands in one place — the name is compared whole, as bytes, and a
/// namespace is not looked at. Not every comparison of names fits it: a name
/// against another name, a look-up in a list or a `match` over several names,
/// and the read filter's own tag reader compare in their own way.
pub(crate) fn local_eq(name: &[u8], want: &[u8]) -> bool {
    name == want
}
