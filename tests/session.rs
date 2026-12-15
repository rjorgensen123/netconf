// SPDX-License-Identifier: MIT OR Apache-2.0
//! Session tests over the mock transport: hello exchange, framing selection
//! and RPC — all without a network.

use netconf::NetconfSession;
use netconf::framing::{Framing, encode};
use netconf::mock::MockTransport;
use netconf::rpc;

fn hello(offer_1_1: bool) -> Vec<u8> {
    let extra = if offer_1_1 {
        format!("<capability>{}</capability>", rpc::BASE_1_1)
    } else {
        String::new()
    };
    let xml = format!(
        "<hello xmlns=\"{0}\"><capabilities>\
         <capability>{0}</capability>{extra}\
         </capabilities></hello>",
        rpc::BASE_1_0
    );
    encode(Framing::Eom, xml.as_bytes())
}

#[tokio::test]
async fn eom_only_peer_stays_eom() {
    let t = MockTransport::new(vec![hello(false)]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    // The peer did not announce 1.1, so the session must use EOM.
    assert_eq!(s.framing(), Framing::Eom);
    assert!(s.capabilities().iter().any(|c| c == rpc::BASE_1_0));
}

#[tokio::test]
async fn both_1_1_negotiates_chunked() {
    let t = MockTransport::new(vec![hello(true)]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    assert_eq!(s.framing(), Framing::Chunked);
    assert!(s.capabilities().iter().any(|c| c == rpc::BASE_1_1));
}

#[tokio::test]
async fn client_not_offering_1_1_stays_eom() {
    // The peer offers 1.1 but the client does not, so EOM it is.
    let t = MockTransport::new(vec![hello(true)]);
    let s = NetconfSession::establish(t, false).await.unwrap();
    assert_eq!(s.framing(), Framing::Eom);
}

#[tokio::test]
async fn rpc_roundtrip_over_chunked() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><data><foo>bar</foo></data></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![
        hello(true),
        encode(Framing::Chunked, reply.as_bytes()),
    ]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    assert_eq!(s.framing(), Framing::Chunked);
    let out = s.rpc("<get-configuration/>").await.unwrap();
    assert!(out.contains("<foo>bar</foo>"));
}

#[tokio::test]
async fn rpc_error_maps_to_device_error() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><rpc-error>\
         <error-type>application</error-type>\
         <error-tag>operation-failed</error-tag>\
         <error-severity>error</error-severity>\
         <error-message>configuration check-out failed</error-message>\
         </rpc-error></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    let err = s.rpc("<commit/>").await.unwrap_err();
    match err {
        netconf::NetconfError::Device(d) => {
            assert_eq!(d.tag.as_deref(), Some("operation-failed"));
            assert!(d.message.as_deref().unwrap().contains("check-out failed"));
        }
        other => panic!("expected a Device error, got {other:?}"),
    }
}

#[tokio::test]
async fn recv_closed_before_hello_is_transport_error() {
    // Empty queue means recv yields empty Bytes: a transport error, not a
    // panic and not a hang.
    let t = MockTransport::new(vec![]);
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::Transport(_)) => {}
        Err(other) => panic!("expected a Transport error, got {other:?}"),
        Ok(_) => panic!("expected an error, but establishing succeeded"),
    }
}

/// Bytes after the hello are not carried into chunked framing and misread there.
///
/// The hello is always end-of-message framed, and the session switches to chunked
/// only once both sides have announced 1.1. Anything the device sent after its
/// hello, in the same read, was framed for the mode being left; it used to be kept
/// in the buffer and parsed as chunked.
#[tokio::test]
async fn data_after_the_hello_stops_a_switch_to_chunked() {
    let mut chunk = hello(true);
    chunk.extend_from_slice(b"<unexpected/>]]>]]>");
    let t = MockTransport::new(vec![chunk]);
    // The data goes with the error (0.5.13).
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert!(detail.contains("after the hello"), "{detail}");
            assert_eq!(received.as_deref(), Some("<unexpected/>]]>]]>"));
        }
        Err(other) => panic!("expected a Protocol error, got {other:?}"),
        Ok(_) => panic!("establishing should have been refused"),
    }
}

/// Whitespace after the hello is not data. A device may send a line ending there,
/// and the chunked reader already skips it; refusing it would refuse real devices.
#[tokio::test]
async fn whitespace_after_the_hello_is_tolerated() {
    let mut chunk = hello(true);
    chunk.extend_from_slice(b"\r\n");
    let s = NetconfSession::establish(MockTransport::new(vec![chunk]), true)
        .await
        .expect("whitespace after the hello must be tolerated");
    assert_eq!(s.framing(), Framing::Chunked);
}

/// **A reply must answer the request that was sent.**
///
/// `message-id` was written into every request and then never looked at, so
/// whatever arrived on the channel was taken as the answer — a late reply to an
/// earlier RPC, or something the device volunteered. In a compare-then-commit
/// sequence that means approving one diff and committing against another.
#[tokio::test]
async fn a_reply_for_a_different_request_is_refused() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"99\"><data/></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    // The reply goes with the error, not only its id (0.5.13).
    match s.rpc("<get-configuration/>").await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert!(
                detail.contains("99"),
                "the message must name what arrived: {detail}"
            );
            assert!(detail.contains("does not match"), "{detail}");
            assert_eq!(received.as_deref(), Some(reply.as_str()));
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
}

/// The matching case goes through, and so does a reply with no `message-id` at
/// all — Junos omits it on some replies, and refusing those would break ordinary
/// use for no gain.
#[tokio::test]
async fn a_matching_or_absent_message_id_is_accepted() {
    for tail in ["message-id=\"1\"", ""] {
        let reply = format!(
            "<rpc-reply xmlns=\"{}\" {tail}><data><ok/></data></rpc-reply>",
            rpc::BASE_1_0
        );
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.rpc("<get-configuration/>")
            .await
            .unwrap_or_else(|e| panic!("«{tail}» should be accepted: {e:?}"));
    }
}

/// A `message-id` that is present but not the request's is refused, not read as
/// absent — whatever it holds.
///
/// Only an absent `message-id` is the tolerated Junos quirk. A malformed one used
/// to collapse into «absent» and pass, without the check that ties the reply to
/// this request. Then it was read as a number, which took `01`, `+1` and `" 1 "`
/// for the request's 1. The text is now compared byte for byte with the one that
/// was sent: the device echoes the attribute as sent (RFC 6241 §4.1), and nothing
/// written another way is the request's.
#[tokio::test]
async fn a_message_id_that_is_not_the_requests_byte_for_byte_is_refused() {
    for id in ["", "abc", "-1", "1x", "01", "+1", " 1 ", "1\t"] {
        let reply = format!(
            "<rpc-reply xmlns=\"{}\" message-id=\"{id}\"><data><ok/></data></rpc-reply>",
            rpc::BASE_1_0
        );
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        match s.rpc("<get-configuration/>").await {
            Err(netconf::NetconfError::Protocol { detail, .. }) => {
                assert!(detail.contains("does not match"), "«{id}»: {detail}");
                assert!(
                    !detail.contains('\t'),
                    "the device's text is made printable in the error: {detail:?}"
                );
            }
            other => panic!("«{id}»: expected a Protocol error, got {other:?}"),
        }
    }
}

/// **A `message-id` that cannot be read is refused** (0.7.0), not taken for an
/// absent one, which is tolerated.
#[tokio::test]
async fn a_reply_whose_message_id_cannot_be_read_is_refused() {
    let reply = "<rpc-reply message-id=7><ok/></rpc-reply>";
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "the <rpc-reply> has an attribute that cannot be read — its message-id \
                 cannot be checked against the request's (1)"
            );
            assert_eq!(received.as_deref(), Some(reply));
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
}

/// **Any attribute of the `<rpc-reply>` that cannot be read refuses the reply**
/// (0.7.0), also beside a `message-id` that matches: once one cannot be read, it
/// cannot be told whether a `message-id` is there.
#[tokio::test]
async fn an_unreadable_attribute_beside_a_matching_message_id_is_refused() {
    let reply = "<rpc-reply foo=bar message-id=\"1\"><ok/></rpc-reply>";
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "the <rpc-reply> has an attribute that cannot be read — its message-id \
                 cannot be checked against the request's (1)"
            );
            assert_eq!(received.as_deref(), Some(reply));
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
}

/// **A session id is read as RFC 6241 writes an `unsignedInt`.** `007`, `+7` and a
/// signed or non-decimal form used to be read as a number; now the device has sent
/// no usable id, which is tolerated as before.
#[tokio::test]
async fn a_session_id_written_another_way_is_not_a_number() {
    for id in ["007", "+7", "-7", "7a", "4294967296"] {
        let xml = format!(
            "<hello xmlns=\"{0}\"><session-id>{id}</session-id>\
             <capabilities><capability>{0}</capability></capabilities></hello>",
            rpc::BASE_1_0
        );
        let t = MockTransport::new(vec![encode(Framing::Eom, xml.as_bytes())]);
        let s = NetconfSession::establish(t, true).await.unwrap();
        assert_eq!(s.session_id(), None, "«{id}»");
    }
}

/// **The device's session id is available to the caller.**
///
/// RFC 6241 §8.1 makes `<session-id>` mandatory in the server's hello, and it is
/// how a client names its own session — to kill it later, or to put it in a log
/// line beside the device's own. It used to be parsed past and dropped.
#[tokio::test]
async fn the_session_id_from_hello_is_kept() {
    let xml = format!(
        "<hello xmlns=\"{0}\"><session-id>4321</session-id>\
         <capabilities><capability>{0}</capability></capabilities></hello>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![encode(Framing::Eom, xml.as_bytes())]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    assert_eq!(s.session_id(), Some(4321));
}

/// A device that sends no session id is not refused over it.
#[tokio::test]
async fn a_hello_without_a_session_id_is_still_accepted() {
    let t = MockTransport::new(vec![hello(false)]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    assert_eq!(s.session_id(), None);
}

/// **`close()` waits for the reply before tearing the transport down.**
///
/// It used to send `<close-session/>` and close immediately, which is an abrupt
/// disconnect from the device's point of view and loses whatever it had to say.
#[tokio::test]
async fn close_reads_the_reply_before_disconnecting() {
    let reply = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let (t, log) =
        MockTransport::recording(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    s.close().await.unwrap();
    let sent = String::from_utf8_lossy(&log.lock().unwrap()).into_owned();
    assert!(sent.contains("<close-session/>"), "{sent}");
}

/// **Warnings come back.** A reply whose only `<rpc-error>`s are warnings is a
/// success, and the warnings are kept for `take_warnings` — in order, and handed
/// over once. They used to be dropped.
#[tokio::test]
async fn warnings_on_a_successful_reply_are_kept_for_the_caller() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><rpc-error>\
         <error-severity>warning</error-severity><error-message>no effect</error-message>\
         </rpc-error><ok/></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.rpc("<commit-configuration/>")
        .await
        .expect("warnings alone are a success");
    let warnings = s.take_warnings();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].message.as_deref(), Some("no effect"));
    assert!(s.take_warnings().is_empty(), "handed over once");
}

/// An unknown entity in the hello is refused wherever it stands, not only inside a
/// `<capability>`.
#[tokio::test]
async fn a_hello_with_an_unknown_entity_outside_a_capability_is_refused() {
    let xml = format!(
        "<hello xmlns=\"{0}\"><session-id>1</session-id>&nbsp;\
         <capabilities><capability>{0}</capability></capabilities></hello>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![encode(Framing::Eom, xml.as_bytes())]);
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("&nbsp;"), "{detail}")
        }
        Err(other) => panic!("expected a Protocol error, got {other:?}"),
        Ok(_) => panic!("expected a Protocol error, got a session"),
    }
}

/// A transport that hands out its pieces and then fails with `end`, standing in for
/// a device that stops part-way through a message.
struct StopsWith {
    inbound: std::collections::VecDeque<Vec<u8>>,
    end: fn() -> netconf::NetconfError,
}

#[async_trait::async_trait]
impl netconf::NetconfTransport for StopsWith {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        unreachable!("built directly and handed to establish")
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), netconf::NetconfError> {
        Ok(())
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        match self.inbound.pop_front() {
            Some(piece) => Ok(piece.into()),
            None => Err((self.end)()),
        }
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        Ok(Default::default())
    }
}

/// **A message cut off by a timeout, or by the device closing, goes with the
/// error** (0.5.13), redacted as a reply is. The error used to be the bare
/// `Timeout("rpc-recv")`, or `peer closed before a complete message`, with what had
/// arrived left behind in the de-framer.
#[tokio::test]
async fn an_incomplete_message_goes_with_a_timeout_and_a_close() {
    use netconf::{NetconfError, TransportError};
    let partial = "<rpc-reply message-id=\"1\"><configuration><system><root-authentication>\
                   <encrypted-password>$6$leak</encrypted-password>";
    let pieces = || vec![hello(false), partial.as_bytes().to_vec()];

    let t = StopsWith {
        inbound: pieces().into(),
        end: || NetconfError::Timeout {
            op: "rpc-recv",
            limit: std::time::Duration::ZERO,
            during: String::new(),
            partial: String::new(),
            stderr: "commit: database locked".into(),
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Timeout {
            op,
            partial: held,
            stderr,
            ..
        }) => {
            assert_eq!(op, "rpc-recv");
            assert!(held.contains("<system><root-authentication>"), "{held}");
            assert!(!held.contains("$6$leak"), "a secret leaked: {held}");
            // What the device wrote on stderr stays with the timeout (0.7.0).
            assert_eq!(stderr, "commit: database locked");
        }
        other => panic!("expected a Timeout, got {other:?}"),
    }

    // The mock's empty read is the device closing.
    let t = MockTransport::new(pieces());
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Transport(TransportError::Closed {
            detail,
            partial: held,
            ..
        })) => {
            assert!(
                detail.contains("peer closed before a complete message"),
                "{detail}"
            );
            assert!(held.contains("<system><root-authentication>"), "{held}");
            assert!(!held.contains("$6$leak"), "a secret leaked: {held}");
        }
        other => panic!("expected Closed, got {other:?}"),
    }
}

/// A chunked reply cut off after two chunks, as the device wrote them: `head`, then
/// `tail` in a chunk whose header announces `more` bytes beyond it that never come.
/// No end-of-chunks marker follows.
fn two_chunks(head: &str, tail: &str, more: usize) -> Vec<Vec<u8>> {
    vec![
        format!("\n#{}\n{head}", head.len()).into_bytes(),
        format!("\n#{}\n{tail}", tail.len() + more).into_bytes(),
    ]
}

/// The part of a reply before a chunk boundary that splits an `authentication-key`
/// value, and the part after it.
const KEY_HEAD: &str =
    "<rpc-reply message-id=\"1\"><configuration-text>\nsystem {\n    authentication-key \"$9$Abc";
const KEY_TAIL: &str = "Def123\"; ## SECRET-DATA\n    host-name r1;\n";

/// **What arrived of a chunked reply cut off by a close is filtered without its chunk
/// headers** (0.8.0). A chunk header is a line of its own wherever the device split
/// the message, and the filter reads line by line, so a value a chunk boundary split
/// lost only its head to the filter.
#[tokio::test]
async fn a_chunked_reply_cut_off_by_a_close_is_filtered_without_its_chunk_headers() {
    use netconf::{NetconfError, TransportError};
    let mut pieces = vec![hello(true)];
    pieces.extend(two_chunks(KEY_HEAD, KEY_TAIL, 0));
    let mut s = NetconfSession::establish(MockTransport::new(pieces), true)
        .await
        .unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    let e = s.rpc("<get-configuration/>").await.unwrap_err();
    let (text, debug) = (e.to_string(), format!("{e:?}"));
    let NetconfError::Transport(TransportError::Closed { partial, .. }) = e else {
        panic!("expected Closed, got {text}");
    };
    for shown in [&partial, &text, &debug] {
        assert!(!shown.contains("Def123"), "a secret leaked: {shown}");
    }
    assert!(
        partial.contains(&format!("authentication-key {}", netconf::REDACTED)),
        "{partial}"
    );
    assert!(!partial.contains("\n#"), "a chunk header: {partial}");
}

/// **What arrived of a chunked reply cut off by a timeout is filtered without its
/// chunk headers** (0.8.0), as after a close: here a `set` line whose `secret` value
/// a chunk boundary splits, in a chunk whose data had not all come.
#[tokio::test]
async fn a_chunked_reply_cut_off_by_a_timeout_is_filtered_without_its_chunk_headers() {
    use netconf::NetconfError;
    let head = "<rpc-reply message-id=\"1\"><configuration-set>\n\
                set system radius-server 192.0.2.1 secret \"$9$Ab";
    let tail = "cd7XyZ\"\nset system host-name r1\n";
    let mut pieces = vec![hello(true)];
    pieces.extend(two_chunks(head, tail, 64));
    let t = StopsWith {
        inbound: pieces.into(),
        end: || NetconfError::Timeout {
            op: "rpc-recv",
            limit: std::time::Duration::ZERO,
            during: String::new(),
            partial: String::new(),
            stderr: String::new(),
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    let e = s.rpc("<get-configuration/>").await.unwrap_err();
    let (text, debug) = (e.to_string(), format!("{e:?}"));
    let NetconfError::Timeout { partial, .. } = e else {
        panic!("expected a Timeout, got {text}");
    };
    for shown in [&partial, &text, &debug] {
        assert!(!shown.contains("cd7XyZ"), "a secret leaked: {shown}");
    }
    assert!(
        partial.contains(&format!("secret {}", netconf::REDACTED)),
        "{partial}"
    );
    assert!(!partial.contains("\n#"), "a chunk header: {partial}");
}

/// **Under `allow_secrets`, what arrived of a chunked reply is its content, joined**
/// (0.8.0): the chunks' data without their headers, the data of the chunk that had
/// not all come included, and the value a chunk boundary split whole.
#[tokio::test]
async fn a_chunked_reply_cut_off_comes_joined_under_allow_secrets() {
    use netconf::{NetconfError, TransportError};
    let mut pieces = vec![hello(true)];
    pieces.extend(two_chunks(KEY_HEAD, KEY_TAIL, 16));
    let mut s = NetconfSession::establish(MockTransport::new(pieces), true)
        .await
        .unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor().allow_secrets());
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Transport(TransportError::Closed { partial, .. })) => {
            assert_eq!(partial, format!("{KEY_HEAD}{KEY_TAIL}"))
        }
        other => panic!("expected Closed, got {other:?}"),
    }
}

/// **A chunked buffer with no content in it yet goes with the error as it stands**
/// (0.8.0): a chunk header with none of its data, or only whitespace. Without the
/// framing it would be empty, and a `close()` the device does not answer would pass
/// for a clean end.
#[tokio::test]
async fn an_unanswered_close_with_no_content_buffered_is_still_a_failure() {
    use netconf::{NetconfError, TransportError};
    for buffered in ["\n#5\n", "\r\n\t"] {
        let pieces = vec![hello(true), buffered.as_bytes().to_vec()];
        let s = NetconfSession::establish(MockTransport::new(pieces), true)
            .await
            .unwrap();
        match s.close().await {
            Err(NetconfError::CloseFailed { error, .. }) => match *error {
                NetconfError::Transport(TransportError::Closed { partial, .. }) => {
                    assert_eq!(partial, buffered)
                }
                other => panic!("{buffered:?}: expected Closed inside, got {other:?}"),
            },
            other => panic!("{buffered:?}: expected CloseFailed, got {other:?}"),
        }
    }
}

/// **A timeout after a chunk header with none of its data carries the header**
/// (0.8.0): a message had begun, so `partial` is not empty.
#[tokio::test]
async fn a_timeout_after_a_chunk_header_with_no_data_carries_the_header() {
    use netconf::NetconfError;
    let t = StopsWith {
        inbound: vec![hello(true), b"\n#5\n".to_vec()].into(),
        end: || NetconfError::Timeout {
            op: "rpc-recv",
            limit: std::time::Duration::ZERO,
            during: String::new(),
            partial: String::new(),
            stderr: String::new(),
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Timeout { partial, .. }) => assert_eq!(partial, "\n#5\n"),
        other => panic!("expected a Timeout, got {other:?}"),
    }
}

/// **A hello the session cannot use goes with the error** (0.5.13): one with no
/// capabilities, and one that is not UTF-8, every byte written out.
#[tokio::test]
async fn a_hello_that_cannot_be_used_goes_with_the_error() {
    let no_caps = "<hello><session-id>4</session-id></hello>";
    let t = MockTransport::new(vec![encode(Framing::Eom, no_caps.as_bytes())]);
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert!(detail.contains("without capabilities"), "{detail}");
            assert_eq!(received.as_deref(), Some(no_caps));
        }
        Err(other) => panic!("expected a Protocol error, got {other:?}"),
        Ok(_) => panic!("expected a Protocol error, got a session"),
    }

    let t = MockTransport::new(vec![encode(Framing::Eom, b"<hello>\xff</hello>")]);
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert!(detail.contains("not valid UTF-8"), "{detail}");
            assert_eq!(received.as_deref(), Some("<hello>\\xFF</hello>"));
        }
        Err(other) => panic!("expected a Protocol error, got {other:?}"),
        Ok(_) => panic!("expected a Protocol error, got a session"),
    }
}

/// A transport that hands out its pieces, and whose `take_stderr` hands over
/// `stderr` once.
struct HandsOverStderr {
    inbound: std::collections::VecDeque<Vec<u8>>,
    stderr: Option<String>,
}

#[async_trait::async_trait]
impl netconf::NetconfTransport for HandsOverStderr {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        unreachable!("built directly and handed to establish")
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), netconf::NetconfError> {
        Ok(())
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        Ok(self.inbound.pop_front().unwrap_or_default().into())
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        Ok(Default::default())
    }
    fn take_stderr(&mut self) -> Option<String> {
        self.stderr.take()
    }
}

/// **A hello that cannot be used comes with what the transport hands over from
/// stderr, around the error, for any transport** (0.8.0); the error inside is
/// redacted as it would have been.
#[tokio::test]
async fn an_unusable_hello_comes_with_what_any_transport_hands_over_from_stderr() {
    let no_caps =
        "<hello><!-- authentication-key \"$9$leak\" --><session-id>4</session-id></hello>";
    let t = HandsOverStderr {
        inbound: vec![encode(Framing::Eom, no_caps.as_bytes())].into(),
        stderr: Some("netconf: no capabilities to offer".into()),
    };
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::WithStderr { stderr, error }) => {
            assert_eq!(stderr, "netconf: no capabilities to offer");
            match *error {
                netconf::NetconfError::Protocol { detail, received } => {
                    assert_eq!(detail, "hello without capabilities");
                    let received = received.expect("the hello");
                    assert!(!received.contains("$9$leak"), "a secret leaked: {received}");
                    assert!(received.contains(netconf::REDACTED), "{received}");
                }
                other => panic!("expected a Protocol error inside, got {other:?}"),
            }
        }
        Err(other) => panic!("expected WithStderr, got {other:?}"),
        Ok(_) => panic!("expected an error, got a session"),
    }
}

/// **A reply the session cannot read goes with the error** (0.5.13) — here one
/// that is not UTF-8 — and through the session's filter: redacted unless the policy
/// lets secrets through, as the reply itself would have been.
#[tokio::test]
async fn a_reply_that_cannot_be_read_goes_with_the_error_through_the_filter() {
    let reply = b"<rpc-reply message-id=\"1\"><encrypted-password>$6$leak</encrypted-password>\xff\
                  </rpc-reply>";
    for (policy, shows_secret) in [
        (None, false),
        (
            Some(netconf::ConfigPolicy::with_default_floor().allow_secrets()),
            true,
        ),
    ] {
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply)]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        if let Some(p) = policy {
            s.set_policy(p);
        }
        match s.rpc("<get-configuration/>").await {
            Err(netconf::NetconfError::Protocol { detail, received }) => {
                assert!(detail.contains("not valid UTF-8"), "{detail}");
                let r = received.unwrap_or_default();
                assert!(r.contains("\\xFF"), "{r}");
                assert_eq!(r.contains("$6$leak"), shows_secret, "{r}");
            }
            other => panic!("expected a Protocol error, got {other:?}"),
        }
    }
}

/// **What 0.5.13 added to an `<rpc-error>` goes through the session's filter**, as
/// a reply does: the rest of the reply and the children that are not known fields
/// come with the device's secrets redacted unless the policy lets them through.
#[tokio::test]
async fn the_rest_of_an_rpc_error_reply_goes_through_the_filter() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><load-configuration-results>\
         <rpc-error><error-message>bad</error-message>\
         <statement>authentication-key \"$9$leak1\"</statement></rpc-error>\
         <echo>set protocols ospf authentication-key \"$9$leak2\"</echo>\
         </load-configuration-results></rpc-reply>",
        rpc::BASE_1_0
    );
    for (policy, shows) in [
        (None, false),
        (
            Some(netconf::ConfigPolicy::with_default_floor().allow_secrets()),
            true,
        ),
    ] {
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        if let Some(p) = policy {
            s.set_policy(p);
        }
        match s.rpc("<load-configuration/>").await {
            Err(netconf::NetconfError::Device(d)) => {
                let rest = d.rest.clone().unwrap_or_default();
                assert!(rest.contains("<echo>"), "{rest}");
                assert_eq!(rest.contains("$9$leak2"), shows, "{rest}");
                let statement = &d.other[0];
                assert_eq!(statement.0, "statement");
                assert_eq!(statement.1.contains("$9$leak1"), shows, "{statement:?}");
            }
            other => panic!("expected a Device error, got {other:?}"),
        }
    }
}

/// **A device that refuses `<close-session/>` is reported** (0.5.13), after the
/// transport is closed. The reply used to be read and dropped. A device that
/// answers `<ok/>`, or simply closes, has ended the session, and `close()` is `Ok`.
#[tokio::test]
async fn a_refused_close_session_is_reported() {
    let refusal = format!(
        "<rpc-reply xmlns=\"{}\"><rpc-error><error-tag>operation-failed</error-tag>\
         <error-message>session is busy</error-message></rpc-error></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, refusal.as_bytes())]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, .. }) => match *error {
            netconf::NetconfError::Device(d) => {
                assert_eq!(d.message.as_deref(), Some("session is busy"));
            }
            other => panic!("expected a Device error inside, got {other:?}"),
        },
        other => panic!("expected CloseFailed, got {other:?}"),
    }

    let ok = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, ok.as_bytes())]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    s.close().await.expect("an ok closes the session");

    let t = MockTransport::new(vec![hello(false)]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    s.close()
        .await
        .expect("a device that just closes has ended the session");
}

/// **The text of an `<rpc-error>`'s other children is filtered as the device wrote
/// it, and made printable after.** Made printable first, a line break became the
/// two characters `\n`, and a secret's name at the start of the next line was no
/// longer a word of its own to the filter: the secret went out in `other` while the
/// same text in `message` was redacted. Over several lines, in a child that is not
/// a known field and in text outside every element, under a policy that redacts.
#[tokio::test]
async fn multi_line_text_in_other_is_filtered_before_it_is_made_printable() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\">\
         <rpc-error><error-message>bad</error-message>\
         <statement>[edit system]\nsecret \"s3cr3t-A\";\n\
         pre-shared-key ascii-text \"psk-B\";</statement></rpc-error>\
         <rpc-error><error-severity>warning</error-severity>\
         loose line\nsecret \"s3cr3t-C\";</rpc-error></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    match s.rpc("<get-configuration/>").await {
        Err(netconf::NetconfError::Device(d)) => {
            let (name, statement) = &d.other[0];
            assert_eq!(name, "statement");
            assert!(statement.starts_with("[edit system]\\n"), "{statement}");
            for secret in ["s3cr3t-A", "psk-B"] {
                assert!(!statement.contains(secret), "{secret} leaked: {statement}");
            }
            let (name, loose) = &d.also[0].other[0];
            assert_eq!(name, "#text");
            assert!(loose.starts_with("loose line\\n"), "{loose}");
            assert!(!loose.contains("s3cr3t-C"), "s3cr3t-C leaked: {loose}");
            let text = d.to_string();
            assert!(
                !text.contains("s3cr3t") && !text.contains("psk-B"),
                "{text}"
            );
        }
        other => panic!("expected a Device error, got {other:?}"),
    }
}

/// A transport that hands out its pieces, and fails every send after the first
/// `sends` with a closed connection.
struct SendsThenFails {
    inbound: std::collections::VecDeque<Vec<u8>>,
    sends: usize,
}

#[async_trait::async_trait]
impl netconf::NetconfTransport for SendsThenFails {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        unreachable!("built directly and handed to establish")
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), netconf::NetconfError> {
        if self.sends == 0 {
            return Err(netconf::NetconfError::Transport(
                netconf::TransportError::Io("broken pipe".into()),
            ));
        }
        self.sends -= 1;
        Ok(())
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        Ok(self.inbound.pop_front().unwrap_or_default().into())
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        Ok(Default::default())
    }
}

/// **`close()` reports what goes wrong, and hands over the warnings** (0.5.13).
/// The send, the wait for the reply and the reply itself were ignored, and the
/// warnings the session held were dropped with it. Now the warnings — those not yet
/// taken and those in the reply to `<close-session/>` — come back; a send that
/// fails, a reply that is not one, and a reply left incomplete are errors; and a
/// device that ends the session without a word has still ended it.
#[tokio::test]
async fn close_reports_what_goes_wrong_and_hands_over_the_warnings() {
    let reply = |body: &str| {
        encode(
            Framing::Eom,
            format!("<rpc-reply xmlns=\"{}\">{body}</rpc-reply>", rpc::BASE_1_0).as_bytes(),
        )
    };
    let warning = |m: &str| {
        format!(
            "<rpc-error><error-severity>warning</error-severity>\
             <error-message>{m}</error-message></rpc-error>"
        )
    };

    let t = MockTransport::new(vec![
        hello(false),
        reply(&format!("{}<data/>", warning("from the request"))),
        reply(&format!("{}<ok/>", warning("from the close"))),
    ]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.rpc("<get-configuration/>").await.unwrap();
    let end = s.close().await.expect("the session is closed");
    let said: Vec<_> = end.warnings.iter().map(|w| w.message.as_deref()).collect();
    assert_eq!(said, [Some("from the request"), Some("from the close")]);

    let t = SendsThenFails {
        inbound: vec![hello(false)].into(),
        sends: 1,
    };
    let s = NetconfSession::establish(t, true).await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, .. }) => match *error {
            netconf::NetconfError::Transport(netconf::TransportError::Io(m)) => {
                assert_eq!(m, "broken pipe")
            }
            other => panic!("expected the send's error inside, got {other:?}"),
        },
        other => panic!("expected CloseFailed, got {other:?}"),
    }

    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, b"<hello/>")]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, .. }) => match *error {
            netconf::NetconfError::Protocol { detail, received } => {
                assert!(detail.contains("not an <rpc-reply>"), "{detail}");
                assert_eq!(received.as_deref(), Some("<hello/>"));
            }
            other => panic!("expected a Protocol error inside, got {other:?}"),
        },
        other => panic!("expected CloseFailed, got {other:?}"),
    }

    let t = MockTransport::new(vec![hello(false), b"<rpc-reply><o".to_vec()]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, .. }) => match *error {
            netconf::NetconfError::Transport(netconf::TransportError::Closed {
                partial, ..
            }) => assert_eq!(partial, "<rpc-reply><o"),
            other => panic!("expected Closed with the incomplete reply, got {other:?}"),
        },
        other => panic!("expected CloseFailed, got {other:?}"),
    }

    let t = MockTransport::new(vec![hello(false)]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    assert!(
        s.close()
            .await
            .expect("ended without a word")
            .warnings
            .is_empty()
    );
}

/// **When `close()` fails, the warnings the session held still reach the caller**
/// (0.5.13), in `CloseFailed`. They used to be dropped with the session.
#[tokio::test]
async fn a_failed_close_hands_over_the_warnings_all_the_same() {
    let warned = format!(
        "<rpc-reply xmlns=\"{}\"><rpc-error><error-severity>warning</error-severity>\
         <error-message>held</error-message></rpc-error><data/></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = SendsThenFails {
        inbound: vec![hello(false), encode(Framing::Eom, warned.as_bytes())].into(),
        sends: 2,
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.rpc("<get-configuration/>").await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, end }) => {
            assert!(error.to_string().contains("broken pipe"), "{error}");
            assert_eq!(end.warnings.len(), 1);
            assert_eq!(end.warnings[0].message.as_deref(), Some("held"));
        }
        other => panic!("expected CloseFailed, got {other:?}"),
    }
}

/// **The device's hello is there to read, whole** (0.5.13). The session took the
/// capabilities and the session id out of it and dropped the rest: Junos writes
/// the login's user and class in comments there, and a capability in CDATA, or a
/// session id that is not a number, was lost.
#[tokio::test]
async fn the_devices_hello_is_there_to_read_whole() {
    let hello = format!(
        "<!-- No zombies were killed during the creation of this user interface -->\
         <!-- user ops, class j-super-user -->\
         <hello xmlns=\"{0}\"><capabilities><capability>{0}</capability>\
         <capability><![CDATA[http://xml.juniper.net/netconf/junos/1.0]]></capability>\
         </capabilities><session-id>0042</session-id></hello>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![encode(Framing::Eom, hello.as_bytes())]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    assert_eq!(s.hello(), hello);
    assert!(
        s.capabilities()
            .iter()
            .any(|c| c == "http://xml.juniper.net/netconf/junos/1.0")
    );
    assert_eq!(s.session_id(), None, "not a number as RFC 6241 writes one");
}

/// **A device that ends the session without replying, and says something over SSH
/// as it ends, has not ended it cleanly** (0.5.13): an exit status, an exit signal
/// or a disconnect message is the answer then, and `close()` reports it. With
/// nothing said and nothing incomplete it has ended the session, and `close()` is
/// `Ok`.
#[tokio::test]
async fn a_close_with_something_said_over_ssh_is_not_clean() {
    let t = StopsWith {
        inbound: vec![hello(false)].into(),
        end: || {
            netconf::NetconfError::Transport(netconf::TransportError::Closed {
                detail: "the device closed the netconf subsystem".into(),
                partial: String::new(),
                ssh: Box::new(netconf::error::SshMessages {
                    exit_status: Some(1),
                    ..Default::default()
                }),
            })
        },
    };
    let s = NetconfSession::establish(t, true).await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, .. }) => match *error {
            netconf::NetconfError::Transport(netconf::TransportError::Closed { ssh, .. }) => {
                assert_eq!(ssh.exit_status, Some(1))
            }
            other => panic!("expected Closed with the exit status inside, got {other:?}"),
        },
        other => panic!("expected CloseFailed, got {other:?}"),
    }
}

/// A transport that hands out its pieces, then ends the read with a `Closed` whose
/// `ssh.stderr` is `wrote` — a device that closes the channel instead of answering
/// `<close-session/>` — and when it is closed returns `at_close`.
struct ClosesHavingWritten {
    inbound: std::collections::VecDeque<Vec<u8>>,
    wrote: &'static str,
    at_close: fn() -> Result<netconf::error::SshMessages, netconf::NetconfError>,
}

#[async_trait::async_trait]
impl netconf::NetconfTransport for ClosesHavingWritten {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        unreachable!("built directly and handed to establish")
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), netconf::NetconfError> {
        Ok(())
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        match self.inbound.pop_front() {
            Some(piece) => Ok(piece.into()),
            None => Err(netconf::NetconfError::Transport(
                netconf::TransportError::Closed {
                    detail: "the device closed the netconf subsystem".into(),
                    partial: String::new(),
                    ssh: Box::new(netconf::error::SshMessages {
                        stderr: Some(self.wrote.into()),
                        ..Default::default()
                    }),
                },
            )),
        }
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        (self.at_close)()
    }
}

/// What a device that closes the channel instead of answering writes on stderr.
const WROTE_AT_THE_CLOSE: &str = "netconf: shutting down";

/// **What the device wrote on stderr as it closed instead of answering
/// `<close-session/>` is in the `SessionEnd`**, for any transport (0.8.0).
#[tokio::test]
async fn a_close_without_an_answer_hands_over_what_the_device_wrote_on_stderr() {
    let t = ClosesHavingWritten {
        inbound: vec![hello(false)].into(),
        wrote: WROTE_AT_THE_CLOSE,
        at_close: || Ok(Default::default()),
    };
    let s = NetconfSession::establish(t, true).await.unwrap();
    let end = s.close().await.expect("the device ended the session");
    assert_eq!(end.ssh.stderr.as_deref(), Some(WROTE_AT_THE_CLOSE));
}

/// **When the transport's close hands over stderr text as well, both are in the
/// `SessionEnd`, in the order the device wrote them** (0.8.0).
#[tokio::test]
async fn a_close_without_an_answer_joins_what_the_transports_close_hands_over() {
    let t = ClosesHavingWritten {
        inbound: vec![hello(false)].into(),
        wrote: WROTE_AT_THE_CLOSE,
        at_close: || {
            Ok(netconf::error::SshMessages {
                stderr: Some("netconf: bye".into()),
                ..Default::default()
            })
        },
    };
    let s = NetconfSession::establish(t, true).await.unwrap();
    let end = s.close().await.expect("the device ended the session");
    assert_eq!(
        end.ssh.stderr.as_deref(),
        Some("netconf: shutting down\\nnetconf: bye")
    );
}

/// **When closing the transport then fails, what the device wrote on stderr is in
/// the `SessionEnd` of the `CloseFailed`** (0.8.0).
#[tokio::test]
async fn a_close_without_an_answer_keeps_the_text_when_closing_the_transport_fails() {
    let t = ClosesHavingWritten {
        inbound: vec![hello(false)].into(),
        wrote: WROTE_AT_THE_CLOSE,
        at_close: || {
            Err(netconf::NetconfError::Transport(
                netconf::TransportError::Io("broken pipe".into()),
            ))
        },
    };
    let s = NetconfSession::establish(t, true).await.unwrap();
    match s.close().await {
        Err(netconf::NetconfError::CloseFailed { error, end }) => {
            assert!(error.to_string().contains("broken pipe"), "{error}");
            assert_eq!(end.ssh.stderr.as_deref(), Some(WROTE_AT_THE_CLOSE));
        }
        other => panic!("expected CloseFailed, got {other:?}"),
    }
}

/// A transport that hands out its pieces, and when it is closed returns `said` as
/// what the device said over SSH.
struct SaysOverSsh {
    inbound: std::collections::VecDeque<Vec<u8>>,
    said: netconf::error::SshMessages,
}

#[async_trait::async_trait]
impl netconf::NetconfTransport for SaysOverSsh {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        unreachable!("built directly and handed to establish")
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), netconf::NetconfError> {
        Ok(())
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        Ok(self.inbound.pop_front().unwrap_or_default().into())
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        Ok(self.said)
    }
}

/// The secret the devices here say over SSH, as Junos writes the value.
const SAID_SECRET: &str = "\"$9$example-ssh-leak\"";

/// What a device says over SSH, with `secret` as the value of a Junos `secret`
/// statement in each text the session redacts under its policy: the login banner,
/// an exit signal's message and a disconnect's description.
fn said_over_ssh(secret: &str) -> netconf::error::SshMessages {
    netconf::error::SshMessages {
        banner: Some(format!(
            "Authorized use only\nsecret {secret};\nmaintenance window"
        )),
        exit_signal: Some(netconf::error::ExitSignal {
            name: "TERM".into(),
            core_dumped: false,
            message: format!("netconf stopped\nsecret {secret};\nby the operator"),
            language: "en".into(),
        }),
        disconnect: Some(netconf::error::SshDisconnect {
            code: 11,
            description: format!("going down\nsecret {secret};\nfor maintenance"),
            language: "en".into(),
        }),
        ..Default::default()
    }
}

/// What `close()` hands over under `policy`, from a device that answers
/// `<close-session/>` and has said `said_over_ssh(SAID_SECRET)`.
async fn close_having_said(policy: netconf::ConfigPolicy) -> netconf::session::SessionEnd {
    let ok = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let t = SaysOverSsh {
        inbound: vec![hello(false), encode(Framing::Eom, ok.as_bytes())].into(),
        said: said_over_ssh(SAID_SECRET),
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(policy);
    s.close().await.expect("the device answers the close")
}

/// **What the device said over SSH is handed over by `close()` with its secrets
/// redacted under the ordinary policy**: the banner, the exit signal's message and
/// the disconnect's description, each with the secret replaced and the words around
/// it kept.
#[tokio::test]
async fn what_the_device_said_over_ssh_is_redacted_in_the_close() {
    let end = close_having_said(netconf::ConfigPolicy::with_default_floor()).await;
    let redacted = said_over_ssh(netconf::REDACTED);
    assert_eq!(end.ssh.banner, redacted.banner);
    assert_eq!(end.ssh.exit_signal, redacted.exit_signal);
    assert_eq!(end.ssh.disconnect, redacted.disconnect);
}

/// **Under a policy that lets secrets through, what the device said over SSH is
/// handed over by `close()` as it was sent**: the banner, the exit signal's message
/// and the disconnect's description.
#[tokio::test]
async fn what_the_device_said_over_ssh_comes_as_sent_under_allow_secrets() {
    let end = close_having_said(netconf::ConfigPolicy::with_default_floor().allow_secrets()).await;
    let sent = said_over_ssh(SAID_SECRET);
    assert_eq!(end.ssh.banner, sent.banner);
    assert_eq!(end.ssh.exit_signal, sent.exit_signal);
    assert_eq!(end.ssh.disconnect, sent.disconnect);
}

/// The login banner `close()` hands over under `policy`, from a device that answers
/// `<close-session/>` and showed `banner`.
async fn banner_after_close(banner: &str, policy: netconf::ConfigPolicy) -> Option<String> {
    let ok = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let t = SaysOverSsh {
        inbound: vec![hello(false), encode(Framing::Eom, ok.as_bytes())].into(),
        said: netconf::error::SshMessages {
            banner: Some(banner.into()),
            ..Default::default()
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(policy);
    let end = s.close().await.expect("the device answers the close");
    end.ssh.banner
}

/// **The line the cap on the login banner cuts is hidden whole under a policy that
/// filters** (0.8.0): what makes a word on it a secret may be in what was dropped.
/// Here the cap falls between the value and the mark that makes it a secret. The
/// lines before it and the cut note stay. Under `allow_secrets` the banner comes as
/// it was sent, and a banner the cap did not cut is filtered as before.
#[tokio::test]
async fn the_line_the_cap_cuts_in_the_banner_is_hidden_whole() {
    let note = "[cut: the login banner came to more than 4096 bytes, counting the line \
                breaks between banners, and the rest was not kept]";
    // 4077 bytes, so the transport keeps `foo-token "abc123";` of the line
    // `foo-token "abc123"; ## SECRET-DATA` that follows, and then the note.
    let before = format!("Authorized use only\n{}\n", "x".repeat(4056));
    let sent = format!("{before}foo-token \"abc123\"; {note}");

    let banner = banner_after_close(&sent, netconf::ConfigPolicy::with_default_floor())
        .await
        .unwrap();
    assert!(!banner.contains("abc123"), "{banner}");
    assert_eq!(banner, format!("{before}{} {note}", netconf::REDACTED));

    let allowed = netconf::ConfigPolicy::with_default_floor().allow_secrets();
    assert_eq!(banner_after_close(&sent, allowed).await, Some(sent));

    let uncut = "Authorized use only\nmaintenance window";
    assert_eq!(
        banner_after_close(uncut, netconf::ConfigPolicy::with_default_floor()).await,
        Some(uncut.to_string())
    );
}

/// **The language tags and a signal's name the device sent over SSH pass the
/// filter** (0.8.0), as the exit signal's message and the disconnect's description
/// beside them do: they are the device's text too, and went out as it sent them.
#[tokio::test]
async fn the_language_tags_and_the_signal_name_said_over_ssh_are_redacted_in_the_close() {
    let ok = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let tag = |secret: &str| format!("en\nsecret {secret};");
    let name = |secret: &str| format!("USR3\nsecret {secret};");
    let said = netconf::error::SshMessages {
        exit_signal: Some(netconf::error::ExitSignal {
            name: name(SAID_SECRET),
            core_dumped: false,
            message: "netconf stopped".into(),
            language: tag(SAID_SECRET),
        }),
        disconnect: Some(netconf::error::SshDisconnect {
            code: 11,
            description: "going down".into(),
            language: tag(SAID_SECRET),
        }),
        ..Default::default()
    };
    let t = SaysOverSsh {
        inbound: vec![hello(false), encode(Framing::Eom, ok.as_bytes())].into(),
        said,
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    let end = s.close().await.expect("the device answers the close");
    assert_eq!(
        end.ssh
            .exit_signal
            .map(|signal| (signal.name, signal.language)),
        Some((name(netconf::REDACTED), tag(netconf::REDACTED)))
    );
    assert_eq!(
        end.ssh.disconnect.map(|disconnect| disconnect.language),
        Some(tag(netconf::REDACTED))
    );
}

/// **A `Closed` that carries what the device said over SSH reaches the caller with
/// the banner's secret redacted** under the ordinary policy.
#[tokio::test]
async fn a_closed_connection_carries_the_banner_redacted() {
    use netconf::{NetconfError, TransportError};
    let t = StopsWith {
        inbound: vec![hello(false)].into(),
        end: || {
            NetconfError::Transport(TransportError::Closed {
                detail: "the device closed the netconf subsystem".into(),
                partial: String::new(),
                ssh: Box::new(said_over_ssh(SAID_SECRET)),
            })
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Transport(TransportError::Closed { ssh, .. })) => {
            assert_eq!(ssh.banner, said_over_ssh(netconf::REDACTED).banner);
        }
        other => panic!("expected Closed, got {other:?}"),
    }
}

/// **The hello goes out through the policy's filter** (0.5.13), as a reply does:
/// redacted without `allow_secrets`, as the device sent it with.
#[tokio::test]
async fn the_hello_goes_out_through_the_filter() {
    let hello = format!(
        "<!-- user ops, authentication-key \"$9$leak\" -->\
         <hello xmlns=\"{0}\"><capabilities><capability>{0}</capability>\
         </capabilities></hello>",
        rpc::BASE_1_0
    );
    for (policy, shows) in [
        (netconf::ConfigPolicy::with_default_floor(), false),
        (
            netconf::ConfigPolicy::with_default_floor().allow_secrets(),
            true,
        ),
    ] {
        let t = MockTransport::new(vec![encode(Framing::Eom, hello.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.set_policy(policy);
        let seen = s.hello();
        assert_eq!(seen.contains("$9$leak"), shows, "{seen}");
        if shows {
            assert_eq!(seen, hello);
        } else {
            assert!(seen.contains(netconf::REDACTED), "{seen}");
        }
    }
}

/// **The device's own error text follows the policy** (0.5.13): `path`, `message`
/// and `info` were redacted whatever the policy said, so `allow_secrets` did not
/// let them through. Now the filter decides, as for everything else — redacted as
/// the device wrote them, then made printable.
#[tokio::test]
async fn an_rpc_error_follows_the_policy_both_ways() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><rpc-error>\
         <error-path>[edit system]\nsecret \"s3cr3t-P\"</error-path>\
         <error-message>bad value\nencrypted-password \"s3cr3t-M\"</error-message>\
         <error-info><bad-element>secret s3cr3t-I</bad-element></error-info>\
         </rpc-error></rpc-reply>",
        rpc::BASE_1_0
    );
    for (policy, shows) in [
        (netconf::ConfigPolicy::with_default_floor(), false),
        (
            netconf::ConfigPolicy::with_default_floor().allow_secrets(),
            true,
        ),
    ] {
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.set_policy(policy);
        match s.rpc("<get-configuration/>").await {
            Err(netconf::NetconfError::Device(d)) => {
                let path = d.path.unwrap_or_default();
                let message = d.message.unwrap_or_default();
                let info = d.info.unwrap_or_default();
                assert_eq!(path.contains("s3cr3t-P"), shows, "{path}");
                assert_eq!(message.contains("s3cr3t-M"), shows, "{message}");
                assert_eq!(info.contains("s3cr3t-I"), shows, "{info}");
                assert!(
                    message.starts_with("bad value\\n"),
                    "made printable: {message}"
                );
            }
            other => panic!("expected a Device error, got {other:?}"),
        }
    }
}

/// A capability is the device's text in the session's answer, and is made printable
/// like the rest of it (0.5.13).
#[tokio::test]
async fn a_capability_is_made_printable() {
    let xml = format!(
        "<hello xmlns=\"{0}\"><capabilities><capability>{0}</capability>\
         <capability>urn:x&#7;y</capability></capabilities></hello>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![encode(Framing::Eom, xml.as_bytes())]);
    let s = NetconfSession::establish(t, true).await.unwrap();
    assert!(
        s.capabilities().iter().any(|c| c == "urn:x\\u{0007}y"),
        "{:?}",
        s.capabilities()
    );
}

/// A reply under each of the two policies that matter here: one that redacts, and
/// one that lets secrets through.
fn under_both_policies() -> [(netconf::ConfigPolicy, bool); 2] {
    [
        (netconf::ConfigPolicy::with_default_floor(), false),
        (
            netconf::ConfigPolicy::with_default_floor().allow_secrets(),
            true,
        ),
    ]
}

/// **`error-type`, `error-tag`, `error-severity` and `error-app-tag` follow the
/// policy** (0.5.13), filtered as the device wrote them and then made printable, as
/// the other fields of an `<rpc-error>` are. They were made printable and never
/// filtered.
#[tokio::test]
async fn every_field_of_an_rpc_error_follows_the_policy() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><rpc-error>\
         <error-type>application\nsecret s3cr3t-T</error-type>\
         <error-tag>operation-failed\nsecret s3cr3t-G</error-tag>\
         <error-severity>error\nsecret s3cr3t-S</error-severity>\
         <error-app-tag>app\nsecret s3cr3t-A</error-app-tag>\
         </rpc-error></rpc-reply>",
        rpc::BASE_1_0
    );
    for (policy, shows) in under_both_policies() {
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.set_policy(policy);
        match s.rpc("<get-configuration/>").await {
            Err(netconf::NetconfError::Device(d)) => {
                for (field, secret) in [
                    (&d.error_type, "s3cr3t-T"),
                    (&d.tag, "s3cr3t-G"),
                    (&d.severity, "s3cr3t-S"),
                    (&d.app_tag, "s3cr3t-A"),
                ] {
                    let text = field.clone().unwrap_or_default();
                    assert_eq!(text.contains(secret), shows, "{text}");
                    assert!(text.contains("\\n"), "made printable: {text}");
                }
            }
            other => panic!("expected a Device error, got {other:?}"),
        }
    }
}

/// **The `message-id` a reply carries is filtered in the error's text** (0.5.13), as
/// the reply in `received` is. It was made printable and never filtered.
#[tokio::test]
async fn a_wrong_message_id_is_filtered_in_the_errors_text() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"$9$abcDEF\"><ok/></rpc-reply>",
        rpc::BASE_1_0
    );
    for (policy, shows) in under_both_policies() {
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.set_policy(policy);
        match s.rpc("<get-configuration/>").await {
            Err(netconf::NetconfError::Protocol { detail, .. }) => {
                assert!(detail.contains("does not match"), "{detail}");
                assert_eq!(detail.contains("abcDEF"), shows, "{detail}");
            }
            other => panic!("expected a Protocol error, got {other:?}"),
        }
    }
}

/// **What the XML parser quotes from the document is filtered in the error's text**
/// (0.5.13), as the reply in `received` is: an entity's name, an end tag. It was made
/// printable and never filtered. `rpc::parse_rpc_reply`, with no policy, redacts it.
#[tokio::test]
async fn what_the_parser_quotes_is_filtered_in_the_errors_text() {
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><data>&$9$abcDEF;</data></rpc-reply>",
        rpc::BASE_1_0
    );
    for (policy, shows) in under_both_policies() {
        let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.set_policy(policy);
        match s.rpc("<get-configuration/>").await {
            Err(netconf::NetconfError::Protocol { detail, .. }) => {
                assert!(detail.contains("unknown XML entity"), "{detail}");
                assert_eq!(detail.contains("abcDEF"), shows, "{detail}");
            }
            other => panic!("expected a Protocol error, got {other:?}"),
        }
    }
    match rpc::parse_rpc_reply("<rpc-reply><a></b $9$abcDEF></rpc-reply>") {
        Err(netconf::NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("parse error"), "{detail}");
            assert!(!detail.contains("abcDEF"), "{detail}");
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
}

/// A transport whose connect is refused, and whose refusal names a secret.
struct RefusedWithASecret;

#[async_trait::async_trait]
impl netconf::NetconfTransport for RefusedWithASecret {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        Err(netconf::NetconfError::Transport(
            netconf::TransportError::Io("refused: authentication-key hunter2".into()),
        ))
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), netconf::NetconfError> {
        unreachable!("never connected")
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        unreachable!("never connected")
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        unreachable!("never connected")
    }
}

/// **The text of an `Io` error goes through the filter** (0.5.13), as what the
/// device sent does in every other error: a transport other than russh's hands its
/// text on as it got it. A connect has no policy yet, so it is redacted; after it,
/// the policy decides.
#[tokio::test]
async fn the_text_of_an_io_error_goes_through_the_filter() {
    use netconf::{NetconfError, TransportError};
    let opts = netconf::ConnectOptions {
        host: "192.0.2.1".into(),
        port: 830,
        username: "x".into(),
        auth: netconf::Auth::Password(
            krypto::SecretString::from_string("test-password".into()).unwrap(),
        ),
        ssh_policy: netconf::SshPolicy::Modern,
        timeouts: netconf::Timeouts::default(),
        platform_hint: None,
        host_key: None,
    };
    match NetconfSession::<RefusedWithASecret>::connect(&opts).await {
        Err(NetconfError::Transport(TransportError::Io(text))) => {
            assert!(!text.contains("hunter2"), "a secret leaked: {text}");
            assert!(text.contains("refused: authentication-key"), "{text}");
        }
        Err(other) => panic!("expected an Io error, got {other:?}"),
        Ok(_) => panic!("expected an Io error, got a session"),
    }

    for (policy, shows) in under_both_policies() {
        let t = StopsWith {
            inbound: vec![hello(false)].into(),
            end: || {
                NetconfError::Transport(TransportError::Io(
                    "reset: authentication-key hunter2".into(),
                ))
            },
        };
        let mut s = NetconfSession::establish(t, true).await.unwrap();
        s.set_policy(policy);
        match s.rpc("<get-configuration/>").await {
            Err(NetconfError::Transport(TransportError::Io(text))) => {
                assert_eq!(text.contains("hunter2"), shows, "{text}")
            }
            other => panic!("expected an Io error, got {other:?}"),
        }
    }
}

/// **After a request that got no answer, the session sends nothing more** (0.7.0).
/// One request goes at a time, so the next message from the device is the answer to
/// the one just sent — until one is left unanswered. Its answer may still come, and
/// a request sent on top of it would read that answer as its own: Junos leaves
/// `message-id` out of some replies, and nothing would tell.
#[tokio::test]
async fn after_a_timeout_the_session_sends_nothing_more() {
    use netconf::NetconfError;
    let t = StopsWith {
        inbound: vec![hello(false)].into(),
        end: || NetconfError::Timeout {
            op: "rpc-recv",
            limit: std::time::Duration::ZERO,
            during: String::new(),
            partial: String::new(),
            stderr: String::new(),
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    assert!(s.unanswered().is_none());
    assert!(matches!(
        s.rpc("<commit-configuration/>").await,
        Err(NetconfError::Timeout { op: "rpc-recv", .. })
    ));
    let unanswered = s.unanswered().expect("the commit is unanswered");
    assert!(
        unanswered.contains("request 1 (<commit-configuration>)"),
        "{unanswered}"
    );
    assert!(unanswered.contains("time limit"), "{unanswered}");
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("out of step"), "{detail}");
            assert!(detail.contains("request 1"), "{detail}");
        }
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
}

/// **After a reply refused for what it holds, the refusal says it came** (0.8.0):
/// here a reply that is not readable XML. Its answer has come, and what the request
/// did on the device is not known.
#[tokio::test]
async fn after_a_reply_that_is_not_readable_xml_the_refusal_says_it_came_whole() {
    use netconf::NetconfError;
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><a></b></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("parse error"), "{detail}");
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => assert_eq!(
            detail,
            "the session is out of step, and sends nothing more — request 1 \
             (<get-configuration>): a reply came whole and was refused. What the request \
             did on the device is not known. Close the session, check that the device \
             answers, and read its state on a new one"
        ),
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
}

/// **After a reply that is not UTF-8, the refusal says it came** (0.8.0): its answer
/// has come, and what the request did on the device is not known.
#[tokio::test]
async fn after_a_reply_that_is_not_utf8_the_refusal_says_it_came_whole() {
    use netconf::NetconfError;
    let reply = b"<rpc-reply message-id=\"1\"><ok/>\xff</rpc-reply>";
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply)]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("not valid UTF-8"), "{detail}");
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => assert_eq!(
            detail,
            "the session is out of step, and sends nothing more — request 1 \
             (<get-configuration>): a reply came whole and was refused. What the request \
             did on the device is not known. Close the session, check that the device \
             answers, and read its state on a new one"
        ),
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
}

/// **After a reply that is another request's, its own answer may still come**, and
/// the refusal of the next request says so.
#[tokio::test]
async fn after_a_reply_for_a_different_request_the_answer_may_still_come() {
    use netconf::NetconfError;
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"99\"><ok/></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![hello(false), encode(Framing::Eom, reply.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("does not match"), "{detail}");
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => assert_eq!(
            detail,
            "the session is out of step, and sends nothing more — request 1 \
             (<get-configuration>): what came back could not be read as its answer. Its \
             answer may still come, and a new request would read it as its own. Close the \
             session, check that the device answers, and read its state on a new one"
        ),
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
}

/// A transport that hands out its pieces and then waits for ever, standing in for a
/// device that has gone quiet. What the session sends is kept in `sent`.
struct GoesQuiet {
    inbound: std::collections::VecDeque<Vec<u8>>,
    sent: netconf::mock::SentLog,
}

#[async_trait::async_trait]
impl netconf::NetconfTransport for GoesQuiet {
    async fn connect(_: &netconf::ConnectOptions) -> Result<Self, netconf::NetconfError> {
        unreachable!("built directly and handed to establish")
    }
    async fn send(&mut self, bytes: &[u8]) -> Result<(), netconf::NetconfError> {
        self.sent.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Result<bytes::Bytes, netconf::NetconfError> {
        match self.inbound.pop_front() {
            Some(piece) => Ok(piece.into()),
            None => std::future::pending().await,
        }
    }
    async fn close(self) -> Result<netconf::error::SshMessages, netconf::NetconfError> {
        Ok(Default::default())
    }
}

/// `call` polled once, as a runtime polls it before the caller gives it up.
fn poll_once<F: std::future::Future>(call: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
    call.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}

/// **A call given up while it waits leaves its request unanswered** (0.8.0). The
/// caller drops the future — a timeout around it runs out, or a `select!` takes
/// another branch — and the answer may still come. The next call is refused before
/// anything is sent, and the refusal says the call was given up.
#[tokio::test]
async fn a_call_given_up_while_it_waits_leaves_its_request_unanswered() {
    use netconf::NetconfError;
    use std::task::Poll;
    let sent = netconf::mock::SentLog::default();
    let t = GoesQuiet {
        inbound: vec![hello(false)].into(),
        sent: std::sync::Arc::clone(&sent),
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();

    let mut call = Box::pin(s.rpc("<get-configuration/>"));
    assert!(poll_once(call.as_mut()).is_pending(), "the request waits");
    drop(call);

    let mut again = Box::pin(s.rpc("<get-configuration/>"));
    match poll_once(again.as_mut()) {
        Poll::Ready(Err(NetconfError::Protocol { detail, .. })) => {
            assert!(detail.contains("out of step"), "{detail}");
            assert!(
                detail.contains(
                    "request 1 (<get-configuration>): the call was given up before its \
                     answer came"
                ),
                "{detail}"
            );
        }
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
    drop(again);
    let sent = String::from_utf8_lossy(&sent.lock().unwrap()).into_owned();
    assert_eq!(sent.matches("<rpc ").count(), 1, "{sent}");
}

/// **A timeout names the request it cut off** (0.7.0): the session puts the request's
/// message-id and operation at the end of what the transport said was going on, or
/// alone when it said nothing, and the limit stays the one the transport gave.
#[tokio::test]
async fn a_timeout_names_the_request_it_cut_off() {
    use netconf::NetconfError;
    use std::time::Duration;
    let t = StopsWith {
        inbound: vec![hello(false)].into(),
        end: || NetconfError::Timeout {
            op: "session-ttl",
            limit: Duration::from_secs(180),
            during: "while waiting for an answer".into(),
            partial: String::new(),
            stderr: String::new(),
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    let e = s.rpc("<get-configuration/>").await.unwrap_err();
    let text = e.to_string();
    let NetconfError::Timeout {
        op, limit, during, ..
    } = e
    else {
        panic!("expected a Timeout, got {text}");
    };
    assert_eq!(op, "session-ttl");
    assert_eq!(limit, Duration::from_secs(180));
    assert_eq!(
        during,
        "while waiting for an answer — request 1 (<get-configuration>)"
    );
    assert_eq!(
        text,
        "timeout: session-ttl after 180s, while waiting for an answer — request 1 \
         (<get-configuration>)"
    );
    // The same numbers and name as the record of the unanswered request.
    let unanswered = s.unanswered().expect("the request is unanswered");
    assert!(
        unanswered.starts_with("request 1 (<get-configuration>)"),
        "{unanswered}"
    );

    // A transport that does not say what was going on: the request stands alone.
    let t = StopsWith {
        inbound: vec![hello(false)].into(),
        end: || NetconfError::Timeout {
            op: "rpc-recv",
            limit: Duration::from_secs(5),
            during: String::new(),
            partial: String::new(),
            stderr: String::new(),
        },
    };
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    let e = s.rpc("<lock/>").await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "timeout: rpc-recv after 5s, request 1 (<lock>)"
    );
}

/// **A refusal from the device is an answer** (0.7.0): the session is in step after
/// an `<rpc-error>`, and the next request goes out. A session that is out of step is
/// closed without `<close-session/>`, whose answer it could not tell from the late
/// one.
#[tokio::test]
async fn an_rpc_error_keeps_the_session_in_step_and_a_broken_one_closes_quietly() {
    use netconf::NetconfError;
    let reply = |body: &str| {
        encode(
            Framing::Eom,
            format!("<rpc-reply xmlns=\"{}\">{body}</rpc-reply>", rpc::BASE_1_0).as_bytes(),
        )
    };
    let (t, log) = MockTransport::recording(vec![
        hello(false),
        reply("<rpc-error><error-message>no</error-message></rpc-error>"),
        reply("<ok/>"),
    ]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    assert!(matches!(
        s.rpc("<lock/>").await,
        Err(NetconfError::Device(_))
    ));
    assert!(s.unanswered().is_none());
    s.rpc("<unlock/>").await.expect("the session is in step");

    // The mock has nothing more: the device goes quiet, and the request is unanswered.
    assert!(matches!(
        s.rpc("<get-configuration/>").await,
        Err(NetconfError::Transport(_))
    ));
    assert!(s.unanswered().is_some());
    s.close().await.expect("closing the transport goes through");
    let sent = String::from_utf8_lossy(&log.lock().unwrap()).into_owned();
    assert!(!sent.contains("<close-session/>"), "{sent}");
}

/// **Data no request asked for ends what the session sends** (0.7.0). With every
/// request answered, nothing is due from the device; a second message that came
/// with the first reply would be read as the answer to the next request.
#[tokio::test]
async fn data_no_request_asked_for_ends_what_the_session_sends() {
    use netconf::NetconfError;
    let reply = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let mut twice = encode(Framing::Eom, reply.as_bytes());
    twice.extend(encode(Framing::Eom, reply.as_bytes()));
    let (t, log) = MockTransport::recording(vec![hello(false), twice]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.rpc("<lock/>")
        .await
        .expect("the first reply is the answer");
    match s.rpc("<commit-configuration/>").await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert!(detail.contains("no request asked for"), "{detail}");
            assert!(received.is_some_and(|r| r.contains("<ok/>")));
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
    let sent = String::from_utf8_lossy(&log.lock().unwrap()).into_owned();
    assert!(!sent.contains("<commit-configuration/>"), "{sent}");
    assert!(s.unanswered().is_some());
    assert!(matches!(
        s.rpc("<unlock/>").await,
        Err(NetconfError::Protocol { .. })
    ));
}

/// **After data no request asked for, the refusal says more may come** (0.8.0): no
/// request is waiting for it, and a new one would read it as its answer.
#[tokio::test]
async fn after_data_no_request_asked_for_the_refusal_says_more_may_come() {
    use netconf::NetconfError;
    let reply = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let mut twice = encode(Framing::Eom, reply.as_bytes());
    twice.extend(encode(Framing::Eom, reply.as_bytes()));
    let t = MockTransport::new(vec![hello(false), twice]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    s.rpc("<lock/>")
        .await
        .expect("the first reply is the answer");
    match s.rpc("<commit-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("no request asked for"), "{detail}");
        }
        other => panic!("expected a Protocol error, got {other:?}"),
    }
    match s.rpc("<unlock/>").await {
        Err(NetconfError::Protocol { detail, .. }) => assert_eq!(
            detail,
            "the session is out of step, and sends nothing more — the device sent data \
             that no request asked for. More may come, and a new request would read it as \
             its answer. Close the session, check that the device answers, and read its \
             state on a new one"
        ),
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
}

/// **Data no request asked for is filtered without its chunk headers** (0.8.0), as
/// a message cut off is: here a chunked message of two chunks whose boundary splits
/// an `authentication-key` value, sent behind the answer to the first request.
#[tokio::test]
async fn data_no_request_asked_for_is_filtered_without_its_chunk_headers() {
    use netconf::NetconfError;
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><ok/></rpc-reply>",
        rpc::BASE_1_0
    );
    let mut piece = encode(Framing::Chunked, reply.as_bytes());
    piece.extend(two_chunks(KEY_HEAD, KEY_TAIL, 0).concat());
    piece.extend_from_slice(b"\n##\n");
    let mut s = NetconfSession::establish(MockTransport::new(vec![hello(true), piece]), true)
        .await
        .unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    s.rpc("<lock/>")
        .await
        .expect("the first reply is the answer");
    let e = s.rpc("<get-configuration/>").await.unwrap_err();
    let (text, debug) = (e.to_string(), format!("{e:?}"));
    let NetconfError::Protocol { detail, received } = e else {
        panic!("expected a Protocol error, got {text}");
    };
    assert!(detail.contains("no request asked for"), "{detail}");
    let received = received.expect("the data goes with the error");
    for shown in [&received, &text, &debug] {
        assert!(!shown.contains("Def123"), "a secret leaked: {shown}");
    }
    assert!(
        received.contains(&format!("authentication-key {}", netconf::REDACTED)),
        "{received}"
    );
    assert!(!received.contains("\n#"), "a chunk header: {received}");
    assert!(!text.contains("\\n#"), "a chunk header: {text}");
}

/// **Whole messages in data no request asked for are filtered on lines of their own**
/// (0.8.0). Joined with nothing between them, the last line of one and the first of
/// the next became one line, and the filter read the second as part of the first.
#[tokio::test]
async fn whole_messages_no_request_asked_for_are_filtered_on_lines_of_their_own() {
    use netconf::NetconfError;
    let reply = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><ok/></rpc-reply>",
        rpc::BASE_1_0
    );
    let mut piece = encode(Framing::Chunked, reply.as_bytes());
    piece.extend_from_slice(
        b"\n#13\nsecret x ## c\n##\n\n#30\n foo \"hunter2\"; ## SECRET-DATA\n##\n",
    );
    let mut s = NetconfSession::establish(MockTransport::new(vec![hello(true), piece]), true)
        .await
        .unwrap();
    s.set_policy(netconf::ConfigPolicy::with_default_floor());
    s.rpc("<lock/>")
        .await
        .expect("the first reply is the answer");
    let e = s.rpc("<get-configuration/>").await.unwrap_err();
    let (text, debug) = (e.to_string(), format!("{e:?}"));
    let NetconfError::Protocol { received, .. } = e else {
        panic!("expected a Protocol error, got {text}");
    };
    let received = received.expect("the data goes with the error");
    for shown in [&received, &text, &debug] {
        assert!(!shown.contains("hunter2"), "a secret leaked: {shown}");
    }
    assert!(received.contains(netconf::REDACTED), "{received}");
}

/// **One call to `rpc` is one request** (0.7.0). Text that would be two requests to
/// the device, or none, is refused before anything is sent, whatever policy is
/// bound: the caller sent one and thinks it is one, and the answer to the second
/// would be read as the answer to whatever came next. The error says what the
/// text is instead, and the session is as it was.
#[tokio::test]
async fn a_request_that_is_not_one_request_is_not_sent() {
    use netconf::NetconfError;
    let answer = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let (t, log) =
        MockTransport::recording(vec![hello(false), encode(Framing::Eom, answer.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    let hello_only = log.lock().unwrap().len();

    for (text, why) in [
        ("<lock/><unlock/>", "it is 2 requests"),
        ("<a/> <b></b>\n<c/>", "it is 3 requests"),
        (
            "<get/></rpc><rpc message-id=\"9\"><kill-session/>",
            "closes an element it did not open",
        ),
        ("<get-config><source>", "is left open"),
        ("<get-config></source>", "not well-formed XML"),
        ("", "there is no request in it"),
        ("  \n ", "there is no request in it"),
        ("show version", "something other than one element"),
        ("<get/> and more", "something other than one element"),
        ("<!-- one --><get/>", "something other than one element"),
        (
            "<?xml version=\"1.0\"?><get/>",
            "something other than one element",
        ),
        ("<get a=\"]]>]]>\"/>", "it holds `]]>]]>`"),
    ] {
        match s.rpc(text).await {
            Err(NetconfError::Protocol { detail, received }) => {
                assert!(
                    detail.starts_with("the request is not one request, and was not sent: "),
                    "{text:?}: {detail}"
                );
                assert!(detail.contains(why), "{text:?}: {detail}");
                assert_eq!(received, None);
            }
            other => panic!("{text:?}: expected a refusal, got {other:?}"),
        }
        assert_eq!(log.lock().unwrap().len(), hello_only, "{text:?} was sent");
        assert!(s.unanswered().is_none(), "{text:?}");
    }

    // One element is one request, with whitespace around it and whatever inside it.
    s.rpc("\n  <get-config><source><running/></source><!-- x --><![CDATA[</rpc>]]></get-config>\n")
        .await
        .expect("one request");
    let sent = String::from_utf8_lossy(&log.lock().unwrap()).into_owned();
    assert!(sent.contains("message-id=\"1\""), "{sent}");
}

/// **A `<` in an attribute value is not one request** (0.8.0). It is not well-formed
/// XML: the XML reader took `<get a="/><commit/><x b="></get>` for one element, and
/// what a device reads in it is another matter. Refused, with nothing sent.
#[tokio::test]
async fn a_left_angle_in_an_attribute_value_is_not_one_request() {
    use netconf::NetconfError;
    let (t, log) = MockTransport::recording(vec![hello(false)]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    let hello_only = log.lock().unwrap().len();
    match s.rpc("<get a=\"/><commit/><x b=\"></get>").await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "the request is not one request, and was not sent: it is not well-formed \
                 XML: an attribute in it holds `<`"
            );
            assert_eq!(received, None);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(log.lock().unwrap().len(), hello_only, "it was sent");
}

/// **A request that begins with a byte order mark is not one request** (0.8.0). The
/// XML reader skips the mark, so the check would pass text that is not what goes to the
/// device. It is refused, with nothing sent.
#[tokio::test]
async fn a_request_that_begins_with_a_byte_order_mark_is_not_one_request() {
    use netconf::NetconfError;
    let answer = format!("<rpc-reply xmlns=\"{}\"><ok/></rpc-reply>", rpc::BASE_1_0);
    let (t, log) =
        MockTransport::recording(vec![hello(false), encode(Framing::Eom, answer.as_bytes())]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    let hello_only = log.lock().unwrap().len();
    match s.rpc("\u{feff}<get/>").await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "the request is not one request, and was not sent: it begins with a byte \
                 order mark, which a NETCONF message does not have"
            );
            assert_eq!(received, None);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(log.lock().unwrap().len(), hello_only, "it was sent");

    // Without the mark, the same request is one request.
    s.rpc("<get/>").await.expect("one request");
    let sent = String::from_utf8_lossy(&log.lock().unwrap()[hello_only..]).into_owned();
    assert!(sent.contains("\"><get/></rpc>"), "{sent}");
}

/// `]]>]]>` ends a message only in end-of-message framing. In chunked framing it
/// is text like any other, and the request is one request.
#[tokio::test]
async fn the_end_of_message_mark_is_text_in_a_chunked_session() {
    let answer = format!(
        "<rpc-reply xmlns=\"{}\" message-id=\"1\"><ok/></rpc-reply>",
        rpc::BASE_1_0
    );
    let t = MockTransport::new(vec![
        hello(true),
        encode(Framing::Chunked, answer.as_bytes()),
    ]);
    let mut s = NetconfSession::establish(t, true).await.unwrap();
    assert_eq!(s.framing(), Framing::Chunked);
    s.rpc("<get a=\"]]>]]>\"/>").await.expect("one request");
}

/// A first message that is no `<hello>` does not open a session (0.7.0), whatever
/// capabilities it holds: it used to choose the framing.
#[tokio::test]
async fn a_first_message_that_is_no_hello_opens_no_session() {
    let doc = format!(
        "<rpc-reply><capabilities><capability>{}</capability><capability>{}</capability>\
         </capabilities></rpc-reply>",
        rpc::BASE_1_0,
        rpc::BASE_1_1
    );
    let t = MockTransport::new(vec![encode(Framing::Eom, doc.as_bytes())]);
    match NetconfSession::establish(t, true).await {
        Err(netconf::NetconfError::Protocol { detail, received }) => {
            assert!(
                detail.contains("not a <hello> but a <rpc-reply>"),
                "{detail}"
            );
            assert!(received.is_some());
        }
        Err(other) => panic!("expected a Protocol error, got {other:?}"),
        Ok(_) => panic!("a session was opened on something that is no hello"),
    }
}

/// **`MockTransport::send` never fails** (0.8.0): with the sent log's mutex
/// poisoned by a thread that panicked holding it, it still appends, and does not
/// panic.
#[tokio::test]
async fn the_mock_sends_into_a_poisoned_log() {
    use netconf::NetconfTransport;

    let (mut t, log) = MockTransport::recording(Vec::new());
    let holder = std::sync::Arc::clone(&log);
    let _ = std::thread::spawn(move || {
        let _held = holder.lock();
        panic!("poisoning the sent log on purpose");
    })
    .join();
    assert!(log.is_poisoned());
    t.send(b"<rpc/>").await.expect("send never fails");
    let sent = log.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(sent.as_slice(), b"<rpc/>");
}
