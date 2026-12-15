// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Junos helpers over the mock transport: that the right RPC is built, that
//! payloads are XML-escaped, and that ok and rpc-error replies are handled.

use netconf::error::ConfirmedCheck;
use netconf::framing::{Framing, encode};
use netconf::junos::MAX_COMMIT_COMMENT;
use netconf::mock::{MockTransport, SentLog};
use netconf::rpc::{BASE_1_0, wrap_rpc};
use netconf::{Access, ConfigPolicy, Format, LoadAction, NetconfError, NetconfSession, Scope};

fn eom(xml: &str) -> Vec<u8> {
    encode(Framing::Eom, xml.as_bytes())
}

fn hello() -> Vec<u8> {
    eom(&format!(
        "<hello xmlns=\"{0}\"><capabilities><capability>{0}</capability></capabilities></hello>",
        BASE_1_0
    ))
}

fn text_reply(body: &str) -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><output>{body}</output></rpc-reply>"
    ))
}
fn ok_reply() -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\" message-id=\"1\"><ok/></rpc-reply>"
    ))
}

/// A session with the ordinary policy bound, and one change grant so the commit
/// helpers have something to commit under. Every typed helper passes the policy
/// first (0.5.11); the tests that are about a session WITHOUT one use
/// `session_without_policy`.
async fn session(replies: Vec<Vec<u8>>) -> (NetconfSession<MockTransport>, SentLog) {
    let (mut s, log) = session_without_policy(replies).await;
    s.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw));
    (s, log)
}

async fn session_without_policy(replies: Vec<Vec<u8>>) -> (NetconfSession<MockTransport>, SentLog) {
    let mut chunks = vec![hello()];
    chunks.extend(replies);
    let (t, log) = MockTransport::recording(chunks);
    let s = NetconfSession::establish(t, true).await.unwrap();
    (s, log)
}

fn sent_str(log: &SentLog) -> String {
    String::from_utf8_lossy(&log.lock().unwrap()).into_owned()
}

#[tokio::test]
async fn lock_sends_lock_candidate() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.lock().await.unwrap();
    let sent = sent_str(&log);
    assert!(sent.contains("<lock>"));
    assert!(sent.contains("<candidate/>"));
}

#[tokio::test]
async fn load_set_format_escapes_payload() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    // Since 0.4.0 a write requires a bound policy.
    s.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw));
    s.load_configuration(
        "set interfaces ge-0/0/1 unit 1 description \"R&D\"",
        LoadAction::Merge,
        Format::Set,
    )
    .await
    .unwrap();
    let sent = sent_str(&log);
    // The Junos XML protocol requires both attributes for configuration mode
    // commands; `format` defaults to `xml` on the device.
    assert!(
        sent.contains("<load-configuration action=\"set\" format=\"text\"><configuration-set>")
    );
    assert!(sent.contains("R&amp;D")); // the & left escaped
}

#[tokio::test]
async fn commit_with_comment_includes_log() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.commit(Some("change ticket 4711")).await.unwrap();
    let sent = sent_str(&log);
    assert!(sent.contains("<commit-configuration>"));
    assert!(sent.contains("<log>change ticket 4711</log>"));
}

/// `commit check` validates the candidate; with no confirmed commit pending it
/// commits nothing. The RPC form is
/// what makes that true — send the wrong element and the device happily commits,
/// or validates nothing, and the caller is told neither.
#[tokio::test]
async fn commit_check_sends_the_check_element() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.commit_check().await.unwrap();
    let sent = sent_str(&log);
    assert!(sent.contains("<commit-configuration>"));
    assert!(
        sent.contains("<check/>"),
        "commit check must carry <check/>: {sent}"
    );
    // The distinction that matters: a check must not look like a commit.
    assert!(!sent.contains("<confirmed/>"));
    assert!(!sent.contains("<log>"));
}

#[tokio::test]
async fn commit_confirmed_uses_minutes() {
    let (mut s, log) = session(vec![info_before(), ok_reply_any(), info_a()]).await;
    s.commit_confirmed(5, None).await.unwrap();
    let sent = sent_str(&log);
    assert!(sent.contains("<confirmed/>"));
    assert!(sent.contains("<confirm-timeout>5</confirm-timeout>"));
}

/// An `<ok/>` reply with no `message-id`, which the session accepts for any
/// request, so one session can send several commits.
fn ok_reply_any() -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><ok/></rpc-reply>"
    ))
}

/// A `<get-commit-information>` reply whose first entry is the given commit.
fn commit_info_reply(seq: &str, user: &str, time: &str, log: &str) -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>{seq}</sequence-number><user>{user}</user>\
         <client>netconf</client><date-time junos:seconds=\"1\">{time}</date-time>\
         <log>{log}</log></commit-history>\
         <commit-history><sequence-number>1</sequence-number><user>other</user>\
         <client>cli</client><date-time>2026-10-01 08:00:00 UTC</date-time></commit-history>\
         </commit-information></rpc-reply>"
    ))
}

fn info_a() -> Vec<u8> {
    commit_info_reply(
        "0",
        "rjorgensen",
        "2026-10-03 10:00:00 UTC",
        "commit confirmed, rollback in 5mins",
    )
}

/// The device's history before the commit `commit_info_reply` shows on top: the one
/// commit that stands below it there. A confirmed commit reads the history before
/// it commits (0.7.0), to tell its own commit by afterwards.
fn info_before() -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>other</user>\
         <client>cli</client><date-time>2026-10-01 08:00:00 UTC</date-time></commit-history>\
         </commit-information></rpc-reply>"
    ))
}

/// The history of a device that has not committed: none.
fn no_history() -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information/></rpc-reply>"
    ))
}

/// The history after one more commit on top of [`info_a`].
fn info_a_then_one_more() -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>rjorgensen</user>\
         <client>netconf</client><date-time junos:seconds=\"2\">2026-10-03 10:05:00 UTC\
         </date-time><log>commit confirmed, rollback in 5mins</log></commit-history>\
         <commit-history><sequence-number>1</sequence-number><user>rjorgensen</user>\
         <client>netconf</client><date-time junos:seconds=\"1\">2026-10-03 10:00:00 UTC\
         </date-time><log>commit confirmed, rollback in 5mins</log></commit-history>\
         <commit-history><sequence-number>2</sequence-number><user>other</user>\
         <client>cli</client><date-time>2026-10-01 08:00:00 UTC</date-time></commit-history>\
         </commit-information></rpc-reply>"
    ))
}

/// Off by default: every commit is sent exactly as before the option existed.
#[tokio::test]
async fn commits_carry_no_synchronize_by_default() {
    // Each confirmed commit reads the device's commit information before it and
    // after it.
    let (mut s, log) = session(vec![
        ok_reply_any(),
        ok_reply_any(),
        info_before(),
        ok_reply_any(),
        info_a(),
        info_a(),
        ok_reply_any(),
        info_a_then_one_more(),
    ])
    .await;
    s.commit(None).await.unwrap();
    s.commit(Some("t")).await.unwrap();
    s.commit_confirmed(5, None).await.unwrap();
    s.commit_confirmed(5, Some("t")).await.unwrap();
    let sent = sent_str(&log);
    for (id, body) in [
        (1, "<commit-configuration/>"),
        (
            2,
            "<commit-configuration><log>t</log></commit-configuration>",
        ),
        (
            4,
            "<commit-configuration><confirmed/><confirm-timeout>5</confirm-timeout></commit-configuration>",
        ),
        (
            7,
            "<commit-configuration><confirmed/><confirm-timeout>5</confirm-timeout><log>t</log></commit-configuration>",
        ),
    ] {
        assert!(sent.contains(&wrap_rpc(id, body)), "{body} not in {sent}");
    }
    assert!(!sent.contains("synchronize"), "{sent}");
}

/// On: `<synchronize/>` comes first in the plain commit and in the confirmed one.
#[tokio::test]
async fn commits_carry_synchronize_when_set() {
    let (mut s, log) = session(vec![
        ok_reply_any(),
        ok_reply_any(),
        info_before(),
        ok_reply_any(),
        info_a(),
        info_a(),
        ok_reply_any(),
        info_a_then_one_more(),
    ])
    .await;
    s.set_synchronize_commits(true);
    s.commit(None).await.unwrap();
    s.commit(Some("t")).await.unwrap();
    s.commit_confirmed(5, None).await.unwrap();
    s.commit_confirmed(5, Some("t")).await.unwrap();
    let sent = sent_str(&log);
    for (id, body) in [
        (
            1,
            "<commit-configuration><synchronize/></commit-configuration>",
        ),
        (
            2,
            "<commit-configuration><synchronize/><log>t</log></commit-configuration>",
        ),
        (
            4,
            "<commit-configuration><synchronize/><confirmed/><confirm-timeout>5</confirm-timeout></commit-configuration>",
        ),
        (
            7,
            "<commit-configuration><synchronize/><confirmed/><confirm-timeout>5</confirm-timeout><log>t</log></commit-configuration>",
        ),
    ] {
        assert!(sent.contains(&wrap_rpc(id, body)), "{body} not in {sent}");
    }
}

#[tokio::test]
async fn compare_returns_diff_body() {
    let reply = format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information>\
         <configuration-output>[edit interfaces]\n+   unit 123</configuration-output>\
         </configuration-information></rpc-reply>"
    );
    let (mut s, _log) = session(vec![eom(&reply)]).await;
    let out = s.compare().await.unwrap();
    // Plain diff text out, not the envelope.
    assert!(out.contains("[edit interfaces]"));
    assert!(out.contains("unit 123"));
    assert!(!out.contains("rpc-reply"));
    assert!(!out.contains("configuration-output"));
}

/// **A diff comes whole, whatever the read grants are.** The grants on the
/// sensitive trees are for reading configuration. A diff is what a change does and
/// what is approved before a commit, so a change under `system` is in it without
/// an `allow_read("system")` — with the device's secrets redacted, as everywhere.
#[tokio::test]
async fn a_diff_comes_whole_without_a_read_grant_and_with_its_secrets_redacted() {
    let reply = format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information>\
         <configuration-output>[edit system]\n+   host-name edge-1;\n\
         [edit system login user ops authentication]\n\
         +   encrypted-password \"$6$diff-leak\"; ## SECRET-DATA\n\
         [edit interfaces]\n+   unit 123</configuration-output>\
         </configuration-information></rpc-reply>"
    );
    // `system` is a sensitive tree, and this policy has no read grant on it.
    let (mut s, _log) = session(vec![eom(&reply), text_reply("x")]).await;
    let out = s.compare().await.unwrap();
    assert!(out.contains("[edit system]"), "{out}");
    assert!(out.contains("host-name edge-1"), "{out}");
    assert!(out.contains("[edit interfaces]"), "{out}");
    assert!(out.contains("encrypted-password"), "{out}");
    assert!(!out.contains("diff-leak"), "a secret leaked: {out}");
    // Reading the same tree is still gated.
    assert!(matches!(
        s.command("show configuration system").await,
        Err(NetconfError::Policy(_))
    ));
}

/// **Absent is not empty.** A compare reply without `<configuration-output>` is the
/// device not saying what the diff is, and that is reported as `Protocol` — not read
/// as «no change». It used to come back `""`, the same as an empty element: a reply
/// holding only `<ok/>`, or only warnings, then passed the drift check and the
/// candidate was committed.
#[test]
fn a_compare_reply_without_configuration_output_is_an_error() {
    use netconf::rpc::extract_compare_diff;
    for reply in [
        "<rpc-reply/>",
        "<rpc-reply><ok/></rpc-reply>",
        "<rpc-reply><rpc-error><error-severity>warning</error-severity>\
         <error-message>statement has no effect</error-message></rpc-error></rpc-reply>",
        "<rpc-reply><configuration-information/></rpc-reply>",
        "<rpc-reply><configuration-information><configuration-text>[edit]\n+ x\
         </configuration-text></configuration-information></rpc-reply>",
    ] {
        match extract_compare_diff(reply) {
            Err(NetconfError::Protocol { detail, received }) => {
                assert!(
                    detail.contains("<configuration-output>"),
                    "{reply}: {detail}"
                );
                // What the device sent instead goes with the error (0.5.13).
                assert_eq!(received.as_deref(), Some(reply));
            }
            other => panic!("{reply}: expected a Protocol error, got {other:?}"),
        }
    }
}

/// An element that is there and empty is the device saying the diff is empty: `""`.
/// A diff is its text.
#[test]
fn an_empty_configuration_output_is_an_empty_diff() {
    use netconf::rpc::extract_compare_diff;
    for reply in [
        "<rpc-reply><configuration-information><configuration-output/>\
         </configuration-information></rpc-reply>",
        "<rpc-reply><configuration-information><configuration-output>\
         </configuration-output></configuration-information></rpc-reply>",
        "<rpc-reply><configuration-information><configuration-output>\n  \n\
         </configuration-output></configuration-information></rpc-reply>",
    ] {
        assert_eq!(extract_compare_diff(reply).unwrap(), "", "{reply}");
    }
    let diff = extract_compare_diff(
        "<rpc-reply><configuration-information><configuration-output>\
         [edit interfaces]\n+   unit 123\n</configuration-output></configuration-information></rpc-reply>",
    )
    .unwrap();
    assert_eq!(diff, "[edit interfaces]\n+   unit 123");
}

#[tokio::test]
async fn command_wraps_operational() {
    let reply = format!("<rpc-reply xmlns=\"{BASE_1_0}\"><output>up</output></rpc-reply>");
    let (mut s, log) = session(vec![eom(&reply)]).await;
    let out = s.command("show l2circuit connections").await.unwrap();
    let sent = sent_str(&log);
    assert!(sent.contains("<command format=\"text\">show l2circuit connections</command>"));
    assert!(out.contains("up"));
}

#[tokio::test]
async fn commit_rpc_error_is_device_error() {
    let reply = format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><rpc-error>\
         <error-tag>operation-failed</error-tag>\
         <error-message>commit failed</error-message></rpc-error></rpc-reply>"
    );
    let (mut s, _log) = session(vec![eom(&reply)]).await;
    match s.commit(None).await {
        Err(NetconfError::Device(d)) => {
            assert_eq!(d.tag.as_deref(), Some("operation-failed"));
        }
        other => panic!("expected a Device error, got {other:?}"),
    }
}

// ---- The policy is bound to the session and enforced in load ----

#[tokio::test]
async fn load_without_a_policy_is_refused_fail_closed() {
    // No replies queued beyond hello: the refusal happens BEFORE anything is sent.
    let (mut s, log) = session_without_policy(vec![]).await;
    match s
        .load_configuration(
            "set interfaces ge-0/0/1 unit 1 vlan-id 1",
            LoadAction::Merge,
            Format::Set,
        )
        .await
    {
        Err(NetconfError::Policy(reason)) => assert!(reason.contains("no policy bound")),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert!(!sent_str(&log).contains("load-configuration"));
}

#[tokio::test]
async fn load_outside_the_scope_is_refused_in_the_library() {
    let (mut s, log) = session(vec![]).await;
    s.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw));
    match s
        .load_configuration("set system host-name evil", LoadAction::Merge, Format::Set)
        .await
    {
        Err(NetconfError::Policy(_)) => {}
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert!(!sent_str(&log).contains("load-configuration"));
}

#[tokio::test]
async fn load_text_or_xml_is_refused_without_a_deliberate_all_free_rwd() {
    let (mut s, log) = session(vec![]).await;
    // Even all_free(Rw) is not enough: Text and XML cannot be parsed and checked.
    s.set_policy(ConfigPolicy::all_free(Access::Rw));
    match s
        .load_configuration("<configuration/>", LoadAction::Merge, Format::Xml)
        .await
    {
        Err(NetconfError::Policy(reason)) => assert!(reason.contains("all_free(Rwd)")),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    match s
        .load_configuration("system { host-name r1; }", LoadAction::Merge, Format::Text)
        .await
    {
        Err(NetconfError::Policy(reason)) => assert!(reason.contains("all_free(Rwd)")),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert!(!sent_str(&log).contains("load-configuration"));
}

#[tokio::test]
async fn load_xml_passes_with_a_deliberate_all_free_rwd() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.set_policy(ConfigPolicy::all_free(Access::Rwd));
    s.load_configuration("<configuration/>", LoadAction::Merge, Format::Xml)
        .await
        .unwrap();
    assert!(sent_str(&log).contains("load-configuration"));
}

#[tokio::test]
async fn load_of_an_unparsable_set_payload_is_refused() {
    let (mut s, log) = session(vec![]).await;
    s.set_policy(ConfigPolicy::all_free(Access::Rwd));
    match s
        .load_configuration("frobnicate everything", LoadAction::Merge, Format::Set)
        .await
    {
        Err(NetconfError::Policy(_)) => {}
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert!(!sent_str(&log).contains("load-configuration"));
}

// ---- Read gating on sensitive subtrees, and the command filter ----

/// **Without a bound policy nothing is permitted** (0.5.11). `show` and reads used to
/// run under the default rules; now every typed helper refuses, with the same words
/// as `load_configuration`, and nothing is sent. The consumer defines the policy it
/// uses; until it does, netconf does nothing on its behalf.
#[tokio::test]
async fn nothing_is_permitted_without_a_policy() {
    let (mut s, log) = session_without_policy(vec![]).await;
    let refused = |r: Result<String, NetconfError>, what: &str| match r {
        Err(NetconfError::Policy(reason)) => {
            assert!(reason.contains("no policy bound"), "{what}: {reason}")
        }
        other => panic!("{what}: expected a Policy refusal, got {other:?}"),
    };
    refused(s.command("show version").await, "command");
    refused(
        s.get_configuration(Some("<configuration><interfaces/></configuration>"))
            .await,
        "get_configuration",
    );
    refused(s.compare().await, "compare");
    refused(s.lock().await, "lock");
    refused(s.commit(None).await, "commit");
    refused(s.rollback(0).await, "rollback");
    assert!(
        !sent_str(&log).contains("<rpc "),
        "nothing may be sent: {}",
        sent_str(&log)
    );
}

/// **`all_deny` permits nothing, bound explicitly** — the same as no policy, said
/// out loud.
#[tokio::test]
async fn all_deny_refuses_every_helper() {
    let (mut s, log) = session_without_policy(vec![]).await;
    s.set_policy(ConfigPolicy::all_deny().allow_command("show version"));
    for (what, r) in [
        ("command", s.command("show version").await),
        ("get_configuration", s.get_configuration(None).await),
        ("compare", s.compare().await),
    ] {
        match r {
            Err(NetconfError::Policy(reason)) => {
                assert!(reason.contains("all-deny"), "{what}: {reason}")
            }
            other => panic!("{what}: expected a Policy refusal, got {other:?}"),
        }
    }
    assert!(matches!(s.lock().await, Err(NetconfError::Policy(_))));
    assert!(matches!(s.commit(None).await, Err(NetconfError::Policy(_))));
    assert!(!sent_str(&log).contains("<rpc "), "{}", sent_str(&log));
}

/// **A policy that can change nothing commits nothing** (0.5.11): `read_only`,
/// `all_free(Ro)` and rules without a change grant refuse `commit`,
/// `commit_confirmed` and `load_configuration` before anything is sent, while
/// `show` and reads go through. Rollback to a previous configuration loads it
/// whole, which the filter cannot read, so it requires `all_free(Rwd)` like a
/// `Text` load.
///
/// **And it does not touch the candidate** (0.7.0): `lock`, `unlock`,
/// `discard_changes` and `rollback(0)` are refused too. They passed as reads,
/// though the candidate is shared: a lock shuts others out of it, and a discard
/// throws away what they had in it.
///
/// **The refusal of a change names the commit check too** (0.8.0).
#[tokio::test]
async fn the_refusal_of_a_change_names_the_commit_check() {
    let (mut s, _log) = session_without_policy(vec![]).await;
    s.set_policy(ConfigPolicy::read_only());
    match s.commit_check().await {
        Err(NetconfError::Policy(reason)) => assert_eq!(
            reason,
            "the policy bound to this session permits no change — no load, no commit, no \
             commit check, no rollback, no lock and no discard; it has no change grant, or is \
             read_only or all_free(Ro)"
        ),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
}

/// **Nor does it check a commit** (0.8.0): `commit_check` is refused too, since on
/// Junos a commit check confirms a pending confirmed commit.
#[tokio::test]
async fn a_policy_that_changes_nothing_commits_nothing() {
    for policy in [
        ConfigPolicy::read_only(),
        ConfigPolicy::all_free(Access::Ro),
        ConfigPolicy::with_default_floor(),
    ] {
        let (mut s, log) = session_without_policy(vec![text_reply("x")]).await;
        let what = policy.describe();
        s.set_policy(policy);
        s.command("show version")
            .await
            .unwrap_or_else(|e| panic!("{what}: show must pass: {e:?}"));
        for (step, r) in [
            ("commit", s.commit(None).await.map(|_| ())),
            (
                "commit_confirmed",
                s.commit_confirmed(5, None).await.map(|_| ()),
            ),
            ("commit_check", s.commit_check().await.map(|_| ())),
            ("rollback 1", s.rollback(1).await.map(|_| ())),
            ("rollback 0", s.rollback(0).await.map(|_| ())),
            ("lock", s.lock().await.map(|_| ())),
            ("unlock", s.unlock().await.map(|_| ())),
            ("discard", s.discard_changes().await.map(|_| ())),
            (
                "load",
                s.load_configuration(
                    "set interfaces ge-0/0/1 unit 1 vlan-id 1",
                    LoadAction::Merge,
                    Format::Set,
                )
                .await
                .map(|_| ()),
            ),
        ] {
            match r {
                Err(NetconfError::Policy(reason)) => assert!(
                    reason.contains("no change") || reason.contains("rollback"),
                    "{what}, {step}: {reason}"
                ),
                other => panic!("{what}, {step}: expected a Policy refusal, got {other:?}"),
            }
        }
        // The `show` is the one request that went out.
        let sent = sent_str(&log);
        assert_eq!(sent.matches("<rpc ").count(), 1, "{what}: {sent}");
        assert!(sent.contains("<command"), "{what}: {sent}");
    }
    // With a change grant the candidate may be locked, discarded and unlocked.
    let (mut s, log) = session(vec![
        ok_reply_any(),
        ok_reply_any(),
        ok_reply_any(),
        ok_reply_any(),
    ])
    .await;
    s.lock().await.expect("lock");
    s.discard_changes().await.expect("discard");
    s.rollback(0).await.expect("rollback 0");
    s.unlock().await.expect("unlock");
    assert_eq!(sent_str(&log).matches("<rpc ").count(), 4);
    // With a change grant the commit goes through, and rollback 1 still needs all_free(Rwd).
    let (mut s, _l) = session(vec![ok_reply()]).await;
    s.commit(None).await.unwrap();
    assert!(matches!(s.rollback(1).await, Err(NetconfError::Policy(_))));
    let (mut s, log) = session_without_policy(vec![ok_reply()]).await;
    s.set_policy(ConfigPolicy::all_free(Access::Rwd));
    s.rollback(1).await.unwrap();
    assert!(sent_str(&log).contains("rollback=\"1\""));
}

#[tokio::test]
async fn request_commands_are_refused_without_a_grant() {
    let (mut s, log) = session(vec![]).await;
    // Under the ordinary policy, with or without change grants: request is outside
    // the rule set.
    match s.command("request system reboot").await {
        Err(NetconfError::Policy(reason)) => assert!(reason.contains("allow_command")),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    s.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd));
    assert!(matches!(
        s.command("clear bgp neighbor").await,
        Err(NetconfError::Policy(_))
    ));
    assert!(!sent_str(&log).contains("request"));
}

#[tokio::test]
async fn request_commands_need_an_explicit_grant_or_all_free_rwd() {
    let (mut s, _l) = session(vec![text_reply("ok"), text_reply("ok")]).await;
    s.set_policy(ConfigPolicy::with_default_floor().allow_command("request system reboot"));
    s.command("request system reboot").await.unwrap();
    // The all/all rule lets it through as well.
    s.set_policy(ConfigPolicy::all_free(Access::Rwd));
    s.command("restart routing").await.unwrap();
}

/// An empty grant grants nothing. A grant with no tokens is a prefix of every
/// command, so `allow_command("")` — what a missing configuration value becomes —
/// used to let `request`, `clear` and the rest through.
#[tokio::test]
async fn an_empty_command_grant_grants_nothing() {
    for blank in ["", "   ", "\t"] {
        let (mut s, log) = session(vec![]).await;
        s.set_policy(ConfigPolicy::with_default_floor().allow_command(blank));
        assert!(
            matches!(
                s.command("request system reboot").await,
                Err(NetconfError::Policy(_))
            ),
            "{blank:?} must not grant anything"
        );
        assert!(!sent_str(&log).contains("request"), "{blank:?}");
        assert!(
            s.policy().unwrap().command_allows().is_empty(),
            "{blank:?} must not be recorded as a grant"
        );
    }
}

/// A command that holds a line break is refused before anything is sent, under the
/// ordinary policy with and without change grants: the line after the break is
/// nothing the gate has read.
#[tokio::test]
async fn a_command_with_a_line_break_is_not_sent() {
    let (mut s, log) = session(vec![]).await;
    for cmd in [
        "show interfaces\rrequest system reboot",
        "show interfaces\nrequest system reboot",
    ] {
        match s.command(cmd).await {
            Err(NetconfError::Policy(reason)) => assert!(reason.contains("control character")),
            other => panic!("{cmd:?}: expected a Policy refusal, got {other:?}"),
        }
    }
    s.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd));
    assert!(matches!(
        s.command("show interfaces\rrequest system reboot").await,
        Err(NetconfError::Policy(_))
    ));
    assert!(!sent_str(&log).contains("<command"), "{}", sent_str(&log));
}

/// A set payload with a lone carriage return is refused before anything is sent,
/// under a scoped policy: the device would read a line the filter has not.
#[tokio::test]
async fn a_set_payload_with_a_lone_carriage_return_is_not_sent() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.set_policy(
        ConfigPolicy::with_default_floor()
            .grant(Scope::LogicalUnits, Access::Rwd)
            .grant(Scope::Protocols, Access::Rwd),
    );
    for payload in [
        "#\rdelete protocols",
        "set interfaces ge-0/0/1 unit 1 description x\rdelete system",
    ] {
        match s
            .load_configuration(payload, LoadAction::Merge, Format::Set)
            .await
        {
            Err(NetconfError::Policy(reason)) => {
                assert!(reason.contains("control character"), "{reason}")
            }
            other => panic!("{payload:?}: expected a Policy refusal, got {other:?}"),
        }
    }
    assert!(
        !sent_str(&log).contains("<load-configuration"),
        "{}",
        sent_str(&log)
    );
}

/// The characters a commit comment refuses, each with how the refusal names it.
const REFUSED_IN_A_COMMENT: [(char, &str); 7] = [
    ('\u{0}', "a control character, U+0000"),
    ('\u{1b}', "a control character, U+001B"),
    ('\r', "a control character, U+000D"),
    ('\n', "a control character, U+000A"),
    ('\u{7f}', "a control character, U+007F"),
    ('æ', "a character outside printable ASCII, U+00E6"),
    ('\u{2028}', "a character outside printable ASCII, U+2028"),
];

/// The refusal of a comment holding the character named.
fn refused_comment(named: &str) -> String {
    format!(
        "{named}, in the commit comment — a comment is one line of printable ASCII, and only \
         a tab may appear in it besides (denied, fail-closed)"
    )
}

/// **A commit comment is one line of printable ASCII** (0.7.0), the rule a command
/// is held to: a control character, or a character outside ASCII, is refused as
/// `Policy`, naming its code point and not echoing it, and nothing is sent. Such a
/// character went into `<log>` as it stood: a NUL or an ESC made the request
/// invalid XML, and a line break made a log of several lines.
#[tokio::test]
async fn a_commit_comment_outside_printable_ascii_is_not_sent() {
    let (mut s, log) = session(vec![]).await;
    for (c, named) in REFUSED_IN_A_COMMENT {
        let comment = format!("ticket{c}4711");
        match s.commit(Some(&comment)).await {
            Err(NetconfError::Policy(reason)) => {
                assert_eq!(reason, refused_comment(named), "{comment:?}");
                assert!(!reason.contains(c), "{comment:?}: {reason}");
            }
            other => panic!("{comment:?}: expected a Policy refusal, got {other:?}"),
        }
    }
    let sent = sent_str(&log);
    assert!(!sent.contains("commit-configuration"), "{sent}");
    assert!(!sent.contains("<rpc "), "nothing may be sent: {sent}");
}

/// A confirmed commit holds its comment to the same rule (0.7.0), and refuses it
/// before anything is sent: the commit history it reads first is not read either.
#[tokio::test]
async fn a_confirmed_commit_comment_outside_printable_ascii_is_not_sent() {
    let (mut s, log) = session(vec![]).await;
    for (c, named) in REFUSED_IN_A_COMMENT {
        let comment = format!("ticket{c}4711");
        match s.commit_confirmed(5, Some(&comment)).await {
            Err(NetconfError::Policy(reason)) => {
                assert_eq!(reason, refused_comment(named), "{comment:?}")
            }
            other => panic!("{comment:?}: expected a Policy refusal, got {other:?}"),
        }
    }
    let sent = sent_str(&log);
    assert!(!sent.contains("commit-configuration"), "{sent}");
    assert!(!sent.contains("get-commit-information"), "{sent}");
    assert!(!sent.contains("<rpc "), "nothing may be sent: {sent}");
}

/// **A confirm timeout outside 1 to 65535 minutes is refused before anything is
/// sent** (0.8.0), as `Policy`, with a text that names it: the commit history is
/// not read, and the timeout does not go out. 65535 goes out.
#[tokio::test]
async fn a_confirm_timeout_outside_1_to_65535_is_refused_before_anything_is_sent() {
    let (mut s, log) = session(vec![info_before(), ok_reply_any(), info_a()]).await;
    for minutes in [0, 65536] {
        match s.commit_confirmed(minutes, None).await {
            Err(NetconfError::Policy(reason)) => assert_eq!(
                reason,
                format!(
                    "the confirm timeout is {minutes} minutes — it is 1 to 65535 (denied, \
                     fail-closed)"
                )
            ),
            other => panic!("{minutes}: expected a Policy refusal, got {other:?}"),
        }
        let sent = sent_str(&log);
        assert!(
            !sent.contains("<rpc "),
            "{minutes}: nothing may be sent: {sent}"
        );
    }
    s.commit_confirmed(65535, None).await.unwrap();
    let sent = sent_str(&log);
    assert!(
        sent.contains("<confirm-timeout>65535</confirm-timeout>"),
        "{sent}"
    );
}

/// **A commit comment is at most 512 characters** (0.7.0), the most Junos takes on
/// one line: 512 goes out, 513 is refused, and nothing is sent for it.
#[tokio::test]
async fn a_commit_comment_is_at_most_512_characters() {
    assert_eq!(MAX_COMMIT_COMMENT, 512);
    let (mut s, log) = session(vec![ok_reply()]).await;
    let longest = "x".repeat(512);
    s.commit(Some(&longest)).await.unwrap();
    assert!(sent_str(&log).contains(&format!("<log>{longest}</log>")));
    let before = sent_str(&log);
    match s.commit(Some(&"x".repeat(513))).await {
        Err(NetconfError::Policy(reason)) => assert_eq!(
            reason,
            "the commit comment is 513 characters — a comment is at most 512 (denied, \
             fail-closed)"
        ),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert_eq!(
        sent_str(&log),
        before,
        "nothing may be sent for the refused commit"
    );
}

/// The characters of a commit comment are checked before its length (0.7.0): a
/// comment that is too long and holds a line feed is refused for the line feed, and
/// nothing is sent.
#[tokio::test]
async fn a_commit_comment_is_checked_for_its_characters_before_its_length() {
    let (mut s, log) = session(vec![]).await;
    let comment = format!("{}\n{}", "x".repeat(300), "x".repeat(299));
    assert_eq!(comment.chars().count(), 600);
    match s.commit(Some(&comment)).await {
        Err(NetconfError::Policy(reason)) => {
            assert_eq!(reason, refused_comment("a control character, U+000A"))
        }
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert!(
        !sent_str(&log).contains("<rpc "),
        "nothing may be sent: {}",
        sent_str(&log)
    );
}

/// A tab is allowed in a commit comment, as in a command, and so are `&`, `<` and
/// `>`: they go out escaped inside `<log>`, in the plain commit and the confirmed
/// one.
#[tokio::test]
async fn a_commit_comment_with_a_tab_and_markup_characters_goes_out_escaped() {
    let (mut s, log) = session(vec![
        ok_reply_any(),
        info_before(),
        ok_reply_any(),
        info_a(),
    ])
    .await;
    let comment = "R&D\t<ticket> 4711";
    s.commit(Some(comment)).await.unwrap();
    s.commit_confirmed(5, Some(comment)).await.unwrap();
    let sent = sent_str(&log);
    assert_eq!(
        sent.matches("<log>R&amp;D\t&lt;ticket&gt; 4711</log>")
            .count(),
        2,
        "{sent}"
    );
}

/// **The comment's rule is about how it is written, not about access** (0.7.0): it
/// holds under `all_free(Rwd)` too, as a command's does.
#[tokio::test]
async fn the_commit_comment_rule_holds_under_all_free_rwd() {
    let (mut s, log) = session_without_policy(vec![]).await;
    s.set_policy(ConfigPolicy::all_free(Access::Rwd));
    match s.commit(Some("ticket 4711\nsecond line")).await {
        Err(NetconfError::Policy(reason)) => {
            assert_eq!(reason, refused_comment("a control character, U+000A"))
        }
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert!(
        !sent_str(&log).contains("<rpc "),
        "nothing may be sent: {}",
        sent_str(&log)
    );
}

/// **A confirming commit checks its comment before it reads the device** (0.7.0).
/// With a confirmed commit made on this session waiting, a comment that cannot be
/// sent is refused before the check a confirming commit makes: nothing is sent for
/// the call — no `<get-commit-information/>`, no compare, no commit.
#[tokio::test]
async fn a_confirming_commit_refuses_its_comment_before_it_reads_the_device() {
    let empty_diff = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information>\
         <configuration-output/></configuration-information></rpc-reply>"
    ));
    // The replies to the check a confirming commit makes are queued: a check made
    // before the comment's would go through, and show in what is sent.
    let (mut s, log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        info_a(),
        empty_diff,
    ])
    .await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    assert!(
        s.confirmed_commit().is_some(),
        "a confirmed commit is waiting"
    );
    let before = sent_str(&log);
    match s.commit(Some("ticket 4711\nsecond line")).await {
        Err(NetconfError::Policy(reason)) => {
            assert_eq!(reason, refused_comment("a control character, U+000A"))
        }
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert_eq!(
        sent_str(&log),
        before,
        "nothing may be sent for the refused commit"
    );
}

#[tokio::test]
async fn sensitive_show_configuration_is_gated_by_a_read_grant() {
    let (mut s, _l) = session(vec![text_reply("...")]).await;
    // Refused by default, including the Junos abbreviation («conf sys»).
    assert!(matches!(
        s.command("show configuration system").await,
        Err(NetconfError::Policy(_))
    ));
    assert!(matches!(
        s.command("show conf sys").await,
        Err(NetconfError::Policy(_))
    ));
    // With the grant: allowed.
    s.set_policy(ConfigPolicy::with_default_floor().allow_read("system"));
    s.command("show configuration system").await.unwrap();
}

#[tokio::test]
async fn non_sensitive_show_configuration_is_open_by_default() {
    let (mut s, _l) = session(vec![text_reply("...")]).await;
    s.command("show configuration interfaces ge-0/0/1")
        .await
        .unwrap();
}

#[tokio::test]
async fn getting_the_whole_config_needs_every_sensitive_grant() {
    let (mut s, _l) = session(vec![]).await;
    match s.get_configuration(None).await {
        Err(NetconfError::Policy(reason)) => assert!(reason.contains("FULL configuration")),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    // all_free is deliberate full control, so the read goes through.
    let (mut s2, _l2) = session(vec![text_reply("<configuration/>")]).await;
    s2.set_policy(ConfigPolicy::all_free(Access::Ro));
    s2.get_configuration(None).await.unwrap();
}

#[tokio::test]
async fn get_with_a_filter_gates_only_on_sensitive_subtrees() {
    let (mut s, _l) = session(vec![text_reply("...")]).await;
    // Not sensitive, so open by default.
    s.get_configuration(Some("<configuration><interfaces/></configuration>"))
        .await
        .unwrap();
    // Sensitive: refused without the grant ...
    assert!(matches!(
        s.get_configuration(Some("<configuration><system/></configuration>"))
            .await,
        Err(NetconfError::Policy(_))
    ));
    assert!(matches!(
        s.get_configuration(Some("<configuration><security/></configuration>"))
            .await,
        Err(NetconfError::Policy(reason)) if reason
            == "reading `security` requires an explicit read grant (allow_read) — it carries \
                device secrets"
    ));
    // ... and allowed with it.
    let (mut s2, _l2) = session(vec![text_reply("...")]).await;
    s2.set_policy(ConfigPolicy::with_default_floor().allow_read("system"));
    s2.get_configuration(Some("<configuration><system/></configuration>"))
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// Read gating and XML namespaces
// ---------------------------------------------------------------------------

/// A filter element is matched exactly, not as an abbreviation. XML never
/// abbreviates, so the prefix tolerance the CLI needs («sys» for «system») only
/// produced false refusals here: a BGP `<group>` was taken for `groups`.
#[tokio::test]
async fn a_filter_element_is_matched_exactly_not_as_an_abbreviation() {
    let (mut s, _l) = session(vec![text_reply("x")]).await;
    s.set_policy(ConfigPolicy::with_default_floor());
    let filter = "<configuration><protocols><bgp><group/></bgp></protocols></configuration>";
    s.get_configuration(Some(filter))
        .await
        .expect("a BGP group read must not be taken for `groups`");

    // A sensitive tree spelled out is still refused.
    let (mut s, _l) = session(vec![]).await;
    s.set_policy(ConfigPolicy::with_default_floor());
    assert!(matches!(
        s.get_configuration(Some("<configuration><groups/></configuration>"))
            .await,
        Err(NetconfError::Policy(_))
    ));
}

/// **One parser reads the filter, for the gate and for the device.** It must be
/// well-formed XML whose elements all close inside it, with no `]]>]]>`. Markup that
/// closed `<get-configuration>`, or the end-of-message sequence, used to reach the
/// device as more than a filter, past a gate that read it differently. Nothing is
/// sent when the filter is refused.
#[tokio::test]
async fn a_filter_that_is_not_one_closed_xml_tree_is_refused() {
    for filter in [
        "<configuration/></get-configuration>",
        "<configuration><interfaces/>",
        "<configuration><interfaces></configuration>",
        "<configuration/>]]>]]>",
        "<?xml version=\"1.0\"?><configuration/>",
    ] {
        let (mut s, log) = session(vec![]).await;
        s.set_policy(ConfigPolicy::with_default_floor());
        match s.get_configuration(Some(filter)).await {
            Err(NetconfError::Policy(reason)) => {
                assert!(reason.contains("filter"), "{filter}: {reason}");
            }
            other => panic!("{filter}: expected a Policy refusal, got {other:?}"),
        }
        assert!(
            !sent_str(&log).contains("get-configuration"),
            "{filter}: something was sent"
        );
    }
}

/// **No processing instruction, doctype or entity declaration in a filter.** Only
/// elements and text belong in one. A `<?…?>` or a `<!DOCTYPE …>` — with or without
/// an internal subset declaring entities — is refused by the gate's own rule; an
/// `<!ENTITY …>` outside a doctype is not XML at all and is refused as not
/// well-formed. Nothing is sent in any case.
#[tokio::test]
async fn a_filter_with_a_processing_instruction_or_doctype_is_refused() {
    for (filter, why) in [
        ("<?pi data?><configuration/>", "only elements and text"),
        (
            "<configuration><?junos x?><interfaces/></configuration>",
            "only elements and text",
        ),
        (
            "<!DOCTYPE configuration><configuration/>",
            "only elements and text",
        ),
        (
            "<!DOCTYPE x [<!ENTITY a \"b\">]><configuration/>",
            "only elements and text",
        ),
        ("<!ENTITY a \"b\"><configuration/>", "not well-formed"),
        (
            "<configuration><!ENTITY a \"b\"></configuration>",
            "not well-formed",
        ),
    ] {
        let (mut s, log) = session(vec![]).await;
        s.set_policy(ConfigPolicy::with_default_floor());
        match s.get_configuration(Some(filter)).await {
            Err(NetconfError::Policy(reason)) => {
                assert!(reason.contains(why), "{filter}: {reason}");
            }
            other => panic!("{filter}: expected a Policy refusal, got {other:?}"),
        }
        assert!(
            !sent_str(&log).contains("get-configuration"),
            "{filter}: something was sent"
        );
    }
}

/// An end tag that closes nothing the filter opened is refused. quick-xml refuses it
/// itself, before the gate sees an end event, so the gate keeps no check of its own.
#[tokio::test]
async fn an_end_tag_that_closes_nothing_is_refused() {
    for filter in [
        "</configuration>",
        "<configuration/></get-configuration>",
        "<configuration></configuration></configuration>",
    ] {
        let (mut s, log) = session(vec![]).await;
        s.set_policy(ConfigPolicy::with_default_floor());
        match s.get_configuration(Some(filter)).await {
            Err(NetconfError::Policy(reason)) => {
                assert!(reason.contains("not well-formed"), "{filter}: {reason}");
            }
            other => panic!("{filter}: expected a Policy refusal, got {other:?}"),
        }
        assert!(!sent_str(&log).contains("get-configuration"), "{filter}");
    }
}

/// **A namespace prefix must not walk past the read gate.**
///
/// The gate compares the elements a filter names against the sensitive trees. It
/// used to read the token before the colon, so `<junos:system/>` presented itself
/// as `junos` — a name on nobody's list — and the read went through. Any prefix
/// at all was enough.
#[tokio::test]
async fn a_namespace_prefix_does_not_bypass_the_read_gate() {
    for filter in [
        "<configuration><system/></configuration>",
        "<configuration><junos:system/></configuration>",
        "<configuration><nc:system/></configuration>",
        "<configuration><anything:system/></configuration>",
    ] {
        let (mut s, _l) = session(vec![text_reply("x")]).await;
        s.set_policy(ConfigPolicy::with_default_floor()); // no read grants
        let err = s
            .get_configuration(Some(filter))
            .await
            .expect_err("a sensitive tree must be refused however it is spelled");
        match err {
            NetconfError::Policy(reason) => {
                assert!(reason.contains("system"), "{filter}: {reason}");
            }
            other => panic!("{filter}: expected a Policy refusal, got {other:?}"),
        }
    }
}

/// And the prefix must not break the ordinary case either: a non-sensitive tree
/// stays readable whether or not it carries one.
#[tokio::test]
async fn a_namespace_prefix_does_not_gate_a_harmless_tree() {
    for filter in [
        "<configuration><interfaces/></configuration>",
        "<configuration><junos:interfaces/></configuration>",
    ] {
        let (mut s, _l) = session(vec![text_reply("x")]).await;
        s.set_policy(ConfigPolicy::with_default_floor());
        s.get_configuration(Some(filter))
            .await
            .unwrap_or_else(|e| panic!("{filter} should be readable: {e:?}"));
    }
}

/// **`Format::Xml` must send XML, not a string that looks like XML.**
///
/// The payload used to go through the same escaping as the text formats, so
/// `<system/>` left as `&lt;system/&gt;`. Junos needs real child elements inside
/// `<configuration>`; given escaped text it answers with a syntax error. The
/// format was unusable against a device.
#[tokio::test]
async fn xml_payloads_are_not_escaped_into_text() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.set_policy(ConfigPolicy::all_free(Access::Rwd)); // Xml needs the deliberate policy
    s.load_configuration(
        "<system><host-name>edge1</host-name></system>",
        LoadAction::Merge,
        Format::Xml,
    )
    .await
    .unwrap();
    let sent = sent_str(&log);
    assert!(
        sent.contains(
            "<configuration><system><host-name>edge1</host-name></system></configuration>"
        ),
        "the XML must arrive as elements: {sent}"
    );
    assert!(
        !sent.contains("&lt;system"),
        "the payload was escaped into text: {sent}"
    );
}

/// The text formats still escape, because there the payload IS text.
#[tokio::test]
async fn text_payloads_are_still_escaped() {
    let (mut s, log) = session(vec![ok_reply()]).await;
    s.set_policy(ConfigPolicy::all_free(Access::Rwd));
    s.load_configuration(
        "system { host-name \"a & b\"; }",
        LoadAction::Merge,
        Format::Text,
    )
    .await
    .unwrap();
    assert!(
        sent_str(&log).contains("a &amp; b"),
        "text must be escaped: {}",
        sent_str(&log)
    );
}

/// **The filter is read strictly, and what was read is what is sent.** The parser is
/// lenient in places the gate is not: `<system\x0c/>` named a target `system\x0c`,
/// on nobody's list, while the original text went to the device, which may read it
/// as `system`. What goes to the device is now serialized from what the gate read,
/// and the reading refuses what the parser would have let through: a name that is
/// not an ASCII XML name, an unquoted or repeated attribute, `<` in a value, an
/// unknown entity, a comment, CDATA, a control character. Nothing is sent then.
#[tokio::test]
async fn a_filter_is_read_strictly_and_what_was_read_is_what_is_sent() {
    for (filter, why) in [
        ("<configuration><system\x0c/></configuration>", "not a name"),
        (
            "<configuration><interfaces a=b/></configuration>",
            "attribute",
        ),
        (
            "<configuration><interfaces a=\"1\" a=\"2\"/></configuration>",
            "attribute",
        ),
        (
            "<configuration><interfaces a=\"<\"/></configuration>",
            "`<`",
        ),
        (
            "<configuration><interfaces/>&undefined;</configuration>",
            "entity",
        ),
        (
            "<configuration><!-- c --><interfaces/></configuration>",
            "no comment",
        ),
        ("<configuration><![CDATA[x]]></configuration>", "no CDATA"),
        (
            "<configuration><interfaces>a\u{7}b</interfaces></configuration>",
            "control character",
        ),
        (
            "<configuration><interfaces>a&#12;b</interfaces></configuration>",
            "control character",
        ),
        (
            "<configuration><interfaces>a&#xD;b</interfaces></configuration>",
            "control character",
        ),
        (
            "<configuration><interfaces a=\"x&#12;y\"/></configuration>",
            "control character",
        ),
        (
            "<configuration><interfaces 1a=\"x\"/></configuration>",
            "not a name",
        ),
    ] {
        let (mut s, log) = session(vec![]).await;
        match s.get_configuration(Some(filter)).await {
            Err(NetconfError::Policy(reason)) => {
                assert!(reason.contains(why), "{filter:?}: {reason}");
            }
            other => panic!("{filter:?}: expected a Policy refusal, got {other:?}"),
        }
        assert!(
            !sent_str(&log).contains("get-configuration"),
            "{filter:?}: something was sent"
        );
    }

    // What is read is what is sent: formatting whitespace is gone, entities are
    // resolved and written back, prefixes and attributes are kept.
    let (mut s, log) = session(vec![text_reply("x")]).await;
    s.get_configuration(Some(
        "<configuration>\n  <junos:interfaces xmlns:junos=\"x\" a=\"1&amp;2\">\n    \
         <interface><name>ge-0/0/0 &lt; 1</name></interface>\n  </junos:interfaces>\n</configuration>",
    ))
    .await
    .unwrap();
    assert!(
        sent_str(&log).contains(
            "<get-configuration><configuration><junos:interfaces xmlns:junos=\"x\" a=\"1&amp;2\">\
             <interface><name>ge-0/0/0 &lt; 1</name></interface></junos:interfaces></configuration>\
             </get-configuration>"
        ),
        "{}",
        sent_str(&log)
    );
}

/// **A tab, a carriage return or a line feed written directly in an attribute
/// value refuses the filter** (0.8.0), as every other control character does. The
/// XML reader turns the three into a space, and the value went out with one.
#[tokio::test]
async fn a_tab_cr_or_lf_written_in_an_attribute_value_refuses_the_filter() {
    for (c, code) in [('\t', "U+0009"), ('\r', "U+000D"), ('\n', "U+000A")] {
        let filter = format!("<configuration><interfaces a=\"x{c}y\"/></configuration>");
        let (mut s, log) = session(vec![text_reply("x")]).await;
        match s.get_configuration(Some(&filter)).await {
            Err(NetconfError::Policy(reason)) => assert_eq!(
                reason,
                format!(
                    "get_configuration filter: a control character, {code}, in the value of \
                     the attribute `a` (denied, fail-closed)"
                )
            ),
            other => panic!("{filter:?}: expected a Policy refusal, got {other:?}"),
        }
        assert!(
            !sent_str(&log).contains("get-configuration"),
            "{filter:?}: something was sent"
        );
    }
}

/// **What the device returns is redacted before it leaves the crate** (0.5.11) —
/// `show` output, configuration and the raw `rpc` reply alike — unless the policy
/// lets the device's secrets through: `allow_secrets`, or `all_free`, which redacts
/// nothing. The marker says what was there and how to read it.
#[tokio::test]
async fn what_the_device_returns_is_redacted_unless_the_policy_allows_secrets() {
    let show = "login {\n    user x {\n        authentication {\n            \
                encrypted-password \"$9$secretHASH\"; ## SECRET-DATA\n        }\n    }\n}";
    let xml = "<configuration><system><login><user><name>x</name><authentication>\
               <encrypted-password>$9$secretHASH</encrypted-password></authentication>\
               </user></login></system></configuration>";

    // The ordinary policy, with the sensitive tree granted for reading.
    let (mut s, _l) = session(vec![text_reply(show), text_reply(xml)]).await;
    s.set_policy(ConfigPolicy::with_default_floor().allow_read("system"));
    let out = s.command("show configuration system login").await.unwrap();
    assert!(!out.contains("secretHASH"), "{out}");
    assert!(
        out.contains(netconf::REDACTED) && out.contains("encrypted-password"),
        "{out}"
    );
    let cfg = s
        .get_configuration(Some("<configuration><system/></configuration>"))
        .await
        .unwrap();
    assert!(!cfg.contains("secretHASH"), "{cfg}");
    assert!(
        cfg.contains("<encrypted-password>") && cfg.contains(netconf::REDACTED),
        "{cfg}"
    );

    // allow_secrets, and all_free, let them through.
    for policy in [
        ConfigPolicy::with_default_floor()
            .allow_read("system")
            .allow_secrets(),
        ConfigPolicy::all_free(Access::Ro),
    ] {
        let (mut s, _l) = session(vec![text_reply(show)]).await;
        assert!(policy.secrets_allowed());
        s.set_policy(policy);
        let out = s.command("show configuration system login").await.unwrap();
        assert!(out.contains("secretHASH"), "{out}");
    }

    // The raw rpc layer goes around the gates, not around the redaction — with no
    // policy bound there is nothing that lets a secret out.
    let (mut s, _l) = session_without_policy(vec![text_reply(xml)]).await;
    let raw = s.rpc("<get-configuration/>").await.unwrap();
    assert!(!raw.contains("secretHASH"), "{raw}");
    assert!(raw.contains(netconf::REDACTED), "{raw}");
}

/// **A reply with a line longer than the filter reads is refused** (0.8.0) when the
/// policy filters, typed read and raw `rpc` alike: `Protocol`, carrying the reply
/// through the filter, which hides that line and what follows it. Under `allow_secrets`
/// the filter does not run, and the reply comes whole.
#[tokio::test]
async fn a_reply_with_a_line_past_the_filters_bound_is_refused_unless_secrets_are_allowed() {
    let long = "x".repeat(256 * 1024 + 1);
    let head = format!("<rpc-reply xmlns=\"{BASE_1_0}\"><output>");
    let reply = format!("{head}\n{long}\n</output></rpc-reply>");
    let refused = |result: Result<String, NetconfError>| match result {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "rpc-reply: a line of the reply (262145 B) exceeds the maximum (262144 B) the \
                 secret filter reads in one line"
            );
            assert_eq!(
                received.as_deref(),
                Some(
                    format!(
                        "{head}\n[SENSITIVE: a line of 262145 B is over the 262144 B netconf's \
                         filter reads in one line; it and what follows are hidden — \
                         allow_secrets() on the policy shows them]"
                    )
                    .as_str()
                )
            );
        }
        other => panic!("expected Protocol, got {:.300}", format!("{other:?}")),
    };
    let interfaces = Some("<configuration><interfaces/></configuration>");

    let (mut s, _l) = session(vec![eom(&reply)]).await;
    refused(s.get_configuration(interfaces).await);
    let (mut s, _l) = session_without_policy(vec![eom(&reply)]).await;
    refused(s.rpc("<get-configuration/>").await);

    let (mut s, _l) = session(vec![eom(&reply)]).await;
    s.set_policy(ConfigPolicy::with_default_floor().allow_secrets());
    assert!(s.get_configuration(interfaces).await.unwrap() == reply);
}

/// **After a reply refused for a line past the filter's bound, the refusal says it
/// came** (0.8.0): its answer has come, and what the request did on the device is not
/// known.
#[tokio::test]
async fn after_a_reply_with_a_line_past_the_filters_bound_the_refusal_says_it_came_whole() {
    let long = "x".repeat(256 * 1024 + 1);
    let reply = format!("<rpc-reply xmlns=\"{BASE_1_0}\"><output>\n{long}\n</output></rpc-reply>");
    let (mut s, _l) = session_without_policy(vec![eom(&reply)]).await;
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(
                detail.contains("secret filter reads in one line"),
                "{detail}"
            );
        }
        other => panic!("expected Protocol, got {:.300}", format!("{other:?}")),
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

/// A reply whose first line opens two elements and each of the 1023 lines after it one
/// more, all closed on its last line: the 1023rd of those lines takes the elements open
/// past the 1024 the filter keeps track of.
fn reply_past_the_open_elements_bound() -> (String, String) {
    let head = format!("<rpc-reply xmlns=\"{BASE_1_0}\"><output>");
    let opened = vec!["<a>"; 1023];
    let reply = format!(
        "{head}\n{}\n{}</output></rpc-reply>",
        opened.join("\n"),
        "</a>".repeat(1023)
    );
    let filtered = format!(
        "{head}\n{}\n[SENSITIVE: more than 1024 elements are open at once, the most netconf's \
         filter keeps track of; this line and what follows are hidden — allow_secrets() on the \
         policy shows them]",
        opened[..1022].join("\n")
    );
    (reply, filtered)
}

/// **A reply with more elements open at once than the filter keeps track of is refused**
/// (0.8.0) when the policy filters, typed read and raw `rpc` alike: `Protocol`, carrying
/// the reply through the filter, which hides the line that passes the bound and what
/// follows it. Under `allow_secrets` the filter does not run, and the reply comes whole.
#[tokio::test]
async fn a_reply_past_the_filters_bound_on_open_elements_is_refused_unless_secrets_are_allowed() {
    let (reply, filtered) = reply_past_the_open_elements_bound();
    let refused = |result: Result<String, NetconfError>| match result {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "rpc-reply: the reply has more than 1024 elements open at once, the most the \
                 secret filter keeps track of — the reply is refused"
            );
            assert_eq!(received.as_deref(), Some(filtered.as_str()));
        }
        other => panic!("expected Protocol, got {:.300}", format!("{other:?}")),
    };
    let interfaces = Some("<configuration><interfaces/></configuration>");

    let (mut s, _l) = session(vec![eom(&reply)]).await;
    refused(s.get_configuration(interfaces).await);
    let (mut s, _l) = session_without_policy(vec![eom(&reply)]).await;
    refused(s.rpc("<get-configuration/>").await);

    let (mut s, _l) = session(vec![eom(&reply)]).await;
    s.set_policy(ConfigPolicy::with_default_floor().allow_secrets());
    assert!(s.get_configuration(interfaces).await.unwrap() == reply);
}

/// **After a reply refused for more open elements than the filter keeps track of, the
/// refusal says it came** (0.8.0): its answer has come, and what the request did on the
/// device is not known.
#[tokio::test]
async fn after_a_reply_past_the_filters_bound_on_open_elements_the_refusal_says_it_came_whole() {
    let (reply, _) = reply_past_the_open_elements_bound();
    let (mut s, _l) = session_without_policy(vec![eom(&reply)]).await;
    match s.rpc("<get-configuration/>").await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.ends_with("the reply is refused"), "{detail}");
        }
        other => panic!("expected Protocol, got {:.300}", format!("{other:?}")),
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

/// **The confirming commit is withheld when the device changed** (0.5.12). After a
/// confirmed commit the session records the device's last commit; the commit that
/// is to confirm it first reads the commit information again and the candidate's
/// diff. Another commit on the device, or changes loaded in the candidate, withhold
/// it: the device then rolls the confirmed commit back by itself. Unchanged, and a
/// clean candidate, it confirms — and a plain commit with nothing pending makes no
/// check at all.
#[tokio::test]
async fn the_confirming_commit_is_withheld_when_the_device_changed() {
    let info_b = || commit_info_reply("0", "someone", "2026-10-03 10:02:00 UTC", "hotfix");
    let empty_diff = || {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information>\
             <configuration-output/></configuration-information></rpc-reply>"
        ))
    };
    let some_diff = || {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information>\
             <configuration-output>[edit system]\n+  host-name x;</configuration-output>\
             </configuration-information></rpc-reply>"
        ))
    };

    // Another commit on the device, with ours one place down in the history. What
    // changed goes with the error as data (0.5.13): both entries, and the diff
    // against our commit — fetched as `show | compare rollback 1`, our place —
    // redacted under the policy.
    let foreign_then_ours = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>someone</user>\
         <client>cli</client><date-time>2026-10-03 10:02:00 UTC</date-time>\
         <log>hotfix</log></commit-history>\
         <commit-history><sequence-number>1</sequence-number><user>rjorgensen</user>\
         <client>netconf</client><date-time junos:seconds=\"1\">2026-10-03 10:00:00 UTC\
         </date-time><log>commit confirmed, rollback in 5mins</log></commit-history>\
         </commit-information></rpc-reply>"
    ));
    let foreign_diff = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information><configuration-output>\
         [edit system]\n+  host-name hotfix;\n+  root-authentication encrypted-password \
         \"$6$leak\";</configuration-output></configuration-information></rpc-reply>"
    ));
    let (mut s, log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        foreign_then_ours,
        foreign_diff,
    ])
    .await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    match s.commit(Some("job")).await {
        Err(NetconfError::ChangedSinceConfirmed(c)) => {
            assert_eq!(c.check, ConfirmedCheck::LastCommit);
            assert!(c.confirmed.contains("user=rjorgensen"), "{c:?}");
            assert!(
                c.now.contains("user=someone") && c.now.contains("log=hotfix"),
                "{c:?}"
            );
            assert_eq!(c.rollback, Some(1));
            let diff = c.diff.as_deref().expect("the diff against our commit");
            assert!(diff.contains("host-name hotfix;"), "{diff}");
            assert!(!diff.contains("$6$leak"), "a secret leaked: {diff}");
            let text = c.to_string();
            assert!(
                text.contains("withheld") && text.contains("rollback 1"),
                "{text}"
            );
        }
        other => panic!("expected ChangedSinceConfirmed, got {other:?}"),
    }
    let sent = sent_str(&log);
    assert!(
        sent.contains("<get-configuration compare=\"rollback\" rollback=\"1\" format=\"text\"/>"),
        "{sent}"
    );
    assert_eq!(sent.matches("<commit-configuration").count(), 1, "{sent}");

    // Another commit, and ours is no longer in the history: the error says so, and
    // nothing is fetched or made up.
    let (mut s, log) = session(vec![info_before(), ok_reply_any(), info_a(), info_b()]).await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    match s.commit(Some("job")).await {
        Err(NetconfError::ChangedSinceConfirmed(c)) => {
            assert_eq!(c.check, ConfirmedCheck::LastCommit);
            assert!(c.now.contains("user=someone"), "{c:?}");
            assert_eq!((c.rollback, c.diff.as_deref()), (None, None));
            let text = c.to_string();
            assert!(
                text.contains("no longer in the device's commit history"),
                "{text}"
            );
        }
        other => panic!("expected ChangedSinceConfirmed, got {other:?}"),
    }
    let sent = sent_str(&log);
    assert!(!sent.contains("compare="), "{sent}");
    assert_eq!(sent.matches("<commit-configuration").count(), 1, "{sent}");

    // Changes loaded in the candidate: the diff the check read goes with the error.
    let (mut s, log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        info_a(),
        some_diff(),
    ])
    .await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    match s.commit(Some("job")).await {
        Err(NetconfError::ChangedSinceConfirmed(c)) => {
            assert_eq!(c.check, ConfirmedCheck::Candidate);
            assert_eq!(c.confirmed, c.now);
            assert_eq!(c.rollback, Some(0));
            assert_eq!(c.diff.as_deref(), Some("[edit system]\n+  host-name x;"));
            let text = c.to_string();
            assert!(
                text.contains("candidate") && text.contains("withheld"),
                "{text}"
            );
        }
        other => panic!("expected ChangedSinceConfirmed, got {other:?}"),
    }
    assert_eq!(sent_str(&log).matches("<commit-configuration").count(), 1);

    // Unchanged: the commit confirms, and the record is cleared.
    let (mut s, log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        info_a(),
        empty_diff(),
        ok_reply_any(),
        ok_reply_any(),
    ])
    .await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    s.commit(Some("job")).await.expect("unchanged: confirmed");
    s.commit(None)
        .await
        .expect("nothing pending: no check, one request");
    let sent = sent_str(&log);
    // Before the confirmed commit, after it, and before the commit that confirms.
    assert_eq!(
        sent.matches("<get-commit-information/>").count(),
        3,
        "{sent}"
    );
    assert_eq!(sent.matches("<commit-configuration").count(), 3, "{sent}");
}

/// A confirmed commit whose record cannot be read is `CommittedThenFailed`: the
/// change is live, and the device rolls it back by itself unless it is confirmed.
#[tokio::test]
async fn a_confirmed_commit_whose_record_cannot_be_read_is_committed_then_failed() {
    let no_entry = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information/></rpc-reply>"
    ));
    let (mut s, _log) = session(vec![
        info_before(),
        commit_results("<commit-success/>"),
        no_entry,
    ])
    .await;
    match s.commit_confirmed(5, None).await {
        Err(NetconfError::CommittedThenFailed { reply, error }) => {
            assert!(error.to_string().contains("commit-history"), "{error}");
            // The device's answer to the commit goes with it (0.5.13).
            assert!(reply.contains("<commit-success/>"), "{reply}");
        }
        other => panic!("expected CommittedThenFailed, got {other:?}"),
    }
}

/// A `<commit-results>` reply as Junos sends one, for the routing engine `re0`,
/// with `outcome` as its result element.
fn commit_results(outcome: &str) -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-results>\
         <routing-engine junos:style=\"normal\"><name>re0</name>{outcome}\
         <message>prior commit used authentication-key \"$9$leak\"</message>\
         </routing-engine></commit-results></rpc-reply>"
    ))
}

/// **The device's answer to a commit reaches the caller** (0.5.13). `commit_check`
/// is the case it matters most for: the reply is what the check found. `commit` and
/// `commit_confirmed` are answered the same way, naming each routing engine. All
/// three returned `()`, and the reply was dropped. It comes as a reply does: the
/// device's secrets redacted under the policy.
#[tokio::test]
async fn the_answer_to_a_commit_reaches_the_caller() {
    let (mut s, _log) = session(vec![
        commit_results("<commit-check-success/>"),
        commit_results("<commit-success/>"),
        info_before(),
        commit_results("<commit-success/>"),
        info_a(),
    ])
    .await;

    let checked = s.commit_check().await.unwrap();
    assert!(
        checked.contains("<name>re0</name><commit-check-success/>"),
        "{checked}"
    );
    assert!(!checked.contains("$9$leak"), "a secret leaked: {checked}");

    let committed = s.commit(Some("job")).await.unwrap();
    assert!(committed.contains("<commit-success/>"), "{committed}");

    let confirmed = s.commit_confirmed(5, None).await.unwrap();
    assert!(confirmed.contains("<commit-success/>"), "{confirmed}");
}

/// **A commit check does not confirm the session's own confirmed commit** (0.8.0).
/// On Junos a commit check confirms a pending confirmed commit. While the session
/// keeps the record of its own, `commit` is the call that confirms it, with its
/// check, and `commit_check` is refused before anything is sent.
#[tokio::test]
async fn a_commit_check_is_refused_while_the_session_keeps_a_confirmed_commit() {
    let (mut s, log) = session(vec![info_before(), ok_reply_any(), info_a()]).await;
    s.commit_confirmed(5, None).await.unwrap();
    let sent_before = log.lock().unwrap().len();
    match s.commit_check().await {
        Err(NetconfError::Policy(reason)) => assert_eq!(
            reason,
            "commit_check: this session keeps the record of a confirmed commit it made, and \
             on Junos a commit check confirms a pending confirmed commit — commit() is the \
             call that confirms it, with its check that the device has not changed (denied, \
             fail-closed)"
        ),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert_eq!(log.lock().unwrap().len(), sent_before, "{}", sent_str(&log));
}

/// **The confirmed commit's record can be read** (0.5.13): what the session keeps
/// after `commit_confirmed` — the device's last commit right after it — and checks
/// the confirming commit against. It was kept inside the session.
#[tokio::test]
async fn the_record_of_a_confirmed_commit_can_be_read() {
    let empty_diff = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information>\
         <configuration-output/></configuration-information></rpc-reply>"
    ));
    let (mut s, _log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        info_a(),
        empty_diff,
        ok_reply_any(),
    ])
    .await;
    assert_eq!(s.confirmed_commit(), None, "nothing is waiting");
    s.commit_confirmed(5, Some("job")).await.unwrap();
    assert_eq!(
        s.confirmed_commit().as_deref(),
        Some(
            "sequence-number=0 · user=rjorgensen · client=netconf · \
             date-time=2026-10-03 10:00:00 UTC · seconds=1 · \
             log=commit confirmed, rollback in 5mins"
        )
    );
    s.commit(Some("job")).await.unwrap();
    assert_eq!(s.confirmed_commit(), None, "confirmed: nothing is waiting");
}

/// **A commit entry is filtered as the device wrote it, and made printable after.**
/// Made printable first, a control character after a `$9$` value became `\u{0001}`,
/// the filter stopped at its `}`, and the rest of the value went out in
/// `confirmed_commit()` and in `ChangedSinceConfirmed`, while the same text in an
/// `error-message` was redacted whole. Under `allow_secrets` the value is there,
/// printable.
#[tokio::test]
async fn a_commit_entry_is_filtered_before_it_is_made_printable() {
    let ours = || {
        commit_info_reply(
            "0",
            "rjorgensen",
            "2026-10-03 10:00:00 UTC",
            "job $9$abcDEF\u{1}TAILSECRET",
        )
    };
    let theirs = || {
        commit_info_reply(
            "0",
            "someone",
            "2026-10-03 10:02:00 UTC",
            "hotfix $9$ghiJKL\u{1}OTHERTAIL",
        )
    };

    let (mut s, _log) = session(vec![info_before(), ok_reply_any(), ours(), theirs()]).await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    let record = s.confirmed_commit().expect("a confirmed commit is waiting");
    assert!(record.contains("log=job $9$"), "{record}");
    for leaked in ["abcDEF", "TAILSECRET"] {
        assert!(!record.contains(leaked), "{leaked} leaked: {record}");
    }
    match s.commit(Some("job")).await {
        Err(NetconfError::ChangedSinceConfirmed(c)) => {
            let text = c.to_string();
            for (what, value) in [
                ("confirmed", &c.confirmed),
                ("now", &c.now),
                ("text", &text),
            ] {
                for leaked in ["abcDEF", "TAILSECRET", "ghiJKL", "OTHERTAIL"] {
                    assert!(
                        !value.contains(leaked),
                        "{leaked} leaked in {what}: {value}"
                    );
                }
            }
        }
        other => panic!("expected ChangedSinceConfirmed, got {other:?}"),
    }

    let (mut s, _log) = session(vec![info_before(), ok_reply_any(), ours()]).await;
    s.set_policy(
        ConfigPolicy::with_default_floor()
            .grant(Scope::LogicalUnits, Access::Rw)
            .allow_secrets(),
    );
    s.commit_confirmed(5, Some("job")).await.unwrap();
    let record = s.confirmed_commit().expect("a confirmed commit is waiting");
    assert!(
        record.contains("log=job $9$abcDEF\\u{0001}TAILSECRET"),
        "{record}"
    );
}

/// **When the diff cannot be fetched, the answer is still that the device
/// changed** (0.5.13): `ChangedSinceConfirmed` with both entries and the place of
/// the confirmed commit, no diff, and the error the request for it came back with.
/// That error used to be returned in its place, and the caller did not learn that
/// the device had changed.
#[tokio::test]
async fn a_diff_that_cannot_be_fetched_goes_with_the_change_it_was_for() {
    let foreign_then_ours = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>someone</user>\
         <client>cli</client><date-time>2026-10-03 10:02:00 UTC</date-time>\
         <log>hotfix</log></commit-history>\
         <commit-history><sequence-number>1</sequence-number><user>rjorgensen</user>\
         <client>netconf</client><date-time junos:seconds=\"1\">2026-10-03 10:00:00 UTC\
         </date-time><log>commit confirmed, rollback in 5mins</log></commit-history>\
         </commit-information></rpc-reply>"
    ));
    let refused = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><rpc-error><error-tag>operation-failed</error-tag>\
         <error-message>rollback 1 is not available</error-message></rpc-error></rpc-reply>"
    ));
    let (mut s, log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        foreign_then_ours,
        refused,
    ])
    .await;
    s.commit_confirmed(5, Some("job")).await.unwrap();
    match s.commit(Some("job")).await {
        Err(NetconfError::ChangedSinceConfirmed(c)) => {
            assert_eq!(c.check, ConfirmedCheck::LastCommit);
            assert!(c.confirmed.contains("user=rjorgensen"), "{c:?}");
            assert!(c.now.contains("user=someone"), "{c:?}");
            assert_eq!(c.rollback, Some(1));
            assert_eq!(c.diff, None);
            match c.diff_error.as_deref() {
                Some(NetconfError::Device(d)) => {
                    assert_eq!(d.message.as_deref(), Some("rollback 1 is not available"))
                }
                other => panic!("expected the fetch's Device error, got {other:?}"),
            }
            let text = c.to_string();
            assert!(
                text.contains("could not be fetched")
                    && text.contains("rollback 1 is not available"),
                "{text}"
            );
        }
        other => panic!("expected ChangedSinceConfirmed, got {other:?}"),
    }
    assert_eq!(sent_str(&log).matches("<commit-configuration").count(), 1);
}

/// **Nothing in a commit entry is skipped** (0.5.13): a value in CDATA, a field
/// that is there and empty, and text outside every field are in the record. And
/// an empty first `<commit-history/>` is an entry — one with nothing in it, which
/// is no record — where it used to be skipped, so the next entry was taken for
/// the device's last commit.
#[tokio::test]
async fn nothing_in_a_commit_entry_is_skipped() {
    let entry = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information><commit-history>\
         <sequence-number>0</sequence-number><user>ops</user><client/>\
         <log><![CDATA[job 42]]></log>loose words</commit-history>\
         </commit-information></rpc-reply>"
    ));
    let (mut s, _log) = session(vec![no_history(), ok_reply_any(), entry]).await;
    s.commit_confirmed(5, None).await.unwrap();
    assert_eq!(
        s.confirmed_commit().as_deref(),
        Some("sequence-number=0 · user=ops · client= · log=job 42 · #text=loose words")
    );

    let empty_first = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information><commit-history/>\
         <commit-history><sequence-number>1</sequence-number><user>old</user>\
         </commit-history></commit-information></rpc-reply>"
    ));
    let (mut s, _log) = session(vec![no_history(), ok_reply_any(), empty_first]).await;
    match s.commit_confirmed(5, None).await {
        Err(NetconfError::CommittedThenFailed { error, .. }) => {
            assert!(
                error.to_string().contains("no <commit-history> entry"),
                "{error}"
            )
        }
        other => panic!("expected CommittedThenFailed, got {other:?}"),
    }
}

/// A reply that says more than `<ok/>`, with a secret in it, for the helpers that
/// Junos answers with `<ok/>`: what comes back is the reply, redacted.
fn answer_with_a_secret() -> Vec<u8> {
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><ok/><output>prior session set \
         system root-authentication encrypted-password \"$6$leak\"</output></rpc-reply>"
    ))
}

/// The reply a helper returned: the device's answer, with the secret redacted.
fn is_the_answer_redacted(reply: &str) {
    assert!(reply.contains("<ok/><output>prior session set"), "{reply}");
    assert!(!reply.contains("$6$leak"), "a secret leaked: {reply}");
    assert!(reply.contains(netconf::REDACTED), "{reply}");
}

/// **`lock` returns the device's answer** (0.5.13), redacted as a reply is. It
/// returned `()`, and dropped whatever the device answered.
#[tokio::test]
async fn lock_returns_the_devices_answer() {
    let (mut s, _log) = session(vec![answer_with_a_secret()]).await;
    is_the_answer_redacted(&s.lock().await.unwrap());
}

/// **`unlock` returns the device's answer** (0.5.13), redacted as a reply is.
#[tokio::test]
async fn unlock_returns_the_devices_answer() {
    let (mut s, _log) = session(vec![answer_with_a_secret()]).await;
    is_the_answer_redacted(&s.unlock().await.unwrap());
}

/// An `<rpc-reply>` with nothing in it.
const EMPTY_REPLY: &str = "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";

/// **A lock needs the device's `<ok/>`** (0.8.0): an empty reply is refused as
/// `Protocol`, carrying the reply, and the session does not hold the lock, so an
/// abort is refused with nothing sent.
#[tokio::test]
async fn a_lock_without_ok_is_refused_and_not_held() {
    let (mut s, log) = session(vec![eom(EMPTY_REPLY)]).await;
    match s.lock().await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "lock: the reply holds no <ok/> — the device has not confirmed the lock"
            );
            assert_eq!(received.as_deref(), Some(EMPTY_REPLY));
        }
        other => panic!("expected a Protocol refusal, got {other:?}"),
    }
    let sent_before = log.lock().unwrap().len();
    match s.abort_change().await {
        Err(NetconfError::Policy(m)) => assert!(m.contains("does not hold the lock"), "{m}"),
        other => panic!("expected a Policy refusal, got {other:?}"),
    }
    assert_eq!(log.lock().unwrap().len(), sent_before, "{}", sent_str(&log));
}

/// **An unlock needs the device's `<ok/>`** (0.8.0): an empty reply is refused as
/// `Protocol`, carrying the reply, and the session still holds the lock, so an abort
/// discards and unlocks.
#[tokio::test]
async fn an_unlock_without_ok_is_refused_and_the_lock_still_held() {
    let (mut s, log) = session(vec![
        ok_reply_any(), // lock
        eom(EMPTY_REPLY),
        ok_reply_any(), // discard (abort)
        ok_reply_any(), // unlock (abort)
    ])
    .await;
    s.lock().await.unwrap();
    match s.unlock().await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(
                detail,
                "unlock: the reply holds no <ok/> — the device has not confirmed the unlock"
            );
            assert_eq!(received.as_deref(), Some(EMPTY_REPLY));
        }
        other => panic!("expected a Protocol refusal, got {other:?}"),
    }
    s.abort_change().await.unwrap();
    assert_eq!(sent_str(&log).matches("<unlock>").count(), 2);
}

/// **A warning beside the `<ok/>` does not matter** (0.8.0): the lock and the unlock
/// go through.
#[tokio::test]
async fn a_lock_and_an_unlock_with_ok_and_a_warning_pass() {
    let ok_and_a_warning = || {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><rpc-error>\
             <error-severity>warning</error-severity><error-message>no effect</error-message>\
             </rpc-error><ok/></rpc-reply>"
        ))
    };
    let (mut s, _log) = session(vec![ok_and_a_warning(), ok_and_a_warning()]).await;
    s.lock().await.unwrap();
    s.unlock().await.unwrap();
}

/// **`load_configuration` returns the device's answer** (0.5.13), redacted as a
/// reply is.
#[tokio::test]
async fn load_configuration_returns_the_devices_answer() {
    let (mut s, _log) = session(vec![answer_with_a_secret()]).await;
    let reply = s
        .load_configuration(
            "set interfaces ge-0/0/1 unit 1 description x",
            LoadAction::Merge,
            Format::Set,
        )
        .await
        .unwrap();
    is_the_answer_redacted(&reply);
}

/// **`rollback` returns the device's answer** (0.5.13), redacted as a reply is.
#[tokio::test]
async fn rollback_returns_the_devices_answer() {
    let (mut s, _log) = session(vec![answer_with_a_secret()]).await;
    is_the_answer_redacted(&s.rollback(0).await.unwrap());
}

/// **`discard_changes` returns the device's answer** (0.5.13), redacted as a reply
/// is.
#[tokio::test]
async fn discard_changes_returns_the_devices_answer() {
    let (mut s, _log) = session(vec![answer_with_a_secret()]).await;
    is_the_answer_redacted(&s.discard_changes().await.unwrap());
}

/// **The seconds the device gives a commit are in the record** (0.5.13): Junos puts
/// the commit's time as a number in `junos:seconds` on `<date-time>`, and it was
/// dropped with every other attribute. It is the field `seconds`, after
/// `date-time`, read strictly as a number; anything else goes as it stood.
#[tokio::test]
async fn the_seconds_of_a_commit_are_in_the_record() {
    let entry = |seconds: &str| {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information><commit-history>\
             <sequence-number>0</sequence-number><user>ops</user>\
             <date-time junos:seconds=\"{seconds}\">2026-10-03 10:00:00 UTC</date-time>\
             </commit-history></commit-information></rpc-reply>"
        ))
    };
    for (seconds, field) in [("1791021600", "1791021600"), ("007", "007"), ("", "")] {
        let (mut s, _log) = session(vec![no_history(), ok_reply_any(), entry(seconds)]).await;
        s.commit_confirmed(5, None).await.unwrap();
        assert_eq!(
            s.confirmed_commit().as_deref(),
            Some(
                format!(
                    "sequence-number=0 · user=ops · date-time=2026-10-03 10:00:00 UTC · \
                     seconds={field}"
                )
                .as_str()
            )
        );
    }
}

/// **A rename or copy never overwrites** (0.5.13): its target is looked for in the
/// candidate configuration first, and when it is there nothing is loaded.
#[tokio::test]
async fn a_copy_onto_a_target_that_is_there_is_refused() {
    let candidate = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-set>\
         set interfaces ge-0/0/0 unit 20 description x\n</configuration-set></rpc-reply>"
    ));
    let (mut s, log) = session(vec![candidate]).await;
    let e = s
        .load_configuration(
            "copy interfaces ge-0/0/0 unit 10 to unit 20",
            LoadAction::Merge,
            Format::Set,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&e, NetconfError::Policy(m) if m.contains("there already")),
        "{e}"
    );
    assert!(!sent_str(&log).contains("<load-configuration"));
}

/// **A rename or copy never overwrites what a line before it writes** (0.5.13): the
/// candidate is empty, and the payload is refused all the same.
#[tokio::test]
async fn a_copy_onto_a_target_an_earlier_line_writes_is_refused() {
    let empty = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-set/></rpc-reply>"
    ));
    let (mut s, log) = session(vec![empty]).await;
    let e = s
        .load_configuration(
            "set interfaces ge-0/0/0 unit 20 description x\n\
             copy interfaces ge-0/0/0 unit 10 to unit 20",
            LoadAction::Merge,
            Format::Set,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&e, NetconfError::Policy(m) if m
            == "the target «interfaces ge-0/0/0 unit 20» of a rename or copy is there \
                already, written by a line before it — a rename or a copy creates, it does \
                not overwrite (denied, fail-closed)"),
        "{e}"
    );
    assert!(!sent_str(&log).contains("<load-configuration"));
}

/// **`<logical-systems>` with only its name reads a configuration whole** (0.5.13).
#[tokio::test]
async fn a_whole_logical_system_needs_every_read_grant() {
    let (mut s, _l) = session(vec![]).await;
    let filter =
        "<configuration><logical-systems><name>ls1</name></logical-systems></configuration>";
    assert!(matches!(
        s.get_configuration(Some(filter)).await,
        Err(NetconfError::Policy(_))
    ));
}

/// **A candidate that was not read refuses a rename or a copy** (0.7.0). A reply
/// without `<configuration-set>` is no empty candidate, text in `CDATA` is text, and
/// a candidate line the filter cannot read gives no answer.
#[tokio::test]
async fn a_copy_is_refused_when_the_candidate_cannot_be_read() {
    let copy = "copy interfaces ge-0/0/0 unit 10 to unit 20";
    let reply = |body: &str| {
        eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\">{body}</rpc-reply>"
        ))
    };

    let (mut s, log) = session(vec![reply("<output>no candidate here</output>")]).await;
    let e = s
        .load_configuration(copy, LoadAction::Merge, Format::Set)
        .await
        .unwrap_err();
    assert!(matches!(&e, NetconfError::Protocol { .. }), "{e}");
    assert!(!sent_str(&log).contains("<load-configuration"));

    let (mut s, log) = session(vec![reply(
        "<configuration-set><![CDATA[set interfaces ge-0/0/0 unit 20 description x\n]]>\
         </configuration-set>",
    )])
    .await;
    let e = s
        .load_configuration(copy, LoadAction::Merge, Format::Set)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, NetconfError::Policy(m) if m.contains("there already")),
        "{e}"
    );
    assert!(!sent_str(&log).contains("<load-configuration"));

    let (mut s, log) = session(vec![reply(
        "<configuration-set>set interfaces ge-0/0/0 description it's\n</configuration-set>",
    )])
    .await;
    let e = s
        .load_configuration(copy, LoadAction::Merge, Format::Set)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, NetconfError::Policy(m) if m.contains("cannot be read")),
        "{e}"
    );
    assert!(!sent_str(&log).contains("<load-configuration"));
}

/// **The session refuses a `wildcard delete` before anything is sent** (0.7.0).
#[tokio::test]
async fn a_wildcard_delete_is_refused_by_the_session() {
    let (mut s, log) = session_without_policy(vec![]).await;
    s.set_policy(ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd));
    let e = s
        .load_configuration(
            "wildcard delete interfaces ge-0/0/0 unit .*",
            LoadAction::Merge,
            Format::Set,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&e, NetconfError::Policy(m) if m.contains("wildcard delete")),
        "{e}"
    );
    assert!(!sent_str(&log).contains("<load-configuration"));
}

/// **`commit_history` gives the device's commits as data** (0.7.0): who, through
/// what, when and with which comment — what a consumer needs to tell whether a
/// commit that got no answer took effect.
#[tokio::test]
async fn commit_history_gives_the_devices_commits_as_data() {
    let (mut s, log) = session(vec![info_a()]).await;
    let history = s.commit_history().await.unwrap();
    assert!(sent_str(&log).contains("<get-commit-information/>"));
    assert_eq!(history.len(), 2);
    let newest = &history[0];
    assert_eq!(newest.sequence_number(), Some("0"));
    assert_eq!(newest.user(), Some("rjorgensen"));
    assert_eq!(newest.client(), Some("netconf"));
    assert_eq!(newest.date_time(), Some("2026-10-03 10:00:00 UTC"));
    assert_eq!(newest.seconds(), Some("1"));
    assert_eq!(newest.log(), Some("commit confirmed, rollback in 5mins"));
    // A field the device left out is `None`, and every field it wrote is there.
    assert_eq!(history[1].log(), None);
    assert_eq!(history[1].fields().len(), 4);

    // A read like any other: without a policy it is refused, and nothing is sent.
    let (mut s, log) = session_without_policy(vec![]).await;
    assert!(matches!(
        s.commit_history().await,
        Err(NetconfError::Policy(_))
    ));
    assert!(!sent_str(&log).contains("<get-commit-information/>"));
}

/// **A secret in a commit comment is redacted** (0.7.0), as everywhere else.
#[tokio::test]
async fn a_secret_in_the_commit_history_is_redacted() {
    let (mut s, _log) = session(vec![commit_info_reply(
        "0",
        "rjorgensen",
        "2026-10-03 10:00:00 UTC",
        "set secret $9$hunter2",
    )])
    .await;
    let history = s.commit_history().await.unwrap();
    let log = history[0].log().unwrap();
    assert!(!log.contains("hunter2"), "{log}");
}

/// **A confirmed commit records its own commit, and nothing else** (0.7.0). The
/// history is read before the commit as well as after it, and the commit is the
/// session's when it is the one new entry above what was last before. The first
/// entry after the commit used to be taken as it stood, so a commit by someone
/// else that landed between this one and the read was recorded as this session's,
/// and the commit that confirms found the device unchanged.
#[tokio::test]
async fn a_confirmed_commit_records_its_own_commit_and_nothing_else() {
    // Someone else's commit landed right after ours: two new entries.
    let two_new = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>someone</user>\
         <client>cli</client><date-time>2026-10-03 10:00:01 UTC</date-time>\
         <log>hotfix</log></commit-history>\
         <commit-history><sequence-number>1</sequence-number><user>rjorgensen</user>\
         <client>netconf</client><date-time>2026-10-03 10:00:00 UTC</date-time></commit-history>\
         <commit-history><sequence-number>2</sequence-number><user>other</user>\
         <client>cli</client><date-time>2026-10-01 08:00:00 UTC</date-time></commit-history>\
         </commit-information></rpc-reply>"
    ));
    // The device's last commit before ours is gone from its history.
    let unrelated = commit_info_reply("0", "rjorgensen", "2026-10-03 10:00:00 UTC", "job");
    let before_unrelated = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>gone</user>\
         <date-time>2026-09-01 08:00:00 UTC</date-time></commit-history>\
         </commit-information></rpc-reply>"
    ));
    for (before, after, why) in [
        (info_before(), two_new, "2 commits have come"),
        (
            info_before(),
            info_before(),
            "holds no commit that was not there before it",
        ),
        (before_unrelated, unrelated, "is no longer in the history"),
    ] {
        let (mut s, log) = session(vec![before, commit_results("<commit-success/>"), after]).await;
        match s.commit_confirmed(5, Some("job")).await {
            Err(NetconfError::CommittedThenFailed { reply, error }) => {
                assert!(reply.contains("<commit-success/>"), "{reply}");
                let text = error.to_string();
                assert!(text.contains("cannot tell which commit"), "{text}");
                assert!(text.contains(why), "{text}");
                assert!(text.contains("The last commit before it: "), "{text}");
                assert!(text.contains("The last commit now: "), "{text}");
            }
            other => panic!("{why}: expected CommittedThenFailed, got {other:?}"),
        }
        // Nothing is recorded, and the commit went out once.
        assert_eq!(s.confirmed_commit(), None, "{why}");
        assert_eq!(
            sent_str(&log).matches("<commit-configuration").count(),
            1,
            "{why}"
        );
    }

    // A history that cannot be read before the commit: nothing is committed.
    let refused = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><rpc-error><error-severity>error</error-severity>\
         <error-message>permission denied</error-message></rpc-error></rpc-reply>"
    ));
    let (mut s, log) = session(vec![refused]).await;
    assert!(matches!(
        s.commit_confirmed(5, None).await,
        Err(NetconfError::Device(_))
    ));
    assert!(!sent_str(&log).contains("<commit-configuration"));
}

/// The detail a reply without `<commit-information>` is refused with (0.8.0).
const NO_COMMIT_INFORMATION: &str = "commit information: the reply has no <commit-information> \
     — the device has not given its commit history";

/// What `commit_confirmed` puts before the reader's detail when the history before the
/// commit cannot be read (0.8.0).
const NOTHING_COMMITTED: &str = "the commit history could not be read before the confirmed \
     commit, and nothing was committed: ";

/// **A reply without `<commit-information>` is no commit history** (0.8.0). Before the
/// confirmed commit, a reply that holds only `<ok/>`, only a warning, or a
/// `<commit-history>` outside any `<commit-information>` is not a device that has not
/// committed: the call is `Protocol`, saying that nothing was committed, carrying the
/// reply, and the commit is not sent.
#[tokio::test]
async fn a_history_without_commit_information_before_a_confirmed_commit_commits_nothing() {
    for (body, carried) in [
        ("<ok/>", "<ok/>"),
        (
            "<rpc-error><error-severity>warning</error-severity>\
             <error-message>statement has no effect</error-message></rpc-error>",
            "statement has no effect",
        ),
        (
            "<commit-history><sequence-number>0</sequence-number><user>other</user>\
             </commit-history>",
            "<user>other</user>",
        ),
    ] {
        let reply = eom(&format!(
            "<rpc-reply xmlns=\"{BASE_1_0}\">{body}</rpc-reply>"
        ));
        let (mut s, log) = session(vec![reply]).await;
        match s.commit_confirmed(5, None).await {
            Err(NetconfError::Protocol { detail, received }) => {
                assert_eq!(
                    detail,
                    format!("{NOTHING_COMMITTED}{NO_COMMIT_INFORMATION}")
                );
                assert!(received.is_some_and(|r| r.contains(carried)), "{body}");
            }
            other => panic!("{body}: expected Protocol, got {other:?}"),
        }
        assert!(!sent_str(&log).contains("<commit-configuration"), "{body}");
    }
}

/// **`commit_history` refuses a reply without `<commit-information>`** (0.8.0), as
/// `Protocol` carrying the reply. A `<commit-history>` outside `<commit-information>` is
/// no entry, also beside one: the reply has no first entry.
#[tokio::test]
async fn commit_history_refuses_a_reply_without_commit_information() {
    let (mut s, _log) = session(vec![ok_reply_any()]).await;
    match s.commit_history().await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(detail, NO_COMMIT_INFORMATION);
            assert!(received.is_some_and(|r| r.contains("<ok/>")));
        }
        other => panic!("expected Protocol, got {other:?}"),
    }

    let (mut s, _log) = session(vec![eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information/><commit-history>\
         <sequence-number>0</sequence-number><user>other</user></commit-history></rpc-reply>"
    ))])
    .await;
    match s.commit_history().await {
        Err(NetconfError::Protocol { detail, .. }) => assert_eq!(
            detail,
            "commit information: the reply has no <commit-history> entry — the device has not \
             said what its last commit is"
        ),
        other => panic!("expected Protocol, got {other:?}"),
    }
}

/// **After the confirmed commit, a reply without `<commit-information>` is
/// `CommittedThenFailed`** (0.8.0): the commit is live, and the inner error has the
/// reader's detail.
#[tokio::test]
async fn a_history_without_commit_information_after_a_confirmed_commit_is_committed_then_failed() {
    let (mut s, _log) = session(vec![
        info_before(),
        commit_results("<commit-success/>"),
        ok_reply_any(),
    ])
    .await;
    match s.commit_confirmed(5, None).await {
        Err(NetconfError::CommittedThenFailed { reply, error }) => {
            assert!(reply.contains("<commit-success/>"), "{reply}");
            match *error {
                NetconfError::Protocol { detail, .. } => {
                    assert_eq!(detail, NO_COMMIT_INFORMATION)
                }
                other => panic!("expected Protocol inside, got {other:?}"),
            }
        }
        other => panic!("expected CommittedThenFailed, got {other:?}"),
    }
}

/// The detail a commit history past the bound on what one reply may hold is refused
/// with (0.8.0).
const HISTORY_PAST_THE_BOUND: &str = "commit information: the device's commit history exceeds \
     the maximum (1048576 B) one reply may hold";

/// A `<get-commit-information>` reply with one entry of many empty elements, each kept
/// as a field: far more is held than the reply is long.
fn history_of_empty_elements() -> Vec<u8> {
    // Each `<x/>` counts as a field, two strings of 24 bytes each on a 64-bit target,
    // and its name, so about 21 400 of them pass 1 MiB; 50 000, 200 KB of reply, pass it
    // on a 32-bit target as well.
    eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information><commit-history>{}\
         </commit-history></commit-information></rpc-reply>",
        "<x/>".repeat(50_000)
    ))
}

/// **What the commit history of one reply holds is bounded** (0.8.0). Each element in
/// a `<commit-history>` is kept as a field, so without the bound a reply of empty
/// elements would make the reader hold many times its length. Past 1 MiB the reply is
/// refused as `Protocol`, carrying the reply. A history as long as Junos keeps, 50
/// commits with a comment of the most a commit takes, is read as before.
#[tokio::test]
async fn commit_history_refuses_a_history_past_the_bound() {
    let (mut s, _log) = session(vec![history_of_empty_elements()]).await;
    match s.commit_history().await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert_eq!(detail, HISTORY_PAST_THE_BOUND);
            assert!(received.is_some_and(|r| r.contains("<x/><x/>")));
        }
        other => panic!("expected Protocol, got {:.300}", format!("{other:?}")),
    }

    let entries: String = (0..50)
        .map(|n| {
            format!(
                "<commit-history><sequence-number>{n}</sequence-number><user>user-{n}</user>\
                 <client>netconf</client><date-time junos:seconds=\"{}\">2026-10-03 10:00:00 \
                 UTC</date-time><log>{}</log></commit-history>",
                1_791_021_600 - n,
                "c".repeat(MAX_COMMIT_COMMENT)
            )
        })
        .collect();
    let (mut s, _log) = session(vec![eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>{entries}</commit-information>\
         </rpc-reply>"
    ))])
    .await;
    let history = s.commit_history().await.unwrap();
    assert_eq!(history.len(), 50);
    for (n, record) in history.iter().enumerate() {
        assert_eq!(record.sequence_number(), Some(n.to_string().as_str()));
        assert_eq!(record.user(), Some(format!("user-{n}").as_str()));
        assert_eq!(
            record.seconds(),
            Some((1_791_021_600 - n).to_string().as_str())
        );
        assert_eq!(record.log().map(str::len), Some(MAX_COMMIT_COMMENT));
        assert_eq!(record.fields().len(), 6);
    }
}

/// **A confirmed commit the session cannot tell as its own says what holds**
/// (0.8.0): nothing is recorded for it, and the record an earlier
/// `commit_confirmed` on the session left stays, as its text says.
#[tokio::test]
async fn an_unrecorded_confirmed_commit_leaves_the_earlier_record_and_says_so() {
    let (mut s, _log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        // The second: no new entry after it.
        info_a(),
        ok_reply_any(),
        info_a(),
    ])
    .await;
    s.commit_confirmed(5, None).await.unwrap();
    let earlier = s.confirmed_commit();
    assert!(earlier.is_some());
    match s.commit_confirmed(5, None).await {
        Err(NetconfError::CommittedThenFailed { error, .. }) => {
            let text = error.to_string();
            assert!(
                text.ends_with(
                    "Nothing is recorded for it, so the commit that confirms it is not checked \
                     against it; a record an earlier `commit_confirmed` on this session left \
                     stays"
                ),
                "{text}"
            );
        }
        other => panic!("expected CommittedThenFailed, got {other:?}"),
    }
    assert_eq!(s.confirmed_commit(), earlier);
}

/// **A new confirmed commit is withheld when the device's last commit is another's**
/// (0.8.0). With the record of an earlier confirmed commit kept, `commit_confirmed`
/// checks the history it reads before the commit as the confirming `commit` does:
/// nothing is sent, the record stays, and the error says what changed.
#[tokio::test]
async fn a_new_confirmed_commit_is_withheld_when_the_last_commit_is_anothers() {
    let foreign_then_ours = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><commit-information>\
         <commit-history><sequence-number>0</sequence-number><user>someone</user>\
         <client>cli</client><date-time>2026-10-03 10:02:00 UTC</date-time>\
         <log>hotfix</log></commit-history>\
         <commit-history><sequence-number>1</sequence-number><user>rjorgensen</user>\
         <client>netconf</client><date-time junos:seconds=\"1\">2026-10-03 10:00:00 UTC\
         </date-time><log>commit confirmed, rollback in 5mins</log></commit-history>\
         </commit-information></rpc-reply>"
    ));
    let foreign_diff = eom(&format!(
        "<rpc-reply xmlns=\"{BASE_1_0}\"><configuration-information><configuration-output>\
         [edit system]\n+  host-name hotfix;</configuration-output></configuration-information>\
         </rpc-reply>"
    ));
    let (mut s, log) = session(vec![
        info_before(),
        ok_reply_any(),
        info_a(),
        foreign_then_ours,
        foreign_diff,
    ])
    .await;
    s.commit_confirmed(5, None).await.unwrap();
    let earlier = s.confirmed_commit();
    assert!(earlier.is_some());
    let error = s
        .commit_confirmed(5, None)
        .await
        .expect_err("the last commit is another's");
    assert_eq!(
        error.to_string(),
        "changed since the confirmed commit: the device's last commit is no longer the \
         confirmed one — it was «sequence-number=0 · user=rjorgensen · client=netconf · \
         date-time=2026-10-03 10:00:00 UTC · seconds=1 · log=commit confirmed, rollback in \
         5mins», it is «sequence-number=0 · user=someone · client=cli · date-time=2026-10-03 \
         10:02:00 UTC · log=hotfix»: someone else has committed on the device, or it has rolled \
         the confirmed commit back. The new confirmed commit is withheld and nothing was sent; \
         the device is in use — wait a little, read its state, and try again on a new session; \
         the diff against rollback 1: [edit system]\\n+  host-name hotfix;"
    );
    match error {
        NetconfError::ChangedSinceConfirmed(c) => {
            assert_eq!(c.check, ConfirmedCheck::NewConfirmed)
        }
        other => panic!("expected ChangedSinceConfirmed, got {other:?}"),
    }
    // The history was read, and no commit went out after it.
    let sent = sent_str(&log);
    assert_eq!(
        sent.matches("<get-commit-information/>").count(),
        3,
        "{sent}"
    );
    assert_eq!(sent.matches("<commit-configuration").count(), 1, "{sent}");
    assert_eq!(s.confirmed_commit(), earlier);
}

/// **A commit the session refuses is not unanswered** (0.7.0). On a session that is
/// out of step after a request that got no answer, `commit` sends nothing, and the
/// error is the session's `Protocol` refusal as it is: `CommitUnanswered` says a
/// commit was sent.
#[tokio::test]
async fn a_commit_on_a_session_out_of_step_is_the_refusal_itself() {
    // Nothing queued beyond the hello: the device goes quiet, and the request is
    // unanswered.
    let (mut s, log) = session(vec![]).await;
    assert!(matches!(
        s.rpc("<get-configuration/>").await,
        Err(NetconfError::Transport(_))
    ));
    let sent_before = log.lock().unwrap().len();
    match s.commit(None).await {
        Err(NetconfError::Protocol { detail, .. }) => {
            assert!(detail.contains("out of step"), "{detail}");
        }
        other => panic!("expected the out-of-step refusal, got {other:?}"),
    }
    assert_eq!(log.lock().unwrap().len(), sent_before, "{}", sent_str(&log));
}

/// **The same when the device has sent data no request asked for** (0.7.0): the
/// commit is not sent, and the error is that `Protocol` refusal as it is.
#[tokio::test]
async fn a_commit_after_data_no_request_asked_for_is_the_refusal_itself() {
    let mut twice = ok_reply_any();
    twice.extend(ok_reply_any());
    let (mut s, log) = session(vec![twice]).await;
    s.rpc("<get-configuration/>")
        .await
        .expect("the first reply is the answer");
    let sent_before = log.lock().unwrap().len();
    match s.commit(None).await {
        Err(NetconfError::Protocol { detail, received }) => {
            assert!(detail.contains("no request asked for"), "{detail}");
            assert!(received.is_some_and(|r| r.contains("<ok/>")));
        }
        other => panic!("expected the refusal of data no request asked for, got {other:?}"),
    }
    assert_eq!(log.lock().unwrap().len(), sent_before, "{}", sent_str(&log));
}
