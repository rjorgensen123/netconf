// SPDX-License-Identifier: MIT OR Apache-2.0
//! The configuration filter: ConfigPolicy as WHAT × WHERE, plus the absolute
//! floor and default-deny.

use netconf::policy::{DEFAULT_PROTECTED_ROOTS, SENSITIVE_READ_ROOTS, parse_set_payload};
use netconf::{Access, Change, ConfigPolicy, Match, Op, ParseError, Scope};

fn ch(op: Op, path: &[&str]) -> Change {
    Change {
        op,
        path: path.iter().map(|s| s.to_string()).collect(),
    }
}

/// A deploy-like profile: set and delete under a unit, and under l2circuit.
fn deploy_policy() -> ConfigPolicy {
    ConfigPolicy::with_default_floor()
        .allow(
            "interfaces * unit *",
            Match::Subtree,
            &[Op::Set, Op::Delete],
        )
        .allow(
            "protocols l2circuit",
            Match::Subtree,
            &[Op::Set, Op::Delete],
        )
}

#[test]
fn absolute_floor_denies_deleting_a_top_level_tree() {
    let p = deploy_policy();
    for root in DEFAULT_PROTECTED_ROOTS {
        let v = p.check(&[ch(Op::Delete, &[root])]).unwrap_err();
        assert!(
            v.reason.contains("absolute floor"),
            "root {root}: {}",
            v.reason
        );
    }
}

#[test]
fn delete_below_protocol_ok_but_not_the_protocol_itself() {
    let p = deploy_policy();
    // Below protocols l2circuit: permitted by the Subtree rule.
    assert!(
        p.check(&[ch(
            Op::Delete,
            &["protocols", "l2circuit", "neighbor", "10.0.0.2"]
        )])
        .is_ok()
    );
    // The protocol node itself is refused: no Node rule, and the floor does not
    // reach a two-segment path.
    assert!(
        p.check(&[ch(Op::Delete, &["protocols", "l2circuit"])])
            .is_err()
    );
}

#[test]
fn set_under_unit_ok() {
    let p = deploy_policy();
    assert!(
        p.check(&[ch(
            Op::Set,
            &["interfaces", "ge-0/0/1", "unit", "123", "family", "ccc"]
        )])
        .is_ok()
    );
}

#[test]
fn unmatched_path_default_deny() {
    let p = deploy_policy();
    let v = p
        .check(&[ch(Op::Set, &["system", "host-name", "evil"])])
        .unwrap_err();
    assert!(v.reason.contains("default-deny"));
}

#[test]
fn physical_interface_delete_is_not_in_the_floor() {
    // `delete interfaces ge-0/0/1` is two segments, so the floor does NOT refuse it;
    // the rules decide. With no rule permitting it, default-deny applies — which is
    // a different refusal from the absolute floor.
    let p = deploy_policy();
    let v = p
        .check(&[ch(Op::Delete, &["interfaces", "ge-0/0/1"])])
        .unwrap_err();
    assert!(v.reason.contains("default-deny"));
    assert!(!v.reason.contains("absolute floor"));

    // A mode CAN permit it, since the floor does not block it:
    let p2 = ConfigPolicy::with_default_floor().allow("interfaces *", Match::Node, &[Op::Delete]);
    assert!(
        p2.check(&[ch(Op::Delete, &["interfaces", "ge-0/0/1"])])
            .is_ok()
    );
}

#[test]
fn modification_is_never_floor_denied() {
    // A set on system is a modification and is not blocked categorically — it is
    // default-denied without a rule, and allowed when a mode opens it.
    let p = ConfigPolicy::with_default_floor().allow("system", Match::Subtree, &[Op::Set]);
    assert!(
        p.check(&[ch(Op::Set, &["system", "ntp", "server", "10.0.0.1"])])
            .is_ok()
    );
}

#[test]
fn parse_set_payload_is_quote_aware() {
    let payload = "set interfaces ge-0/0/1 unit 123 description \"10G - Customer - CIR-13080123\"\n\
                   set protocols l2circuit neighbor 10.0.0.2 interface ge-0/0/1.123 ignore-mtu";
    let changes = parse_set_payload(payload).unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0].op, Op::Set);
    // The quoted description becomes ONE token, with its spaces preserved.
    assert_eq!(
        changes[0].path,
        vec![
            "interfaces",
            "ge-0/0/1",
            "unit",
            "123",
            "description",
            "10G - Customer - CIR-13080123"
        ]
    );
    assert!(changes[1].path.contains(&"ignore-mtu".to_string()));
}

// ---- The scope vocabulary (grant) ----

/// A deploy-style mode, composed from generic scope grants.
fn deploy_mode() -> ConfigPolicy {
    ConfigPolicy::with_default_floor()
        .grant(Scope::LogicalUnits, Access::Rwd)
        .grant(Scope::Protocols, Access::Rwd)
}

#[test]
fn scope_deploy_mode_lets_rendered_payload_through() {
    let payload = "\
set interfaces ge-0/0/1 unit 123 description \"10G - Customer - Acme\"
set interfaces ge-0/0/1 unit 123 encapsulation vlan-ccc
set interfaces ge-0/0/1 unit 123 vlan-id 123
set interfaces ge-0/0/1 unit 123 family ccc
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 virtual-circuit-id 13080123
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 ignore-mtu";
    assert!(
        deploy_mode()
            .check(&parse_set_payload(payload).unwrap())
            .is_ok()
    );
}

/// **Not a duplicate of `delete_below_protocol_ok_but_not_the_protocol_itself`.**
/// The inputs and the assertions are deliberately identical; what differs is how
/// the policy was built. That one uses explicit path patterns, this one uses the
/// scope vocabulary — and the point is that both routes arrive at the same
/// behaviour. Delete either and the equivalence stops being checked.
#[test]
fn scope_protocols_rwd_deletes_below_but_not_the_protocol_node() {
    let p = deploy_mode();
    assert!(
        p.check(&[ch(
            Op::Delete,
            &["protocols", "l2circuit", "neighbor", "10.0.0.2"]
        )])
        .is_ok()
    );
    // The protocol node itself can never be deleted through the Protocols scope,
    // which only reaches the subtree below it.
    assert!(
        p.check(&[ch(Op::Delete, &["protocols", "l2circuit"])])
            .is_err()
    );
}

#[test]
fn scope_logical_units_rwd_deletes_the_whole_unit_node() {
    // Decommissioning: LogicalUnits:Rwd permits deleting the unit node itself.
    let p = deploy_mode();
    assert!(
        p.check(&[ch(Op::Delete, &["interfaces", "ge-0/0/1", "unit", "123"])])
            .is_ok()
    );
}

#[test]
fn scope_descriptions_rw_sets_but_does_not_delete_unit() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::InterfaceDescriptions, Access::Rw);
    // Setting a description, which carries a value token, is fine.
    assert!(
        p.check(&[ch(
            Op::Set,
            &[
                "interfaces",
                "ge-0/0/1",
                "unit",
                "123",
                "description",
                "new text"
            ]
        )])
        .is_ok()
    );
    // Deleting a whole unit is not.
    assert!(
        p.check(&[ch(Op::Delete, &["interfaces", "ge-0/0/1", "unit", "123"])])
            .is_err()
    );
}

/// **A scope does not take `interface-range` or `interface-set` for an interface
/// name** (0.8.0), nor a prefix of either in any case: a range's name is the
/// caller's own word, and could be `description` or `unit`. A rule the caller
/// writes with `allow` is not affected.
#[test]
fn a_scope_does_not_take_an_interface_range_or_set_for_an_interface_name() {
    let descriptions =
        ConfigPolicy::with_default_floor().grant(Scope::InterfaceDescriptions, Access::Rwd);
    let units = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd);
    for (policy, payload) in [
        (
            &descriptions,
            "set interfaces interface-range description member ge-0/0/1",
        ),
        (
            &units,
            "set interfaces interface-range unit unit 0 family inet address 192.0.2.1/24",
        ),
        (&descriptions, "set interfaces interface-set description x"),
        (&units, "delete interfaces interface-set unit unit"),
        (
            &descriptions,
            "set interfaces Interface-R description member ge-0/0/1",
        ),
    ] {
        let e = policy.check_set_payload(payload).expect_err(payload);
        assert_eq!(e, DEFAULT_DENY, "{payload}");
    }
    units
        .check_set_payload("set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24")
        .expect("an ordinary interface name");
    ConfigPolicy::with_default_floor()
        .allow("interfaces * description", Match::Subtree, &[Op::Set])
        .check_set_payload("set interfaces interface-range description member ge-0/0/1")
        .expect("a rule written with allow reads its `*` as any word");
}

/// **`read_only` is the ordinary policy's reading side, and nothing else** (0.5.11).
/// It reads as `with_default_floor` reads — the sensitive trees behind an
/// `allow_read` grant, which is the one grant it takes — and it permits `show` with
/// its read-only pipes. It used to be `all_free(Ro)`, which read the sensitive trees
/// ungated.
#[test]
fn read_only_reads_like_the_ordinary_policy_and_gates_the_sensitive_trees() {
    let everything: Vec<String> = Vec::new();
    let system = vec!["system".to_string()];
    let interfaces = vec!["interfaces".to_string()];

    let ro = ConfigPolicy::read_only();
    ro.check_config_read(&interfaces).expect("an ordinary tree");
    assert!(
        ro.check_config_read(&system).is_err(),
        "a sensitive tree needs a grant"
    );
    assert!(ro.check_config_read(&everything).is_err());
    assert!(ro.check_command("show configuration system").is_err());
    ro.check_command("show interfaces terse | match ge-")
        .expect("show with a read-only pipe");
    assert!(
        ro.check_command("show interfaces | save /var/tmp/x")
            .is_err()
    );
    assert_eq!(
        ro.all_free_access(),
        None,
        "read_only is no longer all_free(Ro)"
    );
    assert!(ro.is_read_only());

    let granted = ConfigPolicy::read_only().allow_read("system");
    granted
        .check_config_read(&system)
        .expect("allow_read is the grant it takes");
    granted.check_command("show configuration system").unwrap();

    let ordinary = ConfigPolicy::with_default_floor();
    assert!(ordinary.check_config_read(&everything).is_err());
    assert!(ordinary.check_config_read(&system).is_err());
    assert!(!ordinary.is_read_only());
}

/// **`read_only` takes no command grant and no change grant** — whatever is added
/// to it has no effect, which is what its documentation always said. Until 0.5.11
/// `read_only().allow_command("request system reboot")` permitted the reboot.
#[test]
fn read_only_takes_no_command_or_change_grant() {
    let p = ConfigPolicy::read_only()
        .allow_command("request system reboot")
        .grant(Scope::LogicalUnits, Access::Rwd)
        .allow("system *", Match::Subtree, &[Op::Set, Op::Delete]);
    let e = p
        .check_command("request system reboot")
        .expect_err("a command grant on read_only has no effect");
    assert!(e.contains("read-only"), "{e}");
    let v = p
        .check(&[ch(
            Op::Set,
            &["interfaces", "ge-0/0/1", "unit", "1", "vlan-id", "1"],
        )])
        .expect_err("a change grant on read_only has no effect");
    assert!(v.reason.contains("read-only"), "{}", v.reason);
    assert!(p.describe().contains("read-only"));
}

/// **`all_deny` permits nothing, whatever is granted** (0.5.11). It is what a session
/// without a bound policy has.
#[test]
fn all_deny_permits_nothing_whatever_is_granted() {
    let p = ConfigPolicy::all_deny()
        .allow_read("system")
        .allow_command("show version")
        .grant(Scope::LogicalUnits, Access::Rwd);
    assert!(p.is_all_deny());
    assert!(p.check_command("show version").is_err());
    assert!(p.check_config_read(&["interfaces".to_string()]).is_err());
    assert!(p.check_config_read(&[]).is_err());
    assert!(
        p.check(&[ch(
            Op::Set,
            &["interfaces", "ge-0/0/1", "unit", "1", "vlan-id", "1"]
        )])
        .is_err()
    );
    assert_eq!(p.all_free_access(), None);
    assert!(!p.is_all_free_rwd());
    assert!(p.describe().contains("all-deny"));
    // The const constructor: usable in a static.
    static DENY: ConfigPolicy = ConfigPolicy::all_deny();
    assert!(DENY.is_all_deny());
}

#[test]
fn rendered_l2circuit_payload_passes_deploy_policy() {
    // The whole rendered set payload must pass this mode.
    let payload = "\
set interfaces ge-0/0/1 unit 123 description \"10G - Customer - Acme\"
set interfaces ge-0/0/1 unit 123 encapsulation vlan-ccc
set interfaces ge-0/0/1 unit 123 vlan-id 123
set interfaces ge-0/0/1 unit 123 family ccc
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 virtual-circuit-id 13080123
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 description \"10G - Customer - Acme\"
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 ignore-mtu";
    let changes = parse_set_payload(payload).unwrap();
    assert_eq!(changes.len(), 7);
    assert!(deploy_policy().check(&changes).is_ok());
}

#[test]
fn description_can_be_deleted_with_rwd() {
    // `delete interfaces X description` on the exact node must be allowed under
    // Rwd, not only `set ... description "text"`, which carries a value token and
    // therefore counts as a subtree.
    let policy =
        ConfigPolicy::with_default_floor().grant(Scope::InterfaceDescriptions, Access::Rwd);
    let set = parse_set_payload("set interfaces ge-0/0/1 description \"customer\"").unwrap();
    let del = parse_set_payload("delete interfaces ge-0/0/1 description").unwrap();
    assert!(
        policy.check(&set).is_ok(),
        "set description must be allowed"
    );
    assert!(
        policy.check(&del).is_ok(),
        "delete description must be allowed under Rwd"
    );
}

// ---- Fail-closed on unknown verbs, and the all-free modes ----

#[test]
fn unknown_verb_gives_parse_error_not_silent_skip() {
    // A GENUINELY unknown verb, absent from verb_class, must reject the WHOLE payload
    // (fail-closed) rather than silently skipped, which would send it unchecked.
    for line in ["nonsense-verb foo bar", "halt", "request system reboot"] {
        assert!(
            parse_set_payload(line).is_err(),
            "expected a parse error for: {line}"
        );
    }
}

#[test]
fn dangerous_but_known_verbs_are_denied_in_scoped_mode() {
    // deactivate/rename/wildcard delete are now RECOGNISED rather than silently skipped,
    // they are policy-checked. In a scoped deploy mode they must be refused, being
    // outside the scope or
    // so they hit the floor instead of reaching the device unchecked as they once did.
    let mode = deploy_mode(); // logical-units + protocols rwd
    for line in [
        "deactivate system services ssh",
        "wildcard delete interfaces",
        "rename interfaces ge-0/0/1 to ge-0/0/2",
    ] {
        let changes = parse_set_payload(line).unwrap(); // parses (gjenkjent)
        assert!(
            mode.check(&changes).is_err(),
            "a scoped mode should have refused: {line}"
        );
    }
}

/// **Every part of a command is checked, pipes included.** A pipe is only valid on
/// `show`, and only a read-only one is let through: `save`, `append` and `tee` write
/// files on the device, `request` messages its users. Only the text before the first
/// `|` used to be checked, and the pipe went to the device as written.
#[test]
fn every_pipe_in_a_command_is_checked() {
    let p = ConfigPolicy::with_default_floor().allow_command("request system reboot");
    for ok in [
        "show interfaces terse | match ge-0/0/1",
        "show interfaces | match \"ge|xe\" | count",
        "show configuration interfaces | display set",
    ] {
        p.check_command(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for refused in [
        "show interfaces | save /var/tmp/x",
        "show interfaces | match ge | append /var/tmp/x",
        "show log messages | request message all message hi",
        "show interfaces | m ge",
        "show interfaces |",
        "request system reboot | count",
    ] {
        assert!(
            p.check_command(refused).is_err(),
            "{refused} was let through"
        );
    }
}

/// **A pipe behind an unbalanced quote is refused.** The command gate reads strings
/// by the set parser's rule. A `"` that never closed used to hide every `|` after it
/// from the scan — the command passed as a plain `show`, and the device, which does
/// not read an open string that way, ran the pipe. A quote that does not close now
/// refuses the command, as it refuses a set payload.
#[test]
fn a_pipe_behind_an_unbalanced_quote_is_refused() {
    let p = ConfigPolicy::with_default_floor();
    for refused in [
        "show version \"| save /var/tmp/x",
        "show interfaces | match \"x | save /var/tmp/x",
        // `\"` does not close the string, so it is still open at the end.
        "show version \"a\\\"| save /var/tmp/x",
        "show interfaces | match \"a\\\"",
    ] {
        let e = p
            .check_command(refused)
            .expect_err(&format!("{refused} was let through"));
        assert!(e.contains("unbalanced quote"), "{refused}: {e}");
    }
}

/// A balanced string keeps its `|` to itself, and `\"` inside it is a quote that does
/// not close it — the rule a set payload is read by. An escaped backslash does not
/// escape the quote after it, so the `|` that follows is a pipe and is checked.
///
/// The third case rests on the device reading `\"` inside a string as a quote, as
/// the set parser assumes for a payload. For an operational command that is not
/// measured against a device; if it does not hold, this is the case that must flip.
#[test]
fn a_quoted_pipe_is_text_and_an_escaped_quote_does_not_close_the_string() {
    let p = ConfigPolicy::with_default_floor();
    for ok in [
        "show interfaces | match \"a|b\"",
        "show interfaces | match \"a\\\"|b\"",
        "show interfaces | match \"a\\\" | save /var/tmp/x\"",
    ] {
        p.check_command(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    let e = p
        .check_command("show interfaces | match \"a\\\\\" | save /var/tmp/x")
        .expect_err("an escaped backslash does not escape the quote after it");
    assert!(e.contains("| save"), "{e}");
}

/// **A control character refuses a command.** A command is one line. A carriage
/// return reaches the device as a line break — XML makes it a newline — and so does
/// a newline, while the gate read the whole text as one `show`:
/// `show interfaces\rrequest system reboot` passed. NUL, form feed, vertical tab,
/// DEL and the C1 controls are refused too; a tab is whitespace and passes.
#[test]
fn a_control_character_refuses_a_command() {
    let p = ConfigPolicy::with_default_floor();
    for (cmd, code) in [
        ("show interfaces\rrequest system reboot", "U+000D"),
        ("show interfaces\nrequest system reboot", "U+000A"),
        ("show interfaces\r\nrequest system reboot", "U+000D"),
        ("show version\n", "U+000A"),
        ("show interfaces\0", "U+0000"),
        ("show interfaces\x0bterse", "U+000B"),
        ("show interfaces\x0cterse", "U+000C"),
        ("show interfaces\x7f", "U+007F"),
        ("show interfaces\u{85}terse", "U+0085"),
        ("show interfaces | match \"a\rb\"", "U+000D"),
    ] {
        let e = p
            .check_command(cmd)
            .expect_err(&format!("{cmd:?} was let through"));
        assert!(
            e.contains("control character") && e.contains(code),
            "{cmd:?}: {e}"
        );
    }
    p.check_command("show interfaces\tterse")
        .expect("a tab is whitespace");
}

/// **A control character in a set payload refuses it.** A line ends with `\n` or
/// `\r\n`: `str::lines` ends one there, and XML makes both a newline before the
/// device reads the payload. A carriage return anywhere else is a line break to the
/// device and none to the parser — `#\rdelete protocols` was a skipped `#` line here
/// and a `delete protocols` on the device, and `description x\rdelete system` one
/// `set` here and two statements there. NUL, VT, FF, DEL and C1 are refused too. The
/// error names the line and the code point, never the line's text.
#[test]
fn a_control_character_refuses_a_set_payload() {
    for (payload, line, character) in [
        ("#\rdelete protocols", 1, '\r'),
        (
            "set interfaces ge-0/0/1 unit 1 description x\rdelete system",
            1,
            '\r',
        ),
        // A lone CR on a later line, and one just before the line's CRLF.
        (
            "set interfaces ge-0/0/1 unit 1 description x\n#\rdelete protocols",
            2,
            '\r',
        ),
        (
            "set interfaces ge-0/0/1 unit 1 description x\r\r\nset protocols l2circuit a",
            1,
            '\r',
        ),
        // A trailing one, which `trim` used to take away unseen.
        ("set interfaces ge-0/0/1 unit 1 description x\r", 1, '\r'),
        ("set interfaces ge-0/0/1 unit 1 description x\0", 1, '\0'),
        (
            "set interfaces ge-0/0/1 unit 1 description x\x0bdelete system",
            1,
            '\x0b',
        ),
        (
            "set interfaces ge-0/0/1 unit 1 description x\x0cdelete system",
            1,
            '\x0c',
        ),
        (
            "set interfaces ge-0/0/1 unit 1 description x\x7f",
            1,
            '\x7f',
        ),
        (
            "set interfaces ge-0/0/1 unit 1 description x\u{85}delete system",
            1,
            '\u{85}',
        ),
        // Inside a quoted string as well: the device breaks the line there too.
        (
            "set interfaces ge-0/0/1 unit 1 description \"a\rb\"",
            1,
            '\r',
        ),
    ] {
        match parse_set_payload(payload) {
            Err(e @ ParseError::ControlCharacter { .. }) => {
                assert_eq!(
                    e,
                    ParseError::ControlCharacter { line, character },
                    "{payload:?}"
                );
                let text = e.to_string();
                assert!(
                    text.contains(&format!("U+{:04X}", u32::from(character)))
                        && text.contains(&format!("line {line}")),
                    "{payload:?}: {text}"
                );
                assert!(
                    !text.contains("description") && !text.contains("delete"),
                    "the line is echoed: {text}"
                );
            }
            other => panic!("{payload:?}: expected ControlCharacter, got {other:?}"),
        }
    }
}

/// **A tab and CRLF are accepted in a set payload.** A tab is whitespace to the
/// parser and to the device, inside a string and out. CRLF is one line end to
/// `str::lines` and to XML alike, so a CRLF payload reads exactly as the same
/// payload with LF.
#[test]
fn a_tab_and_crlf_line_ends_are_accepted_in_a_set_payload() {
    let c = parse_set_payload("set interfaces ge-0/0/1 unit 1 description \"a\tb\"")
        .expect("a tab in a string");
    assert_eq!(c[0].path.last().unwrap(), "a\tb");
    parse_set_payload("set\tinterfaces ge-0/0/1 unit 1 description x")
        .expect("a tab between words");

    let lf = "# a comment\nset interfaces ge-0/0/1 unit 1 description \"x\"\n\
              delete interfaces ge-0/0/1 unit 2\nset protocols l2circuit neighbor 10.0.0.1\n";
    let crlf = lf.replace('\n', "\r\n");
    assert!(crlf.contains("\r\n"));
    let from_lf = parse_set_payload(lf).expect("LF");
    assert_eq!(from_lf.len(), 3);
    assert_eq!(
        parse_set_payload(&crlf).expect("CRLF is a line end"),
        from_lf
    );
}

/// **A consumer's own payload check refuses a carriage return.** A consumer may
/// check a payload itself before it loads one: `parse_set_payload`, then `check`
/// against its profile — here the default floor with `LogicalUnits` and `Protocols`
/// at `Rwd`. `#\rdelete protocols` gave no change at all, which that profile
/// passed, and the payload went on to the device as a `delete protocols`, past the
/// floor.
#[test]
fn a_consumers_parse_then_check_refuses_a_carriage_return() {
    let profile = ConfigPolicy::with_default_floor()
        .grant(Scope::LogicalUnits, Access::Rwd)
        .grant(Scope::Protocols, Access::Rwd);
    let check_payload = |payload: &str| -> Result<(), String> {
        let changes = parse_set_payload(payload).map_err(|e| e.to_string())?;
        profile.check(&changes).map_err(|v| v.reason)
    };
    for payload in [
        "#\rdelete protocols",
        "set interfaces ge-0/0/1 unit 100 description x\rdelete system",
    ] {
        let e = check_payload(payload).expect_err(&format!("{payload:?} was let through"));
        assert!(e.contains("U+000D"), "{payload:?}: {e}");
    }
    check_payload("set interfaces ge-0/0/1 unit 100 description \"x\"\r\n")
        .expect("a CRLF line end passes as before");
}

#[test]
fn known_verbs_are_classified_correctly() {
    use netconf::policy::verb_class;
    assert_eq!(verb_class("set"), Some(Op::Set));
    assert_eq!(verb_class("activate"), Some(Op::Set));
    assert_eq!(verb_class("protect"), Some(Op::Set));
    assert_eq!(verb_class("delete"), Some(Op::Delete));
    assert_eq!(verb_class("deactivate"), Some(Op::Delete));
    assert_eq!(verb_class("unprotect"), Some(Op::Delete));
    assert_eq!(verb_class("halt"), None);
}

#[test]
fn wildcard_delete_parses_as_delete() {
    let changes = parse_set_payload("wildcard delete interfaces ge-0/0/1 unit").unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].op, Op::Delete);
    assert_eq!(changes[0].path, vec!["interfaces", "ge-0/0/1", "unit"]);
}

#[test]
fn unbalanced_quote_gives_parse_error() {
    assert!(parse_set_payload("set interfaces ge-0/0/1 description \"unterminated").is_err());
}

#[test]
fn escaped_quote_in_string_is_preserved() {
    let changes =
        parse_set_payload("set interfaces ge-0/0/1 description \"says \\\"hi\\\" here\"").unwrap();
    assert_eq!(changes[0].path.last().unwrap(), "says \"hi\" here");
}

/// **Only `"` quotes a value.** A single quote is not a quote character here, and
/// the decision is Roger's (2026-09-21): `"` is what we accept.
///
/// Before this, `'` was read as ordinary text. `description 'Link to router one'`
/// came out as four tokens — `'Link`, `to`, `router`, `one'` — and the policy then
/// decided on a path the operator had not written, and let it through, because the
/// extra pieces fell inside a subtree that was already granted. The filter must not
/// pass on something it has misread, so the whole payload is refused, exactly as an
/// unbalanced `"` is.
#[test]
fn a_single_quote_outside_a_string_refuses_the_payload() {
    for line in [
        "set interfaces ge-0/0/1 unit 100 description 'Link to router one'",
        "set interfaces ge-0/0/1 unit 100 description 'one'",
        // Quoting the prefix is refused too, not only the value.
        "delete 'system'",
    ] {
        match parse_set_payload(line) {
            Err(ParseError::SingleQuote(_)) => {}
            other => panic!("{line}: expected SingleQuote, got {other:?}"),
        }
    }
    // One such line refuses the whole payload, not just itself.
    let payload = "set interfaces ge-0/0/1 unit 100 description \"fine\"\n\
                   set interfaces ge-0/0/1 unit 101 description 'not fine'";
    assert!(
        parse_set_payload(payload).is_err(),
        "the good line must not carry the bad one through"
    );
}

/// Inside a double-quoted string `'` is just a character. An apostrophe in a
/// description is ordinary text and has to keep working.
#[test]
fn a_single_quote_inside_a_string_is_text() {
    let changes = parse_set_payload("set interfaces ge-0/0/1 description \"Roger's link\"")
        .expect("an apostrophe inside a string must parse");
    assert_eq!(changes[0].path.last().unwrap(), "Roger's link");
}

/// The refused line goes into an error the consumer logs, so it is redacted like
/// every other parse error. A value in single quotes is as likely to be a secret as
/// any other.
#[test]
fn the_single_quote_error_is_redacted() {
    let line = "set system login user x authentication encrypted-password '$9$hunter2'";
    let e = parse_set_payload(line).expect_err("a single quote must be refused");
    assert!(!e.to_string().contains("hunter2"), "the secret leaked: {e}");
}

/// **The unknown verb is redacted too (0.5.10).** It goes into the same error the
/// consumer logs, and a secret pasted where the verb belongs is the first word on
/// the line. A plain unknown word is still named, so the operator sees what was
/// refused.
#[test]
fn an_unknown_verb_is_redacted_and_a_plain_one_is_still_named() {
    for payload in ["$9$hunter2secret x", "wildcard $9$hunter2secret x"] {
        let e = parse_set_payload(payload).expect_err("an unknown verb must be refused");
        assert!(matches!(e, ParseError::UnknownVerb(_)), "{e}");
        assert!(
            !e.to_string().contains("hunter2secret"),
            "the secret leaked: {e}"
        );
    }
    let e = parse_set_payload("frobnicate x").expect_err("an unknown verb must be refused");
    assert!(e.to_string().contains("«frobnicate»"), "{e}");
}

/// **`all_free(Rwd)` is the one policy that may delete everything**, a top-level
/// tree included. Every other policy has the floor: a rule that grants deleting
/// `system` itself does not get past it.
#[test]
fn all_free_rwd_may_delete_a_top_level_tree_and_a_floored_policy_may_not() {
    let free = ConfigPolicy::all_free(Access::Rwd);
    assert!(free.check(&[ch(Op::Delete, &["system"])]).is_ok());
    assert!(free.check(&[ch(Op::Delete, &["protocols", "bgp"])]).is_ok());

    let floored = ConfigPolicy::with_default_floor().allow("system", Match::Node, &[Op::Delete]);
    let v = floored
        .check(&[ch(Op::Delete, &["system"])])
        .expect_err("a floored policy deleted a top-level tree");
    assert!(v.reason.contains("absolute floor"), "{}", v.reason);
}

#[test]
fn all_free_rw_allows_set_but_not_delete() {
    let p = ConfigPolicy::all_free(Access::Rw);
    assert!(
        p.check(&[ch(Op::Set, &["system", "ntp", "server", "x"])])
            .is_ok()
    );
    assert!(p.check(&[ch(Op::Delete, &["system", "ntp"])]).is_err());
}

#[test]
fn all_free_ro_allows_no_change() {
    let p = ConfigPolicy::all_free(Access::Ro);
    assert!(p.check(&[ch(Op::Set, &["system", "ntp"])]).is_err());
    assert!(p.check(&[ch(Op::Delete, &["system", "ntp"])]).is_err());
}

#[test]
fn known_top_level_covers_the_platforms() {
    use netconf::policy::is_known_top_level;
    for tree in [
        "system",
        "interfaces",
        "security",
        "bridge-domains",
        "vmhost",
        "unified-edge",
    ] {
        assert!(is_known_top_level(tree), "missing: {tree}");
    }
    assert!(!is_known_top_level("does-not-exist"));
}

// ---- Introspection: the crate can answer what a filter permits ----

#[test]
fn introspection_exposes_rules_and_describe() {
    let p = ConfigPolicy::with_default_floor()
        .grant(Scope::LogicalUnits, Access::Rwd)
        .grant(Scope::Protocols, Access::Rw);
    // Structured: the rules can be read back.
    assert!(!p.rules().is_empty());
    let first = &p.rules()[0];
    assert_eq!(first.pattern(), "interfaces * unit *");
    assert!(!first.ops().is_empty());
    assert!(!p.protected_roots().is_empty());
    assert_eq!(p.all_free_access(), None);
    // Readable: describe mentions both the rules and the floor.
    let d = p.describe();
    assert!(d.contains("interfaces * unit *"));
    assert!(d.contains("floor"));
}

#[test]
fn introspection_reports_default_deny_and_all_free() {
    let empty = ConfigPolicy::with_default_floor();
    assert!(empty.rules().is_empty());
    assert!(empty.describe().contains("default-deny"));

    let free = ConfigPolicy::all_free(Access::Rwd);
    assert!(free.is_all_free_rwd());
    assert_eq!(free.all_free_access(), Some(Access::Rwd));
    assert!(free.describe().contains("all-free"));
}

/// **`describe` says what still holds** under `all_free`, where what the device
/// wrote on stderr is redacted, and under an empty floor, where a whole logical
/// system or tenant cannot be deleted.
#[test]
fn describe_says_what_holds_under_all_free_and_an_empty_floor() {
    let free = ConfigPolicy::all_free(Access::Rwd).describe();
    assert!(
        free.contains("nothing redacted but the device's stderr"),
        "{free}"
    );
    let empty = ConfigPolicy::new(&[]).describe();
    assert!(
        empty.contains("or of a whole logical system or tenant"),
        "{empty}"
    );
}

/// **A blank rule pattern records no rule** (0.8.0), as a blank `allow_command`
/// grants nothing: as `Subtree`, a pattern with no words would match every path,
/// and a blank value is what a missing setting becomes.
#[test]
fn a_blank_rule_pattern_records_no_rule() {
    for blank in ["", "   ", "\t"] {
        let p =
            ConfigPolicy::with_default_floor().allow(blank, Match::Subtree, &[Op::Set, Op::Delete]);
        assert!(p.rules().is_empty(), "{blank:?} was recorded as a rule");
        assert!(
            p.check_set_payload("set system host-name r1").is_err(),
            "{blank:?} let a change through"
        );
    }
    let one = ConfigPolicy::with_default_floor().allow("system", Match::Subtree, &[Op::Set]);
    assert_eq!(one.rules().len(), 1);
}

// ---------------------------------------------------------------------------
// Creating a unit, and the empty quoted value
// ---------------------------------------------------------------------------

/// **A grant that can delete a unit must also be able to create one.**
///
/// `set interfaces ge-0/0/1 unit 100` is exactly four tokens, and `Match::Subtree`
/// requires the change path to be strictly longer than the rule. Only Delete had a
/// Node rule, so creating a bare unit fell to default-deny: a unit could be brought
/// into existence only by setting something under it in the same line, and removed
/// freely. That asymmetry was not intended by anything.
#[test]
fn logical_units_can_create_a_unit_not_only_delete_one() {
    for access in [Access::Rw, Access::Rwd] {
        let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, access);
        assert!(
            p.check(&[ch(Op::Set, &["interfaces", "ge-0/0/1", "unit", "100"])])
                .is_ok(),
            "{access:?} must be able to create a unit"
        );
    }
    // Read-only still creates nothing.
    let ro = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Ro);
    assert!(
        ro.check(&[ch(Op::Set, &["interfaces", "ge-0/0/1", "unit", "100"])])
            .is_err()
    );
    // And Rw still does not delete it.
    let rw = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    assert!(
        rw.check(&[ch(Op::Delete, &["interfaces", "ge-0/0/1", "unit", "100"])])
            .is_err()
    );
}

/// **An empty quoted value is an argument, not an absence.**
///
/// `set interfaces ge-0/0/1 description ""` clears a description. The tokenizer
/// dropped the `""`, so the path came out one token shorter — which is a different
/// path, matching different rules. The policy was then deciding about something the
/// operator had not written.
#[test]
fn an_empty_quoted_value_stays_a_token() {
    let changes =
        parse_set_payload("set interfaces ge-0/0/1 description \"\"").expect("must parse");
    assert_eq!(
        changes[0].path,
        vec!["interfaces", "ge-0/0/1", "description", ""],
        "the empty value was dropped from the path"
    );
    // A non-empty quoted value is unaffected.
    let q = parse_set_payload("set interfaces ge-0/0/1 description \"a b\"").expect("must parse");
    assert_eq!(
        q[0].path,
        vec!["interfaces", "ge-0/0/1", "description", "a b"]
    );
}

/// **The floor recognises a top-level tree whatever its case.**
///
/// Junos is forgiving about case, so `delete System` reaches the same tree as
/// `delete system`. Default-deny refuses both today — the rule patterns are
/// case-sensitive too — but the floor is the one rule meant to hold on its own,
/// and a rule that holds only because another one happens to is not a floor.
#[test]
fn the_floor_is_not_evaded_by_changing_case() {
    let p = ConfigPolicy::with_default_floor();
    for spelling in ["system", "System", "SYSTEM", "SySTeM"] {
        let v = p
            .check(&[ch(Op::Delete, &[spelling])])
            .expect_err("deleting a protected tree must be refused");
        assert!(
            v.reason.contains("floor"),
            "{spelling} was refused, but not by the floor: {}",
            v.reason
        );
    }
}

/// A verb in the wrong case is refused rather than guessed at — the payload does
/// not reach the device at all. That is fail-closed, and it stays that way.
#[test]
fn a_verb_in_the_wrong_case_is_refused_not_reinterpreted() {
    use netconf::policy::parse_set_payload;
    for line in [
        "SET interfaces ge-0/0/1 unit 1",
        "Delete interfaces ge-0/0/1",
    ] {
        assert!(
            parse_set_payload(line).is_err(),
            "«{line}» must be refused as an unknown verb"
        );
    }
}

/// **A `#` line is skipped; a `/*` comment is refused.** A comment is not sent to a
/// device — it goes in a quoted string. Skipping a `/*` line used to let it through
/// unchecked, to a device that was sent it all the same.
#[test]
fn a_hash_line_is_skipped_and_a_slash_star_comment_is_refused() {
    use netconf::policy::parse_set_payload;
    let payload = "# a hash comment\nset interfaces ge-0/0/1 unit 1 description \"x\"";
    let changes = parse_set_payload(payload).expect("a # line is skipped");
    assert_eq!(changes.len(), 1);

    for payload in [
        "/* a Junos comment */\nset interfaces ge-0/0/1 unit 1 description \"x\"",
        "set interfaces ge-0/0/1 unit 1 description x /* trailing */",
    ] {
        assert!(
            matches!(parse_set_payload(payload), Err(ParseError::Comment(_))),
            "{payload:?}"
        );
    }
}

/// A `/*` inside a token outside quotes is ordinary text, and stays in the value as
/// written.
#[test]
fn a_slash_star_inside_a_token_is_ordinary_text() {
    use netconf::policy::parse_set_payload;
    let c = parse_set_payload("set interfaces ge-0/0/1 unit 1 description a/*b")
        .expect("a /* inside a token is text");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].path.last().unwrap(), "a/*b");
}

/// **`edit` is refused.** It makes the following lines relative to a new context,
/// while the filter reads every line as a full path — so it would judge a path the
/// device never touches. Every line has to carry its full path.
#[test]
fn edit_is_refused_because_it_makes_later_lines_relative() {
    use netconf::policy::parse_set_payload;
    let payload = "edit interfaces ge-0/0/1\nset unit 5 description \"x\"";
    match parse_set_payload(payload) {
        Err(e @ ParseError::UnknownVerb(_)) => assert!(e.to_string().contains("full path"), "{e}"),
        other => panic!("expected edit to be refused, got {other:?}"),
    }
}

/// A `/* */` inside a quoted value is text, and stays in the value as written.
/// Deciding what is inside a quoted value and what is not is how a parser and the
/// device come to disagree, and that gap is the bypass surface.
#[test]
fn a_comment_inside_a_quoted_value_is_kept() {
    use netconf::policy::parse_set_payload;
    let c = parse_set_payload("set interfaces ge-0/0/1 description \"a /* b */ c\"")
        .expect("must parse");
    assert_eq!(c[0].path.last().unwrap(), "a /* b */ c");
}

/// **Case is refused, and the refusal says so.** Verbs and paths are compared
/// exactly — Junos names are case-sensitive, so `policy-statement EXPORT` and
/// `export` are different things, and matching them loosely would let a rule for
/// one approve the other. That stays. What changes is the text: `unknown verb «SET»`
/// left the operator staring at a correct-looking word, and default-deny on
/// `Interfaces` read as though no rule existed at all.
#[test]
fn a_verb_in_the_wrong_case_is_refused_and_named_as_such() {
    let e = parse_set_payload("SET interfaces ge-0/0/1 unit 100").unwrap_err();
    let s = e.to_string();
    assert!(matches!(e, ParseError::UnknownVerb(_)), "{s}");
    assert!(s.contains("lowercase"), "the case is not named: {s}");
    // A genuinely unknown verb gets no such hint — it is not a case problem.
    let g = parse_set_payload("frobnicate interfaces ge-0/0/1")
        .unwrap_err()
        .to_string();
    assert!(
        !g.contains("lowercase"),
        "a case hint on an unknown verb: {g}"
    );
}

#[test]
fn a_path_in_the_wrong_case_is_refused_and_named_as_such() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    let v = p
        .check(&[ch(Op::Set, &["Interfaces", "ge-0/0/1", "unit", "100"])])
        .expect_err("a path in the wrong case must still be refused");
    assert_eq!(v.reason, case_hint("Interfaces", "interfaces"));
    // A path that no rule would allow in ANY case gets no such hint.
    let w = p
        .check(&[ch(Op::Set, &["System", "host-name", "x"])])
        .expect_err("must be refused");
    assert!(
        !w.reason.contains("case-sensitive"),
        "a case hint where case is not the reason: {}",
        w.reason
    );
}

/// The bare default-deny reason: no rule allows the change, in any case.
const DEFAULT_DENY: &str = "default-deny: no rule allows this (op, path)";

/// The default-deny reason when a rule allows the path in another case: the path's
/// word, and the rule's.
fn case_hint(written: &str, literal: &str) -> String {
    format!(
        "{DEFAULT_DENY} — paths are case-sensitive: «{written}» is not «{literal}», which a \
         rule allows"
    )
}

/// The refusal of `logical-systems` or `tenants` written in another case.
fn keyword_refusal(written: &str, keyword: &str) -> String {
    format!("keywords are lowercase, as the device reads them: «{written}» is not «{keyword}»")
}

/// **Case is named under a logical system or a tenant too** (0.7.0): a rule
/// matches the path under the system, and the hint reads it there.
#[test]
fn a_path_in_the_wrong_case_under_a_nested_configuration_is_named() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    for path in [
        "logical-systems LS1 Interfaces ge-0/0/1 unit 100 description x",
        "tenants T1 Interfaces ge-0/0/1 unit 100 description x",
    ] {
        let v = p.check(&[change(Op::Set, path)]).expect_err(path);
        assert_eq!(v.reason, case_hint("Interfaces", "interfaces"), "{path}");
    }
}

/// **A rule with an upper-case name gets the hint too** (0.7.0): the path is held
/// against the rule as written, and the hint names the word and what the rule has.
#[test]
fn a_rule_with_an_upper_case_name_names_the_word_in_the_wrong_case() {
    let p = ConfigPolicy::with_default_floor().allow(
        "policy-options policy-statement EXPORT",
        Match::Subtree,
        &[Op::Set],
    );
    for (path, written, literal) in [
        (
            "policy-options policy-statement export term t then accept",
            "export",
            "EXPORT",
        ),
        (
            "Policy-options policy-statement EXPORT term t then accept",
            "Policy-options",
            "policy-options",
        ),
    ] {
        let v = p.check(&[change(Op::Set, path)]).expect_err(path);
        assert_eq!(v.reason, case_hint(written, literal), "{path}");
    }
    assert!(
        p.check(&[change(
            Op::Set,
            "policy-options policy-statement EXPORT term t then accept"
        )])
        .is_ok()
    );
}

/// **`logical-systems` and `tenants` are keywords, lowercase only** (0.7.0). In
/// another case they are refused before the floor and the rules; in lowercase they
/// are judged as before.
#[test]
fn a_nested_keyword_in_another_case_is_refused() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    for (op, path, written, keyword) in [
        (
            Op::Set,
            "LOGICAL-SYSTEMS LS1 interfaces ge-0/0/1 unit 100 description x",
            "LOGICAL-SYSTEMS",
            "logical-systems",
        ),
        (
            Op::Set,
            "Logical-Systems LS1 interfaces ge-0/0/1 unit 100 description x",
            "Logical-Systems",
            "logical-systems",
        ),
        (
            Op::Set,
            "TENANTS T1 interfaces ge-0/0/1 unit 100 description x",
            "TENANTS",
            "tenants",
        ),
        (
            Op::Delete,
            "LOGICAL-SYSTEMS LS1",
            "LOGICAL-SYSTEMS",
            "logical-systems",
        ),
    ] {
        let v = p.check(&[change(op, path)]).expect_err(path);
        assert_eq!(v.reason, keyword_refusal(written, keyword), "{path}");
    }
    assert!(
        p.check(&[change(
            Op::Set,
            "logical-systems LS1 interfaces ge-0/0/1 unit 100 description x"
        )])
        .is_ok()
    );
    let v = p
        .check(&[change(Op::Delete, "logical-systems LS1")])
        .unwrap_err();
    assert_eq!(
        v.reason,
        "absolute floor: cannot delete the top-level tree «logical-systems LS1»"
    );
}

/// **The target of a `rename` or a `copy` is held to the same rule** (0.7.0).
#[test]
fn a_rename_or_copy_into_a_nested_keyword_in_another_case_is_refused() {
    let units = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd);
    for verb in ["copy", "rename"] {
        let e = units
            .check_set_payload(&format!(
                "{verb} LOGICAL-SYSTEMS LS1 interfaces ge-0/0/0 unit 10 to unit 20"
            ))
            .unwrap_err();
        assert_eq!(
            e,
            keyword_refusal("LOGICAL-SYSTEMS", "logical-systems"),
            "{verb}"
        );
    }
}

/// **A logical system's name is a name, compared as written** (0.7.0): `ls1` and
/// `LS1` are two systems, and the same grant reaches under both.
#[test]
fn a_nested_systems_name_is_compared_as_written() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    for name in ["ls1", "LS1"] {
        let path = format!("logical-systems {name} interfaces ge-0/0/1 unit 100 description x");
        assert!(p.check(&[change(Op::Set, &path)]).is_ok(), "{path}");
    }
}

/// **No hint when case is not the cause** (0.7.0): a path that differs from every
/// rule in more than case gets the bare default-deny.
#[test]
fn a_path_that_differs_in_more_than_case_gets_no_hint() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    let v = p
        .check(&[change(Op::Set, "Interfaces ge-0/0/1 description x")])
        .expect_err("a path no rule allows in any case must be refused");
    assert_eq!(v.reason, DEFAULT_DENY);
}

/// **The hint names no word when the path holds a secret** (0.7.0): a word can be a
/// secret by itself, or by the statement it follows, so the refusal is the bare one.
#[test]
fn a_case_hint_names_no_word_when_the_path_holds_a_secret() {
    for (rule, path, secrets) in [
        (
            "system root-authentication encrypted-password $9$abcDEFghi",
            "system root-authentication encrypted-password $9$ABCdefGHI",
            ["$9$abcDEFghi", "$9$ABCdefGHI"],
        ),
        (
            "system radius-server * secret Hunter2xyz",
            "system radius-server 10.0.0.1 secret hunter2XYZ",
            ["Hunter2xyz", "hunter2XYZ"],
        ),
    ] {
        let p = ConfigPolicy::with_default_floor().allow(rule, Match::Node, &[Op::Set]);
        let v = p.check(&[change(Op::Set, path)]).expect_err(path);
        assert_eq!(v.reason, DEFAULT_DENY, "{path}");
        for secret in secrets {
            assert!(!v.reason.contains(secret), "{}", v.reason);
        }
    }
}

/// **The hint passes over a rule that begins with a nested keyword in another case**
/// (0.7.0): `LOGICAL-SYSTEMS` is refused wherever a change begins with it, so such
/// a rule is not one to point to.
#[test]
fn a_case_hint_passes_over_a_rule_with_a_nested_keyword_in_another_case() {
    let p = ConfigPolicy::new(&[]).allow(
        "LOGICAL-SYSTEMS * interfaces",
        Match::Subtree,
        &[Op::Set, Op::Delete],
    );
    let v = p
        .check(&[change(
            Op::Set,
            "logical-systems LS1 interfaces ge-0/0/1 unit 100 description x",
        )])
        .expect_err("no rule allows this path");
    assert_eq!(v.reason, DEFAULT_DENY);
}

/// **The hint passes over a rule whose form the keyword rule refuses** (0.7.0): a
/// nested keyword in another case at the start of the path, or of the path under a
/// nested system.
#[test]
fn a_case_hint_passes_over_a_rule_whose_form_the_keyword_rule_refuses() {
    let p = ConfigPolicy::new(&[]).allow(
        "logical-systems * LOGICAL-SYSTEMS * interfaces",
        Match::Subtree,
        &[Op::Set],
    );
    let v = p
        .check(&[change(
            Op::Set,
            "logical-systems LS1 logical-systems LS9 interfaces ge-0/0/1 unit 1 description x",
        )])
        .expect_err("no rule allows this path");
    assert_eq!(v.reason, DEFAULT_DENY);
}

/// **The path under a nested system is held to the keyword rule too** (0.7.0): it is
/// read as a top level, so a nested keyword at its start is lowercase only.
#[test]
fn a_nested_keyword_in_another_case_under_a_nested_system_is_refused() {
    let p = ConfigPolicy::new(&[]).allow(
        "LOGICAL-SYSTEMS * interfaces",
        Match::Subtree,
        &[Op::Set, Op::Delete],
    );
    for (path, written, keyword) in [
        (
            "logical-systems LS1 LOGICAL-SYSTEMS LS2 interfaces ge-0/0/1 description x",
            "LOGICAL-SYSTEMS",
            "logical-systems",
        ),
        (
            "logical-systems LS1 TENANTS T2 interfaces ge-0/0/1 description x",
            "TENANTS",
            "tenants",
        ),
    ] {
        let v = p.check(&[change(Op::Set, path)]).expect_err(path);
        assert_eq!(v.reason, keyword_refusal(written, keyword), "{path}");
    }
}

// ---------------------------------------------------------------------------
// The command gate: printable ASCII, quotes, exact keywords, rollback and compare
// ---------------------------------------------------------------------------

/// **A command is one line of printable ASCII, and a tab.** U+2028 and U+2029 are not
/// control characters, so `is_control` let them through, while some readers take
/// them for a line break — the same gap as a carriage return. The Junos CLI is
/// ASCII; a non-ASCII value belongs in a configuration payload.
#[test]
fn a_command_is_printable_ascii_and_a_tab() {
    let p = ConfigPolicy::with_default_floor();
    for (cmd, code) in [
        ("show interfaces\u{2028}request system reboot", "U+2028"),
        ("show interfaces\u{2029}request system reboot", "U+2029"),
        ("show interfaces descriptions | match \"Ørsta\"", "U+00D8"),
        ("show interfaces\u{a0}terse", "U+00A0"),
    ] {
        let e = p
            .check_command(cmd)
            .expect_err(&format!("{cmd:?} was let through"));
        assert!(
            e.contains("outside printable ASCII") && e.contains(code),
            "{cmd:?}: {e}"
        );
    }
    p.check_command("show interfaces\tterse | match \"a b\" | count")
        .expect("printable ASCII and a tab");
}

/// **A quote belongs in a pipe's pattern and nowhere else.** `show "configuration"
/// system` was a read of the sensitive tree the gate did not see as one.
#[test]
fn a_quote_in_the_command_itself_is_refused() {
    let p = ConfigPolicy::with_default_floor();
    for refused in [
        "show \"configuration\" system",
        "show configuration \"system\"",
        "show \"version\"",
    ] {
        let e = p
            .check_command(refused)
            .expect_err(&format!("{refused} was let through"));
        assert!(e.contains("quote in the command itself"), "{refused}: {e}");
    }
    p.check_command("show interfaces | match \"ge-0/0/1\"")
        .expect("a quote in a pipe's pattern is fine");
}

/// The refusal of a `'` in the command itself.
const SINGLE_QUOTE_IN_COMMAND: &str = "a single quote in the command itself — only \" quotes, \
                                       as in a set payload (denied, fail-closed)";

/// The refusal of a `#` in the command itself.
const HASH_IN_COMMAND: &str =
    "a # in the command itself — a command carries no comment (denied, fail-closed)";

/// **A `'` or a `#` in the command itself is refused, under every policy** (0.8.0),
/// as the set parser refuses a `'` and reads a `#` as a comment: the gate would
/// judge `'system'` or `#` as the tree.
#[test]
fn a_single_quote_or_a_hash_in_the_command_itself_is_refused() {
    for policy in [
        ConfigPolicy::with_default_floor(),
        ConfigPolicy::all_free(Access::Rwd),
    ] {
        for (cmd, refusal) in [
            ("show configuration 'system'", SINGLE_QUOTE_IN_COMMAND),
            ("show configuration # system", HASH_IN_COMMAND),
            ("show version#2", HASH_IN_COMMAND),
        ] {
            let e = policy.check_command(cmd).expect_err(cmd);
            assert_eq!(e, refusal, "{cmd}");
        }
    }
    ConfigPolicy::with_default_floor()
        .check_command("show interfaces | match \"it's #2\"")
        .expect("a ' and a # inside a quoted pipe pattern are text");
}

/// **Keywords are compared exactly, as the device reads them.** `SHOW`, `Configuration`
/// and `| MATCH` used to be folded to lowercase and let through — `SHOW` as a `show`,
/// `show Configuration system` through the read gate — and a command grant matched
/// in lowercase. The refusal says when only the case is wrong.
#[test]
fn keywords_are_compared_exactly_as_the_device_reads_them() {
    let p = ConfigPolicy::with_default_floor().allow_command("Request System Reboot");
    let e = p
        .check_command("SHOW version")
        .expect_err("SHOW is not show");
    assert!(e.contains("lowercase") && e.contains("`SHOW`"), "{e}");
    let e = p
        .check_command("show Configuration system")
        .expect_err("Configuration is not configuration");
    assert!(
        e.contains("lowercase") && e.contains("`Configuration`"),
        "{e}"
    );
    let e = p
        .check_command("show Conf")
        .expect_err("a prefix in another case is refused, not read as an ordinary show");
    assert!(e.contains("lowercase"), "{e}");
    let e = p
        .check_command("show interfaces | MATCH ge")
        .expect_err("MATCH is not match");
    assert!(e.contains("| MATCH") && e.contains("lowercase"), "{e}");
    assert!(
        p.check_command("request system reboot").is_err(),
        "a grant matches the command's words as written, in no other case"
    );
    p.check_command("Request System Reboot")
        .expect("the grant as written matches the command as written");
    // Arguments keep their case: names on the device are case-sensitive.
    p.check_command("show route table VRF-A | match 10.0.0.0")
        .unwrap();
}

/// **A word the command gate echoes is redacted** (0.8.0), as the set parser
/// redacts an unknown verb: the first word of a command, or a pipe's name, can be
/// a secret pasted in the wrong place. A plain word is still named.
#[test]
fn a_word_the_command_gate_echoes_is_redacted() {
    let secret = "$9$hunter2secret";
    for (policy, cmd, refusal) in [
        (
            ConfigPolicy::with_default_floor(),
            format!("{secret} x"),
            "outside the rule set",
        ),
        (
            ConfigPolicy::with_default_floor(),
            format!("{secret} | count"),
            "takes none",
        ),
        (
            ConfigPolicy::read_only(),
            format!("{secret} x"),
            "is refused whatever is granted",
        ),
        (
            ConfigPolicy::with_default_floor(),
            format!("show version | {secret}"),
            "is not a read-only filter",
        ),
    ] {
        let e = policy.check_command(&cmd).expect_err(&cmd);
        assert!(e.contains(refusal), "{cmd}: {e}");
        assert!(!e.contains("hunter2secret"), "the secret leaked: {e}");
    }
    let e = ConfigPolicy::with_default_floor()
        .check_command("frobnicate x")
        .unwrap_err();
    assert!(e.contains("(got `frobnicate`)"), "{e}");
}

/// **A rollback is a read of the whole configuration**, sensitive trees included, so
/// `show system rollback <n>` needs the read grants `show configuration` needs. And
/// `| compare` names a rollback and nothing else: a file on the device is not read
/// through it.
#[test]
fn a_rollback_is_a_read_of_the_whole_configuration_and_compare_names_only_a_rollback() {
    let p = ConfigPolicy::with_default_floor();
    let e = p
        .check_command("show system rollback 1")
        .expect_err("a previous configuration holds the sensitive trees");
    assert!(e.contains("FULL configuration"), "{e}");
    assert!(p.check_command("show system rollback 1 compare 2").is_err());
    let mut all = ConfigPolicy::with_default_floor();
    for root in netconf::policy::SENSITIVE_READ_ROOTS {
        all = all.allow_read(root);
    }
    all.check_command("show system rollback 1")
        .expect("with every sensitive tree granted");

    p.check_command("show configuration interfaces | compare")
        .expect("compare against the last commit");
    p.check_command("show configuration interfaces | compare rollback 3")
        .expect("compare against a rollback");
    for refused in [
        "show configuration interfaces | compare /var/tmp/x",
        "show configuration interfaces | compare rollback",
        "show configuration interfaces | compare rollback x",
        "show configuration interfaces | compare rollback 1 extra",
    ] {
        let e = p
            .check_command(refused)
            .expect_err(&format!("{refused} was let through"));
        assert!(e.contains("compare"), "{refused}: {e}");
    }
}

/// The refusal of a command keyword written in another case.
fn command_keyword_refusal(written: &str, keyword: &str) -> String {
    format!(
        "keywords are lowercase, as the device reads them: `{written}` is not `{keyword}` \
         (denied, fail-closed)"
    )
}

/// **`ephemeral-configuration` is lowercase only** (0.8.0): in another case, a prefix
/// too, it is refused rather than passed as an ordinary `show`.
#[test]
fn ephemeral_configuration_in_another_case_is_refused() {
    let p = ConfigPolicy::with_default_floor();
    for (cmd, written) in [
        (
            "show EPHEMERAL-CONFIGURATION system",
            "EPHEMERAL-CONFIGURATION",
        ),
        ("show Ephemeral-configuration", "Ephemeral-configuration"),
        ("show EPHEM", "EPHEM"),
    ] {
        let e = p
            .check_command(cmd)
            .expect_err(&format!("{cmd} was let through"));
        assert_eq!(
            e,
            command_keyword_refusal(written, "ephemeral-configuration"),
            "{cmd}"
        );
    }
}

/// **`instance` and `merge` after `show ephemeral-configuration` are lowercase only**
/// (0.8.0), prefixes too; the name after `instance` is the caller's and keeps its case.
#[test]
fn instance_and_merge_in_another_case_are_refused() {
    let p = ConfigPolicy::with_default_floor();
    for (cmd, written, keyword) in [
        (
            "show ephemeral-configuration MERGE system",
            "MERGE",
            "merge",
        ),
        (
            "show ephemeral-configuration INSTANCE i1 system",
            "INSTANCE",
            "instance",
        ),
        (
            "show ephemeral-configuration Inst i1 system",
            "Inst",
            "instance",
        ),
    ] {
        let e = p
            .check_command(cmd)
            .expect_err(&format!("{cmd} was let through"));
        assert_eq!(e, command_keyword_refusal(written, keyword), "{cmd}");
    }
    assert_eq!(
        p.check_command("show ephemeral-configuration instance MERGE interfaces"),
        p.check_command("show ephemeral-configuration instance i1 interfaces"),
    );
}

/// **`system` and `rollback` in `show system rollback` are lowercase only** (0.8.0):
/// in another case, prefixes too, the refusal names the first word that is not.
#[test]
fn system_rollback_in_another_case_is_refused_naming_the_word() {
    let p = ConfigPolicy::with_default_floor();
    for (cmd, written, keyword) in [
        ("show SYSTEM rollback 1", "SYSTEM", "system"),
        ("show system ROLLBACK 1", "ROLLBACK", "rollback"),
        ("show Sys Roll 1", "Sys", "system"),
    ] {
        let e = p
            .check_command(cmd)
            .expect_err(&format!("{cmd} was let through"));
        assert_eq!(e, command_keyword_refusal(written, keyword), "{cmd}");
    }
}

/// **`show SYSTEM uptime` is an ordinary `show`**: the case rule for `system` holds
/// only where the next word makes the command a read of a configuration.
#[test]
fn system_in_another_case_before_an_ordinary_word_is_an_ordinary_show() {
    ConfigPolicy::with_default_floor()
        .check_command("show SYSTEM uptime")
        .expect("not a configuration read");
}

/// **`show system configuration …` is a read of the whole configuration** (0.8.0),
/// as `show system rollback` is, `show system configuration rescue` among them. The
/// keywords are lowercase only, prefixes too.
#[test]
fn show_system_configuration_is_a_read_of_the_whole_configuration() {
    let p = ConfigPolicy::with_default_floor();
    for cmd in [
        "show system configuration rescue",
        "show sys conf rescue",
        "show system configuration",
    ] {
        let e = p.check_command(cmd).expect_err(cmd);
        assert!(e.contains("FULL configuration"), "{cmd}: {e}");
    }
    for (cmd, written, keyword) in [
        (
            "show system CONFIGURATION rescue",
            "CONFIGURATION",
            "configuration",
        ),
        ("show SYSTEM configuration rescue", "SYSTEM", "system"),
        ("show Sys Conf rescue", "Sys", "system"),
    ] {
        let e = p.check_command(cmd).expect_err(cmd);
        assert_eq!(e, command_keyword_refusal(written, keyword), "{cmd}");
    }
    p.check_command("show system commit")
        .expect("an ordinary show under system");
}

/// **The line and paragraph separators refuse a set payload as a control character
/// does**: a line break to some readers, none to `str::lines`.
#[test]
fn a_line_separator_refuses_a_set_payload_like_a_control_character() {
    for (payload, code) in [
        (
            "set interfaces ge-0/0/1 unit 1 description x\u{2028}delete system",
            0x2028,
        ),
        (
            "set interfaces ge-0/0/1 unit 1 description x\u{2029}delete system",
            0x2029,
        ),
    ] {
        match parse_set_payload(payload) {
            Err(ParseError::ControlCharacter { line, character }) => {
                assert_eq!((line, u32::from(character)), (1, code));
            }
            other => panic!("{payload:?}: expected ControlCharacter, got {other:?}"),
        }
    }
    // Other non-ASCII text in a value is a value: the set parser reads it.
    parse_set_payload("set interfaces ge-0/0/1 unit 1 description \"Ørsta\"")
        .expect("UTF-8 in a description is a value");
}

/// **On the CLI only the first token after `configuration` names a tree.** The
/// prefix rule used to be applied to every token, so `show configuration protocols
/// bgp group x` was refused because `group` is a prefix of `groups` — the false
/// refusal 0.5.7 fixed for XML, still there for the CLI. And `show sys rollback 1`
/// is a read of the whole configuration like `show system rollback 1`: the refusal
/// side is prefix-tolerant, as it is for `show conf sys`.
#[test]
fn only_the_first_cli_token_is_a_tree_and_an_abbreviated_rollback_is_still_a_read() {
    let p = ConfigPolicy::with_default_floor();
    for ok in [
        "show configuration protocols bgp group x",
        "show configuration interfaces ge-0/0/0 unit 0 family inet",
        "show configuration interfaces system",
        "show configuration routing-instances VRF-A access",
    ] {
        p.check_command(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for refused in [
        "show configuration groups x",
        "show configuration grou",
        "show configuration system login",
        "show sys rollback 1",
        "show sy rol 1",
        "show system roll",
    ] {
        assert!(
            p.check_command(refused).is_err(),
            "{refused} was let through"
        );
    }
    p.check_command("show system uptime")
        .expect("an ordinary show under system");
}

/// **A `#` outside a quoted string makes the rest of the line a comment** (0.5.13),
/// and the line is judged without it.
#[test]
fn a_hash_comment_is_dropped_before_the_line_is_judged() {
    let refused = ConfigPolicy::with_default_floor()
        .check(&parse_set_payload("delete protocols # x").unwrap());
    assert!(
        refused.is_err(),
        "the floor let delete protocols # x through"
    );
    let p = parse_set_payload("set system host-name r1 # note").unwrap();
    assert_eq!(p, parse_set_payload("set system host-name r1").unwrap());
    let quoted = parse_set_payload("set interfaces ge-0/0/0 description \"a # b\"").unwrap();
    assert_eq!(quoted[0].path.last().map(String::as_str), Some("a # b"));
    assert!(
        parse_set_payload("# set system host-name r1")
            .unwrap()
            .is_empty()
    );
}

fn change(op: Op, path: &str) -> Change {
    Change {
        op,
        path: path.split_whitespace().map(String::from).collect(),
    }
}

/// **The floor holds seven more trees** (0.5.13), under a rule that would let each
/// be deleted.
#[test]
fn the_floor_holds_logical_systems_and_the_other_six() {
    let p = ConfigPolicy::with_default_floor().allow("*", Match::Node, &[Op::Delete]);
    for tree in [
        "logical-systems",
        "tenants",
        "virtual-chassis",
        "multi-chassis",
        "fabric",
        "dynamic-profiles",
        "accounting-options",
    ] {
        let v = p.check(&[change(Op::Delete, tree)]).unwrap_err();
        assert_eq!(
            v.reason,
            format!("absolute floor: cannot delete the top-level tree «{tree}»")
        );
    }
}

/// The comma-separated `name` list that follows `anchor` in `docs/Filter.md`,
/// sorted.
fn documented_trees(anchor: &str) -> Vec<String> {
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/Filter.md"))
        .expect("docs/Filter.md");
    let start = doc
        .find(anchor)
        .unwrap_or_else(|| panic!("docs/Filter.md has no {anchor:?}"))
        + anchor.len();
    let list = doc[start..].trim_start().split("\n\n").next().unwrap_or("");
    let mut names: Vec<String> = list
        .split(',')
        .map(|n| {
            let n = n.trim();
            n.strip_prefix('`')
                .and_then(|n| n.strip_suffix('`'))
                .unwrap_or_else(|| panic!("not a `name` in the list after {anchor:?}: {n:?}"))
                .to_string()
        })
        .collect();
    names.sort();
    names
}

/// **The floor's trees are the ones `docs/Filter.md` lists.**
#[test]
fn the_protected_trees_are_the_ones_the_filter_document_lists() {
    let mut roots: Vec<&str> = DEFAULT_PROTECTED_ROOTS.to_vec();
    roots.sort();
    assert_eq!(
        documented_trees("`netconf::policy::DEFAULT_PROTECTED_ROOTS`:"),
        roots
    );
}

/// **The sensitive read trees are the ones `docs/Filter.md` lists.**
#[test]
fn the_sensitive_read_trees_are_the_ones_the_filter_document_lists() {
    let mut roots: Vec<&str> = SENSITIVE_READ_ROOTS.to_vec();
    roots.sort();
    assert_eq!(
        documented_trees("reading them requires an explicit grant, `allow_read(tree)`:"),
        roots
    );
}

/// `apply-groups-except` is a known top-level hierarchy (0.5.13).
#[test]
fn apply_groups_except_is_a_known_hierarchy() {
    assert!(netconf::policy::is_known_top_level("apply-groups-except"));
}

/// **`wildcard delete <tree> *` is held to the floor** (0.5.13), as `delete <tree>` is.
#[test]
fn a_wildcard_delete_of_a_whole_tree_meets_the_floor() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::Protocols, Access::Rwd);
    let changes = parse_set_payload("wildcard delete protocols *").unwrap();
    assert!(
        p.check(&changes)
            .unwrap_err()
            .reason
            .contains("absolute floor")
    );
}

/// **`rename` deletes its source and writes its target; `copy` writes its target**
/// (0.5.13). The words after `to` replace as many at the end of the source.
#[test]
fn rename_and_copy_have_a_filter_of_their_own() {
    let rename = parse_set_payload("rename interfaces ge-0/0/0 unit 10 to unit 20").unwrap();
    assert_eq!(
        rename,
        vec![
            change(Op::Delete, "interfaces ge-0/0/0 unit 10"),
            change(Op::Set, "interfaces ge-0/0/0 unit 20"),
        ]
    );
    let copy = parse_set_payload("copy interfaces ge-0/0/0 unit 10 to unit 20").unwrap();
    assert_eq!(copy, vec![change(Op::Set, "interfaces ge-0/0/0 unit 20")]);
    // Writing units is not deleting them: a copy passes, a rename does not.
    let rw = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    assert!(rw.check(&copy).is_ok());
    assert!(rw.check(&rename).is_err());
    assert!(parse_set_payload("rename interfaces ge-0/0/0 unit 10").is_err());
}

/// **`show ephemeral-configuration` is a configuration read** (0.5.13), judged as
/// `show configuration` is.
#[test]
fn show_ephemeral_configuration_is_a_configuration_read() {
    let p = ConfigPolicy::with_default_floor();
    assert!(p.check_command("show ephemeral-configuration").is_err());
    assert!(
        p.check_command("show ephemeral-configuration instance i1 system")
            .is_err()
    );
    assert!(
        p.check_command("show ephemeral-configuration instance i1 interfaces")
            .is_ok()
    );
}

/// **A logical system is a configuration of its own** (0.5.13): it is not deleted,
/// and what is under it is judged as at the top level — `tenants` likewise.
#[test]
fn a_logical_system_is_judged_as_the_top_level() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd);
    assert!(
        p.check(&[change(Op::Delete, "logical-systems ls1")])
            .is_err()
    );
    assert!(p.check(&[change(Op::Delete, "tenants t1 system")]).is_err());
    assert!(
        p.check(&[change(
            Op::Set,
            "logical-systems ls1 interfaces ge-0/0/0 unit 0 family inet"
        )])
        .is_ok()
    );
    assert!(
        p.check_command("show configuration logical-systems ls1 system")
            .is_err()
    );
    assert!(
        p.check_command("show configuration logical-systems ls1")
            .is_err()
    );
    assert!(
        p.check_command("show configuration logical-systems ls1 interfaces")
            .is_ok()
    );
}

/// **The floor holds inside a logical system and a tenant**, under a rule that would
/// let the tree be deleted there.
#[test]
fn the_floor_holds_inside_a_logical_system_and_a_tenant() {
    let p = ConfigPolicy::with_default_floor().allow("*", Match::Node, &[Op::Delete]);
    assert_eq!(
        p.check_set_payload("delete logical-systems LS1 protocols")
            .unwrap_err(),
        "absolute floor: cannot delete the top-level tree «protocols» of «logical-systems LS1»"
    );
    assert_eq!(
        p.check_set_payload("delete tenants t1 system").unwrap_err(),
        "absolute floor: cannot delete the top-level tree «system» of «tenants t1»"
    );
}

/// The ordinary policy with a rule that allows changes under every logical system.
fn under_logical_systems() -> ConfigPolicy {
    ConfigPolicy::with_default_floor().allow(
        "logical-systems *",
        Match::Subtree,
        &[Op::Set, Op::Delete],
    )
}

/// **The floor holds in a tenant inside a logical system** (0.8.0) as it does one
/// level down, under a rule that would let the tree be deleted there.
#[test]
fn the_floor_holds_in_a_tenant_inside_a_logical_system() {
    let p = under_logical_systems();
    for (payload, refusal) in [
        (
            "delete logical-systems LS1 system",
            "absolute floor: cannot delete the top-level tree «system» of «logical-systems LS1»",
        ),
        (
            "delete tenants T1 system",
            "absolute floor: cannot delete the top-level tree «system» of «tenants T1»",
        ),
        (
            "delete logical-systems LS1 tenants T1 system",
            "absolute floor: cannot delete the top-level tree «system» of «logical-systems LS1 \
             tenants T1»",
        ),
    ] {
        assert_eq!(p.check_set_payload(payload).expect_err(payload), refusal);
    }
}

/// **A tenant inside a logical system cannot be deleted** (0.8.0), nor emptied with
/// `*`, as a tenant at the top level cannot, under a rule that would let it be
/// deleted there; what stands under it is still decided by the rules.
#[test]
fn a_tenant_inside_a_logical_system_cannot_be_deleted() {
    let p = under_logical_systems();
    for payload in [
        "delete logical-systems LS1 tenants T1",
        "delete logical-systems LS1 tenants T1 *",
    ] {
        assert_eq!(
            p.check_set_payload(payload).expect_err(payload),
            "absolute floor: cannot delete the top-level tree «tenants T1» of «logical-systems LS1»"
        );
    }
    p.check_set_payload("delete logical-systems LS1 tenants T1 event-options")
        .expect("a rule allows it, and the floor does not protect the tree");
}

/// **Tenants inside a logical system cannot be deleted, one or all of them at once,
/// whatever the list holds** (0.8.0), as at the top level: under a caller's own list
/// that holds neither `tenants` nor `logical-systems`.
#[test]
fn tenants_inside_a_logical_system_cannot_be_deleted_whatever_the_list_holds() {
    let p = ConfigPolicy::new(&["system"]).allow(
        "logical-systems *",
        Match::Subtree,
        &[Op::Set, Op::Delete],
    );
    for (payload, tree) in [
        ("delete logical-systems LS1 tenants", "tenants"),
        ("delete logical-systems LS1 tenants *", "tenants *"),
        ("delete logical-systems LS1 tenants T1", "tenants T1"),
    ] {
        assert_eq!(
            p.check_set_payload(payload).expect_err(payload),
            format!(
                "absolute floor: cannot delete the top-level tree «{tree}» of «logical-systems LS1»"
            ),
            "{payload}"
        );
    }
}

/// **The floor holds three nested systems down** (0.8.0).
#[test]
fn the_floor_holds_three_nested_systems_down() {
    assert_eq!(
        under_logical_systems()
            .check_set_payload(
                "delete logical-systems LS1 tenants T1 logical-systems LS2 interfaces"
            )
            .unwrap_err(),
        "absolute floor: cannot delete the top-level tree «interfaces» of «logical-systems LS1 \
         tenants T1 logical-systems LS2»"
    );
}

/// **A tree the floor does not protect is left to the rules two nested systems down**
/// (0.8.0), as it is at the top level.
#[test]
fn an_unprotected_tree_two_nested_systems_down_is_left_to_the_rules() {
    let payload = "delete logical-systems LS1 tenants T1 event-options";
    under_logical_systems()
        .check_set_payload(payload)
        .expect("a rule allows it, and the floor does not protect the tree");
    assert_eq!(
        ConfigPolicy::with_default_floor()
            .check_set_payload(payload)
            .unwrap_err(),
        "default-deny: no rule allows this (op, path)"
    );
}

/// The floor's refusal of a word taken as a prefix: what the floor says, then
/// `«<word>» is taken as a prefix of «<tree>»`, for each such word.
fn prefix_refusal(floor: &str, taken: &str) -> String {
    format!(
        "absolute floor: cannot delete the top-level tree {floor} — {taken}, since the device \
         may read the shorter word as the tree"
    )
}

/// **The floor takes a prefix of a protected tree's name as the tree** (0.8.0), at
/// the top level, for `logical-systems` and `tenants`, and for the tree under a
/// logical system or tenant: the device may read the shorter word as the tree. A
/// word that is itself a known top-level tree's name is no prefix, and the rules
/// that allow compare as written.
#[test]
fn the_floor_takes_a_prefix_of_a_protected_tree_as_the_tree() {
    let node = ConfigPolicy::with_default_floor().allow("*", Match::Node, &[Op::Delete]);
    let subtree =
        ConfigPolicy::with_default_floor().allow("*", Match::Subtree, &[Op::Set, Op::Delete]);
    for (policy, payload, refusal) in [
        (
            &node,
            "delete sys",
            prefix_refusal("«sys»", "«sys» is taken as a prefix of «system»"),
        ),
        // A prefix of several protected names: the first in the list's order.
        (
            &node,
            "delete s",
            prefix_refusal("«s»", "«s» is taken as a prefix of «system»"),
        ),
        (
            &subtree,
            "delete logical-sys LS1",
            prefix_refusal(
                "«logical-sys LS1»",
                "«logical-sys» is taken as a prefix of «logical-systems»",
            ),
        ),
        (
            &subtree,
            "delete logical-systems LS1 prot",
            prefix_refusal(
                "«prot» of «logical-systems LS1»",
                "«prot» is taken as a prefix of «protocols»",
            ),
        ),
        (
            &subtree,
            "delete logical-sys LS1 prot",
            prefix_refusal(
                "«prot» of «logical-sys LS1»",
                "«logical-sys» is taken as a prefix of «logical-systems», and «prot» as a \
                 prefix of «protocols»",
            ),
        ),
    ] {
        let e = policy.check_set_payload(payload).expect_err(payload);
        assert_eq!(e, refusal, "{payload}");
    }
    node.check_set_payload("delete routing")
        .expect("a known tree's own name is no prefix of `routing-options`: the rules judge it");
    node.check_set_payload("delete event-options")
        .expect("a full unprotected name, under a rule that allows it");
}

/// **`wildcard delete` and `replace` take a pattern, and are refused outside
/// `all_free(Rwd)`** (0.7.0): the filter cannot read what a pattern matches, so
/// what is deleted is named, path by path.
#[test]
fn a_verb_that_takes_a_pattern_needs_all_free_rwd() {
    // Every unit may be deleted by name. A pattern over them may not.
    let units = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd);
    assert!(
        units
            .check_set_payload("delete interfaces ge-0/0/0 unit 5")
            .is_ok()
    );
    let e = units
        .check_set_payload("wildcard delete interfaces ge-0/0/0 unit .*")
        .unwrap_err();
    assert!(e.contains("wildcard delete"), "{e}");
    // The pattern that went past the floor: every interface, under a grant for one.
    let broad =
        ConfigPolicy::with_default_floor().allow("interfaces *", Match::Node, &[Op::Delete]);
    assert!(
        broad
            .check_set_payload("delete interfaces ge-0/0/0")
            .is_ok()
    );
    assert!(
        broad
            .check_set_payload("wildcard delete interfaces .*")
            .is_err()
    );
    // `replace` is in the remove class, and refused under rules that let all be set
    // and deleted.
    assert_eq!(netconf::policy::verb_class("replace"), Some(Op::Delete));
    let all = ConfigPolicy::new(&[]).allow("*", Match::Subtree, &[Op::Set, Op::Delete]);
    let replace = "replace pattern ge-0/0/0 with ge-0/0/1";
    let e = all.check_set_payload(replace).unwrap_err();
    assert!(e.contains("replace"), "{e}");
    for line in [replace, "wildcard delete interfaces .*"] {
        assert!(
            ConfigPolicy::all_free(Access::Rw)
                .check_set_payload(line)
                .is_err(),
            "{line}"
        );
        assert!(
            ConfigPolicy::all_free(Access::Rwd)
                .check_set_payload(line)
                .is_ok(),
            "{line}"
        );
    }
}

/// **A `#` inside a word refuses the payload** (0.7.0). The line used to be cut
/// there, and the device got another value than the one written.
#[test]
fn a_hash_inside_a_word_refuses_the_payload() {
    assert!(matches!(
        parse_set_payload("set interfaces ge-0/0/0 description Uplink#2"),
        Err(ParseError::Hash(_))
    ));
    let quoted = parse_set_payload("set interfaces ge-0/0/0 description \"Uplink#2\"").unwrap();
    assert_eq!(quoted[0].path.last().map(String::as_str), Some("Uplink#2"));
}

/// **A `rename` or a `copy` writes everything under its target** (0.7.0), so a
/// rule for the target node alone does not permit one: a `Subtree` rule for `Set`
/// has to cover what is under it.
#[test]
fn a_rename_or_copy_needs_a_rule_for_everything_under_its_target() {
    let node_only = ConfigPolicy::with_default_floor()
        .allow("interfaces * unit *", Match::Node, &[Op::Set, Op::Delete])
        .allow(
            "interfaces * unit * description",
            Match::Subtree,
            &[Op::Set],
        );
    assert!(
        node_only
            .check_set_payload("set interfaces ge-0/0/0 unit 20 family inet address 10.0.0.1/24")
            .is_err()
    );
    for verb in ["copy", "rename"] {
        let e = node_only
            .check_set_payload(&format!("{verb} interfaces ge-0/0/0 unit 10 to unit 20"))
            .unwrap_err();
        assert!(e.contains("everything under its target"), "{verb}: {e}");
    }
    // The scope that grants units grants what is under them.
    let units = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rwd);
    for verb in ["copy", "rename"] {
        assert!(
            units
                .check_set_payload(&format!("{verb} interfaces ge-0/0/0 unit 10 to unit 20"))
                .is_ok(),
            "{verb}"
        );
    }
}

/// **The target of a `rename` or a `copy` is a name on the source's own level,
/// after one `to`** (0.7.0).
#[test]
fn a_rename_or_copy_target_is_a_sibling_after_one_to() {
    for line in [
        // Another tree: as many words as the source, or more, were the whole path.
        "copy interfaces ge-0/0/0 unit 10 to interfaces ge-0/0/1 unit 10",
        "copy interfaces ge-0/0/0 unit 10 to system login user admin class super-user",
        // Another keyword on the same level.
        "copy interfaces ge-0/0/0 unit 10 to family 20",
        // Two `to`.
        "rename interfaces ge-0/0/0 unit 10 to unit 20 to unit 30",
    ] {
        assert!(
            matches!(parse_set_payload(line), Err(ParseError::Target(_))),
            "{line}"
        );
    }
    // A quoted `"to"` is a name, so this line has no `to` at all.
    assert!(matches!(
        parse_set_payload("rename interfaces ge-0/0/0 unit 10 \"to\" unit 20"),
        Err(ParseError::EmptyPath(_))
    ));
}

/// **`check_set_payload` answers as the session does** (0.7.0): the payload parsed,
/// then every line judged.
#[test]
fn check_set_payload_parses_and_judges() {
    let p = ConfigPolicy::with_default_floor().grant(Scope::LogicalUnits, Access::Rw);
    assert!(
        p.check_set_payload("set interfaces ge-0/0/0 unit 5 description x")
            .is_ok()
    );
    let e = p.check_set_payload("set system host-name r1").unwrap_err();
    assert!(e.contains("default-deny"), "{e}");
    let e = p.check_set_payload("edit interfaces").unwrap_err();
    assert!(e.contains("could not parse payload"), "{e}");
}

/// **`all_free(Rwd)` is the access, not the format** (0.7.0). It lifts what a command
/// may do; how a command is written is checked under every policy. The check used
/// to return before reading the command, and a line break in it is a second
/// command to the device.
#[test]
fn all_free_is_the_access_not_the_format() {
    let free = ConfigPolicy::all_free(Access::Rwd);

    // What a command may do is lifted: any command, any pipe, as written.
    for cmd in [
        "request system reboot",
        "show interfaces | save /var/tmp/x",
        "SHOW version",
        "show \"configuration\" system",
        "show interfaces\tterse | match \"ge|xe\"",
    ] {
        free.check_command(cmd)
            .unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    }

    // How it is written is not.
    for (cmd, why) in [
        (
            "show version\nrequest system reboot",
            "a control character, U+000A",
        ),
        (
            "show version\rrequest system reboot",
            "a control character, U+000D",
        ),
        ("show version\u{7}", "a control character, U+0007"),
        (
            "show version\u{2028}request system reboot",
            "outside printable ASCII, U+2028",
        ),
        (
            "show interfaces | match ø",
            "outside printable ASCII, U+00F8",
        ),
        ("show log messages | match \"abc", "unbalanced quote"),
        ("show version |", "an empty pipe"),
        ("show version | | count", "an empty pipe"),
        ("", "empty operational command"),
        ("   ", "empty operational command"),
    ] {
        let e = free
            .check_command(cmd)
            .expect_err(&format!("{cmd:?} was let through"));
        assert!(e.contains(why), "{cmd:?}: {e}");
    }

    // The same refusals, in the same words, under a policy that grants less.
    let floored = ConfigPolicy::with_default_floor();
    for cmd in ["show version\nrequest system reboot", "show version |", ""] {
        assert_eq!(
            floored.check_command(cmd).unwrap_err(),
            free.check_command(cmd).unwrap_err(),
            "{cmd:?}"
        );
    }
}

/// **`ConfigPolicy::new` takes a floor of the caller's own, on purpose.** The list
/// given is the whole floor, so an empty one is no floor: a rule can then permit
/// what `with_default_floor` never does. Everything else the filter does holds.
#[test]
fn new_takes_a_floor_of_the_callers_own_and_the_rest_of_the_filter_holds() {
    let wide = |p: ConfigPolicy| p.allow("system", Match::Node, &[Op::Delete]);

    // The floor: netconf's own refuses, the caller's own decides.
    assert!(
        wide(ConfigPolicy::with_default_floor())
            .check_set_payload("delete system")
            .is_err()
    );
    wide(ConfigPolicy::new(&[]))
        .check_set_payload("delete system")
        .expect("no floor, and a rule that permits it");
    assert!(
        wide(ConfigPolicy::new(&["system"]))
            .check_set_payload("delete system")
            .is_err()
    );

    // The rest of the filter, with no floor at all.
    let bare = ConfigPolicy::new(&[]);
    // Nothing is permitted without a rule.
    assert!(bare.check_set_payload("delete system").is_err());
    assert!(bare.check_set_payload("set system host-name x").is_err());
    // A payload is read as strictly.
    assert!(
        wide(ConfigPolicy::new(&[]))
            .check_set_payload("frobnicate system")
            .is_err()
    );
    // The sensitive trees need their read grants.
    assert!(bare.check_command("show configuration system").is_err());
    // Commands are gated.
    assert!(bare.check_command("request system reboot").is_err());
    bare.check_command("show version").unwrap();
    // The device's secrets are redacted.
    assert!(!bare.secrets_allowed());
}

/// **All logical systems or all tenants at once cannot be deleted under any floor**
/// (0.8.0), as one whole logical system cannot: the one-word path is refused under
/// `ConfigPolicy::new(&[])` too, with a rule that allows it.
#[test]
fn all_logical_systems_or_all_tenants_cannot_be_deleted_under_an_empty_floor() {
    let p = ConfigPolicy::new(&[]).allow("*", Match::Node, &[Op::Delete]);
    for (payload, tree) in [
        ("delete logical-systems", "logical-systems"),
        ("delete tenants", "tenants"),
        ("deactivate logical-systems", "logical-systems"),
    ] {
        let e = p.check_set_payload(payload).expect_err(payload);
        assert_eq!(
            e,
            format!("absolute floor: cannot delete the top-level tree «{tree}»"),
            "{payload}"
        );
    }
    p.check_set_payload("delete interfaces")
        .expect("an ordinary tree, under an empty floor and a rule that allows it");
}

/// **`all_free(Ro)` runs no command beyond `show`, whatever is granted** (0.7.0),
/// as `read_only` does. It says it allows no change, and let a granted `request`
/// through all the same. `all_free(Rw)` is as it was: a command beyond `show`
/// needs its grant.
#[test]
fn all_free_ro_runs_no_command_beyond_show_whatever_is_granted() {
    let grant = "request system reboot";
    for policy in [
        ConfigPolicy::all_free(Access::Ro).allow_command(grant),
        ConfigPolicy::read_only().allow_command(grant),
    ] {
        let e = policy.check_command(grant).unwrap_err();
        assert!(e.contains("is refused whatever is granted"), "{e}");
        policy.check_command("show version").unwrap();
    }
    let rw = ConfigPolicy::all_free(Access::Rw);
    assert!(rw.check_command(grant).is_err());
    rw.allow_command(grant).check_command(grant).unwrap();
}

/// **A command grant is a prefix of whole words**: a grant for one address is not
/// a grant for a longer address that begins with it.
#[test]
fn a_command_grant_is_a_prefix_of_whole_words() {
    let e = ConfigPolicy::with_default_floor()
        .allow_command("clear bgp neighbor 192.0.2.1")
        .check_command("clear bgp neighbor 192.0.2.10")
        .unwrap_err();
    assert!(e.contains("outside the rule set"), "{e}");
    ConfigPolicy::with_default_floor()
        .allow_command("clear bgp neighbor")
        .check_command("clear bgp neighbor 192.0.2.1")
        .expect("a grant covers the words after it");
}

/// The floor reads a prefix of a protected tree as that tree, but never a word that is
/// itself a known top-level tree. So a known name that is a strict prefix of a protected
/// one is a tree the floor does not see by its short form: today there is one, `routing`.
#[test]
fn routing_is_the_only_known_tree_that_is_a_prefix_of_a_protected_one() {
    use netconf::policy::KNOWN_TOP_LEVEL_HIERARCHIES;
    let short: Vec<&str> = KNOWN_TOP_LEVEL_HIERARCHIES
        .iter()
        .copied()
        .filter(|known| {
            DEFAULT_PROTECTED_ROOTS
                .iter()
                .any(|tree| tree.len() > known.len() && tree.starts_with(known))
        })
        .collect();
    assert_eq!(short, ["routing"]);
}
