// SPDX-License-Identifier: MIT OR Apache-2.0
//! The read filter (`redact_secrets`): what is redacted, what must be left
//! alone, and that the drift protection is untouched by it.

use netconf::redact::{REDACTED, Redactor, contains_secrets, redact_secrets};
use std::time::{Duration, Instant};

fn r(s: &str) -> String {
    redact_secrets(s)
}

/// Helper: the secret is gone, but the statement itself remains.
fn assert_redacted(input: &str, secret: &str, keep: &str) {
    let out = r(input);
    assert!(
        !out.contains(secret),
        "the secret «{secret}» leaked:\n  in:  {input}\n  out: {out}"
    );
    assert!(
        out.contains(keep),
        "the structure «{keep}» disappeared:\n  in:  {input}\n  out: {out}"
    );
    assert!(out.contains(REDACTED), "no marker: {out}");
}

// ---------------------------------------------------------------------------
// (a) Known secret shapes
// ---------------------------------------------------------------------------

#[test]
fn junos_hash_literals_are_redacted_regardless_of_path() {
    // $9$ (obfuscated), $8$ (master password/AES), $1$/$5$/$6$ (crypt),
    // $0$ (cleartext marker)
    for tag in ["0", "1", "5", "6", "8", "9", "2a"] {
        let line = format!(
            "set system login user drift authentication encrypted-password \"${tag}$secret1234\""
        );
        let out = r(&line);
        assert!(!out.contains("secret1234"), "${tag}$ leaked: {out}");
        assert!(out.contains("encrypted-password"), "{out}");
    }
}

#[test]
fn hash_tag_is_kept_so_the_operator_sees_the_form() {
    let out = r("neighbor 10.0.0.1 authentication-key \"$9$abc123XYZ\";");
    assert_eq!(
        out,
        format!("neighbor 10.0.0.1 authentication-key {REDACTED};"),
        "{out}"
    );
    // And a $9$ that does NOT follow a known statement is caught by the heuristic:
    let out2 = r("unknown-field $9$abc123XYZ");
    assert_eq!(out2, format!("unknown-field $9${REDACTED}"), "{out2}");
}

#[test]
fn encrypted_password_with_secret_data_annotation() {
    // md5-crypt of the word "example" — a dummy, not a credential from anywhere.
    assert_redacted(
        "    encrypted-password \"$1$nEtC0nf1$zi4gP2zRBmSmeZmGSotIT0\"; ## SECRET-DATA",
        "nEtC0nf1",
        "encrypted-password",
    );
    // The annotation and the semicolon are structure, and must survive.
    let out = r("    encrypted-password \"$1$nEtC0nf1$zi4gP2z\"; ## SECRET-DATA");
    assert_eq!(
        out,
        format!("    encrypted-password {REDACTED}; ## SECRET-DATA"),
        "{out}"
    );
}

#[test]
fn radius_and_tacacs_secret() {
    assert_redacted(
        "set system radius-server 10.1.1.1 secret \"$9$aH1j8gqQ1gjyj\"",
        "aH1j8gqQ1gjyj",
        "radius-server 10.1.1.1 secret",
    );
    assert_redacted(
        "set system tacplus-server 10.1.1.2 secret cleartext-secret",
        "cleartext-secret",
        "tacplus-server 10.1.1.2 secret",
    );
}

#[test]
fn snmp_v3_keys_are_always_redacted() {
    // v3 auth/priv keys are real secrets: they are redacted in every mode.
    assert_redacted(
        "set snmp v3 usm local-engine user u1 authentication-sha authentication-key \"$9$xyzq\"",
        "xyzq",
        "authentication-key",
    );
    assert_redacted(
        "set snmp v3 usm local-engine user u1 privacy-aes128 privacy-key \"$9$abcd\"",
        "abcd",
        "privacy-key",
    );
}

#[test]
fn ipsec_ike_pre_shared_key() {
    assert_redacted(
        "set security ike policy IKE-POL pre-shared-key ascii-text \"very-secret\"",
        "very-secret",
        "pre-shared-key",
    );
    assert_redacted(
        "set security ipsec vpn V manual authentication key ascii-text abc123",
        "abc123",
        "authentication key",
    );
}

#[test]
fn routing_protocol_authentication() {
    assert_redacted(
        "set protocols bgp group EBGP authentication-key \"$9$bgpKEY123\"",
        "bgpKEY123",
        "authentication-key",
    );
    assert_redacted(
        "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication md5 1 key \"$9$ospfKEY\"",
        "ospfKEY",
        "md5 1 key",
    );
    assert_redacted(
        "set protocols isis interface ge-0/0/1.0 hello-authentication-key \"$9$isisKEY\"",
        "isisKEY",
        "hello-authentication-key",
    );
    assert_redacted(
        "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication simple-password cleartextpw",
        "cleartextpw",
        "simple-password",
    );
}

#[test]
fn ssh_keys_in_config() {
    assert_redacted(
        "set system login user drift authentication ssh-ed25519 \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcdef drift@example\"",
        "AAAAC3NzaC1lZDI1NTE5AAAAIabcdef",
        "ssh-ed25519",
    );
    // The blob heuristic catches key material even without a known statement name.
    let out = r("some-unknown-statement AAAAB3NzaC1yc2EAAAADAQABAAABgQDxyz== user@host");
    assert!(!out.contains("AAAAB3NzaC1yc2E"), "{out}");
    assert!(out.contains("user@host"), "{out}");
}

#[test]
fn pem_block_across_multiple_lines() {
    let cfg = "\
security {
    certificates local mycert {
        \"-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0secretKey1
MIIEpAIBAAKCAQEA0secretKey2
-----END RSA PRIVATE KEY-----\";
    }
}";
    let out = r(cfg);
    assert!(!out.contains("secretKey1"), "{out}");
    assert!(!out.contains("secretKey2"), "{out}");
    assert!(out.contains("-----BEGIN RSA PRIVATE KEY-----"), "{out}");
    assert!(out.contains("-----END RSA PRIVATE KEY-----"), "{out}");
    assert!(out.contains("certificates local mycert"), "{out}");
}

#[test]
fn xml_leaves_from_get_configuration() {
    let xml = "<configuration><system><login><user><name>drift</name>\
<authentication><encrypted-password>$9$secretXYZ</encrypted-password></authentication>\
</user></login></system></configuration>";
    let out = r(xml);
    assert!(!out.contains("secretXYZ"), "{out}");
    assert!(out.contains("<encrypted-password>"), "{out}");
    assert!(out.contains("<name>drift</name>"), "{out}");
}

#[test]
fn secret_data_marker_is_a_safety_net_for_unknown_statements() {
    // A statement we do not know, but which Junos itself has marked as secret.
    // The name must carry NO segment from SECRET_SEGMENTS, or the ordinary
    // statement rule redacts it and the marker is never what did the work. The
    // previous fixture was named `...-secret-...`, so this test passed with the
    // `## SECRET-DATA` marker deleted — it proved nothing about the safety net.
    let out = r("    an-unknown-field cleartextvalue; ## SECRET-DATA");
    assert!(!out.contains("cleartextvalue"), "{out}");
    assert!(out.contains("an-unknown-field"), "{out}");
    assert!(out.contains("SECRET-DATA"), "{out}");
}

/// Regression: a secret VALUE can itself look like a statement name. The value
/// must still be redacted, not read as the statement and left standing.
#[test]
fn value_resembling_a_statement_name_is_still_redacted() {
    for (line, secret) in [
        (
            "set system tacplus-server 10.1.1.2 secret min-secret",
            "min-secret",
        ),
        (
            "set system radius-server 10.1.1.3 secret super-secret",
            "super-secret",
        ),
        (
            "set system login user u authentication plain-text-password-value secret-password",
            "secret-password",
        ),
    ] {
        assert!(
            !r(line).contains(secret),
            "the value «{secret}» leaked: {}",
            r(line)
        );
    }
}

#[test]
fn contains_secrets_flags_correctly() {
    assert!(contains_secrets(
        "set system radius-server 1.1.1.1 secret abc"
    ));
    assert!(!contains_secrets(
        "set interfaces ge-0/0/1 unit 123 encapsulation vlan-ccc"
    ));
}

// ---------------------------------------------------------------------------
// (b) Ordinary configuration must NOT be damaged
// ---------------------------------------------------------------------------

/// A realistic l2circuit configuration must come through unharmed.
const L2CIRCUIT: &str = "\
set interfaces ge-0/0/1 unit 123 description \"10G - Customer - Acme Ltd - CIR-13080123 12345 67890 - backup circuit\"
set interfaces ge-0/0/1 unit 123 encapsulation vlan-ccc
set interfaces ge-0/0/1 unit 123 vlan-id 123
set interfaces ge-0/0/1 unit 123 family ccc
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 virtual-circuit-id 13080123
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 description \"10G - Customer - Acme Ltd - CIR-13080123 12345 67890 - backup circuit\"
set protocols l2circuit neighbor 10.255.0.2 interface ge-0/0/1.123 ignore-mtu";

#[test]
fn l2circuit_config_passes_through_unharmed() {
    assert_eq!(r(L2CIRCUIT), L2CIRCUIT);
    assert!(!contains_secrets(L2CIRCUIT));
}

#[test]
fn compare_diff_for_l2circuit_passes_through_unharmed() {
    let diff = "\
[edit interfaces ge-0/0/1]
+   unit 123 {
+       description \"10G - Customer - Acme Ltd - CIR-13080123\";
+       encapsulation vlan-ccc;
+       vlan-id 123;
+       family ccc;
+   }
[edit protocols l2circuit]
+   neighbor 10.255.0.2 {
+       interface ge-0/0/1.123 {
+           virtual-circuit-id 13080123;
+           ignore-mtu;
+       }
+   }";
    assert_eq!(r(diff), diff);
}

/// A free-text keyword used as a NAME does not stop redaction. `description`,
/// `annotate` and `comment` used to end the scan wherever they appeared, so a secret
/// statement after a user or a policy with one of those names went out in cleartext.
#[test]
fn a_free_text_keyword_as_a_name_does_not_stop_redaction() {
    assert_redacted(
        "set system login user comment authentication plain-text-password-value \"hunter2\"",
        "hunter2",
        "plain-text-password-value",
    );
    assert_redacted(
        "set security ike policy description pre-shared-key ascii-text \"hunter2\"",
        "hunter2",
        "pre-shared-key",
    );
}

#[test]
fn description_is_free_text_and_left_alone() {
    // Words like «secret» or «password» inside a description are not statements.
    for line in [
        "set interfaces ge-0/0/1 unit 5 description \"customer secret project password key\"",
        "set interfaces ge-0/0/1 description \"NNI to Acme - community 42\"",
    ] {
        assert_eq!(r(line), line, "the description was damaged");
    }
}

#[test]
fn ordinary_non_secret_statements_are_left_alone() {
    for line in [
        "set forwarding-options hash-key family inet layer-3",
        "set protocols bgp group EBGP authentication-key-chain KC-1",
        "set security authentication-key-chains key-chain KC-1 tolerance 60",
        "set chassis aggregated-devices ethernet device-count 8",
        "set routing-options router-id 10.255.0.1",
        "set class-of-service interfaces ge-0/0/1 unit 123 classifiers ieee-802.1 default",
        "delete interfaces ge-0/0/1 unit 123",
    ] {
        assert_eq!(r(line), line, "a harmless line was edited");
    }
}

#[test]
fn delete_without_value_keeps_readability() {
    let line = "delete system login user drift authentication encrypted-password";
    assert_eq!(r(line), line);
}

#[test]
fn junos_variables_in_dynamic_profiles_are_left_alone() {
    let line = "set dynamic-profiles P interfaces \"$junos-interface-ifd-name\" unit \"$junos-underlying-interface-unit\"";
    assert_eq!(r(line), line);
}

#[test]
fn bgp_community_name_is_not_secret() {
    let line = "set policy-options community NO-EXPORT-NF members 65000:100";
    assert_eq!(r(line), line);
}

#[test]
fn snmp_community_stays_readable_and_a_secret_still_goes() {
    let line = "set snmp community private authorization read-only";
    // The community is not a secret, and is left readable.
    assert_eq!(r(line), line);
    // A real secret never walks out because the community is left readable.
    // The value must not be a word that also appears as a statement name, or the
    // assertion would match the name that legitimately survives.
    assert!(!r("set system radius-server 1.1.1.1 secret \"$9$hunter2\"").contains("hunter2"));
}

// ---------------------------------------------------------------------------
// Communities, SNMP and BGP, are not secrets, and no rule redacts one as a secret.
// ---------------------------------------------------------------------------

/// Each of `inputs` goes out as it came in.
fn unchanged(inputs: &[&str]) {
    for input in inputs {
        assert_eq!(r(input), *input, "the input was changed");
    }
}

#[test]
fn an_snmp_community_is_left_as_it_is() {
    unchanged(&[
        "set snmp community example-ro authorization read-only",
        "snmp { community example-ro { authorization read-only; } }",
        "snmp {\n    community example-ro {\n        authorization read-only;\n    }\n}",
        "<snmp><community><name>example-ro</name><authorization>read-only</authorization></community></snmp>",
        "<snmp>\n<community>\n<name>example-ro</name>\n<authorization>read-only</authorization>\n</community>\n</snmp>",
    ]);
}

/// A cleartext SNMPv3 `community-name` is left as it is; one the device writes as
/// `$9$…` is redacted, as every such value is.
#[test]
fn an_snmpv3_community_name_is_left_unless_it_is_obfuscated() {
    unchanged(&[
        "set snmp v3 snmp-community example-index community-name example-ro security-name example-sec",
        "<snmp><v3><snmp-community><name>example-index</name><community-name>example-ro</community-name><security-name>example-sec</security-name></snmp-community></v3></snmp>",
    ]);
    let out = r(
        "set snmp v3 snmp-community example-index community-name \"$9$abc123XYZ\" security-name example-sec",
    );
    assert!(!out.contains("abc123XYZ"), "{out:?}");
    assert!(out.contains(REDACTED), "{out:?}");
    assert!(out.contains("community-name"), "{out:?}");
}

#[test]
fn a_bgp_community_under_policy_options_is_left_as_it_is() {
    unchanged(&[
        "set policy-options community EXAMPLE-NO-EXPORT members [ 65000:100 65000:200 ]",
        "policy-options { community EXAMPLE-NO-EXPORT members [ 65000:100 65000:200 ]; }",
        "policy-options {\n    community EXAMPLE-NO-EXPORT members [ 65000:100 65000:200 ];\n}",
        "<policy-options>\n<community>\n<name>EXAMPLE-NO-EXPORT</name>\n<members>65000:100</members>\n<members>65000:200</members>\n</community>\n</policy-options>",
    ]);
}

/// A BGP community opened on the line that opens `policy-options`, and an SNMP
/// community opened on a line that begins inside `policy-options`, go out as they
/// came in.
#[test]
fn a_community_where_policy_options_opens_or_closes_on_the_line_is_left_as_it_is() {
    unchanged(&[
        "<policy-options><community><name>EXAMPLE-NO-EXPORT</name><members>65000:100</members></community></policy-options>",
        "<configuration><policy-options>\n</policy-options><snmp><community><name>example-ro</name><authorization>read-only</authorization></community></snmp>",
    ]);
}

/// The SNMPv3 keys and passwords beside a community are redacted, and the community
/// stays as it was.
#[test]
fn snmpv3_secrets_beside_a_community_are_redacted() {
    for (input, community) in [
        (
            "set snmp community example-ro authorization read-only\n\
set snmp v3 usm local-engine user u1 authentication-sha authentication-key \"V3a\"\n\
set snmp v3 usm local-engine user u1 authentication-sha authentication-password \"V3b\"\n\
set snmp v3 usm local-engine user u1 privacy-aes128 privacy-key \"V3c\"\n\
set snmp v3 usm local-engine user u1 privacy-aes128 privacy-password \"V3d\"",
            "set snmp community example-ro authorization read-only\n",
        ),
        (
            concat!(
                "snmp {\n",
                "    community example-ro {\n",
                "        authorization read-only;\n",
                "    }\n",
                "    v3 {\n",
                "        usm {\n",
                "            local-engine {\n",
                "                user u1 {\n",
                "                    authentication-sha {\n",
                "                        authentication-key \"V3a\";\n",
                "                        authentication-password \"V3b\";\n",
                "                    }\n",
                "                    privacy-aes128 {\n",
                "                        privacy-key \"V3c\";\n",
                "                        privacy-password \"V3d\";\n",
                "                    }\n",
                "                }\n",
                "            }\n",
                "        }\n",
                "    }\n",
                "}",
            ),
            "    community example-ro {\n        authorization read-only;\n    }\n",
        ),
        (
            "<snmp><community><name>example-ro</name><authorization>read-only</authorization></community>\
<v3><usm><local-engine><user><name>u1</name>\
<authentication-sha><authentication-key>V3a</authentication-key><authentication-password>V3b</authentication-password></authentication-sha>\
<privacy-aes128><privacy-key>V3c</privacy-key><privacy-password>V3d</privacy-password></privacy-aes128>\
</user></local-engine></usm></v3></snmp>",
            "<community><name>example-ro</name><authorization>read-only</authorization></community>",
        ),
    ] {
        let out = r(input);
        for secret in ["V3a", "V3b", "V3c", "V3d"] {
            assert!(
                !out.contains(secret),
                "«{secret}» survived:\n  in:  {input:?}\n  out: {out:?}"
            );
        }
        assert_eq!(out.matches(REDACTED).count(), 4, "{out:?}");
        assert!(
            out.contains(community),
            "the community changed:\n  in:  {input:?}\n  out: {out:?}"
        );
    }
}

/// `Redactor::default()` is the one redaction, the same as `redact_secrets`.
#[test]
fn the_default_redactor_redacts_as_redact_secrets_does() {
    let text = "set snmp community example-ro authorization read-only\n\
set system radius-server 192.0.2.1 secret \"Rs1\"";
    let out = Redactor::default().redact(text);
    assert_eq!(out, redact_secrets(text));
    assert!(!out.contains("Rs1"), "{out:?}");
    assert!(
        out.starts_with("set snmp community example-ro authorization read-only\n"),
        "{out:?}"
    );
}

/// The secret statements that count wherever they stand, used as a community's name.
const STATEMENT_NAMES: [&str; 4] = ["token", "secret", "passphrase", "cak"];

/// Community definitions under `policy-options`: set format, text on one line, a
/// block, and a compare diff.
fn community_definitions(name: &str) -> Vec<String> {
    vec![
        format!("set policy-options community {name} members 65000:100"),
        format!("set policy-options community {name} members [ 65000:100 65000:200 ]"),
        format!("set policy-options community {name} invert-match"),
        format!("set groups G policy-options community {name} members 65000:100"),
        format!("set logical-systems LS policy-options community {name} members 65000:100"),
        format!("policy-options {{ community {name} members 65000:100; }}"),
        format!("policy-options {{\n    community {name} members 65000:100;\n}}"),
        format!(
            "policy-options {{\n    community {name} {{ members [ 65000:100 65000:200 ]; }}\n}}"
        ),
        format!("[edit policy-options]\n+   community {name} members 65000:100;"),
    ]
}

/// The same definitions as a command's output gives them, with no `policy-options`
/// block or banner around them.
fn bare_community_definitions(name: &str) -> Vec<String> {
    vec![
        format!("community {name} members 65000:100;"),
        format!("community {name} members [ 65000:100 65000:200 ];"),
        format!("community {name} invert-match;"),
        format!("community {name} {{ members [ 65000:100 65000:200 ]; }}"),
        format!("community {name} {{\n    members [ 65000:100 65000:200 ];\n}}"),
        format!("+   community {name} members 65000:100;"),
    ]
}

/// A quoted community name, and a name joined to other text with `_`.
fn quoted_and_joined_community_names(name: &str) -> Vec<String> {
    vec![
        format!("set policy-options community \"{name}\" members 65000:100"),
        format!("community \"{name}\" members 65000:100;"),
        format!("set policy-options community cust_{name} members 65000:100"),
        format!("community cust_{name} members 65000:100;"),
        format!("set policy-options community {name}_x members 65000:100"),
        format!("community {name}_x members 65000:100;"),
    ]
}

/// References to a community from a policy: after `from`, in a list, and after
/// `community add`, `set`, `delete` and `=`.
fn community_references(name: &str) -> Vec<String> {
    vec![
        format!("set policy-options policy-statement P term T from community {name}"),
        format!("set policy-options policy-statement P term T from community [ {name} other ]"),
        format!("community [ {name} other ];"),
        format!("then {{ community add {name}; accept; }}"),
        format!("from {{ community {name}; protocol bgp; }}"),
        format!("set policy-options policy-statement P term T then community set {name}"),
        format!("then {{ community set {name}; accept; }}"),
        format!("then {{ community delete {name}; accept; }}"),
        format!("then {{ community = {name}; accept; }}"),
        format!("then {{ community add [ {name} other ]; accept; }}"),
    ]
}

/// An SNMP community, in set format and in text format.
fn snmp_communities(name: &str) -> Vec<String> {
    vec![
        format!("set snmp community {name} authorization read-only"),
        format!("snmp {{ community {name} {{ authorization read-only; }} }}"),
        format!("snmp {{\n    community {name} {{\n        authorization read-only;\n    }}\n}}"),
    ]
}

/// Each input `inputs` gives for each of the statement names goes out as it came in.
fn unchanged_for_each_name(inputs: fn(&str) -> Vec<String>) {
    for name in STATEMENT_NAMES {
        for input in inputs(name) {
            assert_eq!(r(&input), input, "the input was changed");
        }
    }
}

/// The word after `community` is a name, never a secret statement (0.7.0): a
/// community named after one is shown with what follows its name.
#[test]
fn a_community_named_after_a_secret_statement_is_left_as_it_is() {
    unchanged_for_each_name(community_definitions);
}

/// No `policy-options` around the line is needed, as in the output of
/// `show configuration policy-options`.
#[test]
fn a_community_without_policy_options_around_it_is_left_as_it_is() {
    unchanged_for_each_name(bare_community_definitions);
}

/// The whole token in the name's place is the name, quoted or joined with `_`.
#[test]
fn a_quoted_or_joined_community_name_is_left_as_it_is() {
    unchanged_for_each_name(quoted_and_joined_community_names);
}

/// A policy's reference to a community is a name too, and so is each name in a list.
#[test]
fn a_reference_to_a_community_named_after_a_secret_statement_is_left_as_it_is() {
    unchanged_for_each_name(community_references);
}

#[test]
fn an_snmp_community_named_after_a_secret_statement_is_left_as_it_is() {
    unchanged_for_each_name(snmp_communities);
}

/// A secret statement on the line of a community is redacted by its own name,
/// whether it stands after the community or before it.
#[test]
fn a_secret_on_the_line_of_a_community_is_still_redacted() {
    for name in STATEMENT_NAMES {
        let kept = format!(
            "policy-options {{ community {name} members 65000:100; }} system {{ radius-server 192.0.2.1 secret "
        );
        let out = r(&format!("{kept}\"Rs1\"; }}"));
        assert!(out.starts_with(&kept), "{out}");
        assert!(!out.contains("Rs1"), "{out}");
        assert!(out.contains(REDACTED), "{out}");
        assert_eq!(r(&out), out, "not idempotent");

        let out = r(&format!(
            "set system radius-server 192.0.2.1 secret community {name} members 65000:100"
        ));
        assert_eq!(
            out,
            format!("set system radius-server 192.0.2.1 secret {REDACTED}")
        );
        assert_eq!(r(&out), out, "not idempotent");
    }
}

/// Only the word in a community's name place is a name: a secret statement anywhere
/// else on the line is a hit. A word after which the statement neither ends nor goes
/// on as a community's does is no name place, and the line is redacted as before.
#[test]
fn only_the_word_in_a_community_name_place_is_a_name() {
    let line = "set policy-options community c1 members 65000:100";
    assert_eq!(r(line), line);
    let mut lines = vec![(
        "community c1 members 65000:100; secret \"Rs1\";".to_string(),
        "community c1 members 65000:100; secret ".to_string(),
    )];
    let mut as_before = Vec::new();
    for name in STATEMENT_NAMES {
        // After the definition's `;`, right after the name, and after the list the
        // name stands in.
        lines.push((
            format!("community {name} members 65000:100; secret \"Rs1\";"),
            format!("community {name} members 65000:100; secret "),
        ));
        as_before.push((
            format!("community {name} secret \"Rs1\";"),
            format!("community {name} {REDACTED};"),
        ));
        as_before.push((
            format!("community [ {name} other ] secret \"Rs1\";"),
            format!("community [ {name} {REDACTED};"),
        ));
    }
    for (line, kept) in lines {
        let out = r(&line);
        assert!(out.starts_with(&kept), "{line}: {out}");
        assert!(!out.contains("Rs1"), "{out}");
        assert!(out.contains(REDACTED), "{out}");
        assert_eq!(r(&out), out, "not idempotent");
    }
    for (line, expected) in as_before {
        let out = r(&line);
        assert_eq!(out, expected, "{line}");
        assert!(!out.contains("Rs1"), "{out}");
        assert_eq!(r(&out), out, "not idempotent");
    }
}

/// A name the user chose that is not a community's keeps its redaction: a
/// prefix-list named after a secret statement loses what follows it.
#[test]
fn a_name_that_is_not_a_community_keeps_its_redaction() {
    for name in STATEMENT_NAMES {
        let out = r(&format!(
            "set policy-options prefix-list {name} 192.0.2.0/24"
        ));
        assert_eq!(
            out,
            format!("set policy-options prefix-list {name} {REDACTED}")
        );
        assert_eq!(r(&out), out, "not idempotent");
    }
}

/// A second pass over each community input changes nothing, and none of them holds
/// a secret.
#[test]
fn a_community_named_after_a_secret_statement_holds_no_secret() {
    let groups: [fn(&str) -> Vec<String>; 5] = [
        community_definitions,
        bare_community_definitions,
        quoted_and_joined_community_names,
        community_references,
        snmp_communities,
    ];
    for inputs in groups {
        for name in STATEMENT_NAMES {
            for input in inputs(name) {
                let once = r(&input);
                assert_eq!(r(&once), once, "not idempotent: {input:?}");
                assert!(!contains_secrets(&input), "{input:?}");
            }
        }
    }
}

/// Each input goes out without its secret values, and a second pass changes nothing.
fn secret_values_redacted(inputs: &[&str]) {
    for input in inputs {
        let out = r(input);
        for secret in ["hunter2", "Rs1", "Rs2"] {
            assert!(
                !out.contains(secret),
                "«{secret}» leaked:\n  in:  {input:?}\n  out: {out:?}"
            );
        }
        assert!(out.contains(REDACTED), "no marker: {out:?}");
        assert_eq!(r(&out), out, "not idempotent: {input:?}");
    }
}

/// A BGP group named `community` is no community statement: the secret under it is
/// redacted, on its line and on the lines inside its block.
#[test]
fn a_secret_under_a_group_named_community_is_redacted() {
    secret_values_redacted(&[
        "set protocols bgp group community authentication-key hunter2",
        "protocols { bgp { group community { authentication-key \"hunter2\"; } } }",
        "group community {\n    authentication-key \"hunter2\";",
        "[edit protocols bgp group community]\n+   authentication-key \"hunter2\";",
    ]);
}

/// `community` as a value, a description say, makes no name of the statement after it.
#[test]
fn a_secret_after_community_as_a_value_is_redacted() {
    secret_values_redacted(&[
        "set protocols bgp group G description community authentication-key hunter2",
        "system { radius-server 192.0.2.1 { description community; secret \"hunter2\"; } }",
        "<configuration-text>system { radius-server 192.0.2.1 { description community; secret \"hunter2\"; } }</configuration-text>",
        "<configuration-set>system { radius-server 192.0.2.1 { description community; secret \"hunter2\"; } }</configuration-set>",
    ]);
}

/// A secret statement after `community` that is not in the form of a community
/// statement on the same line is redacted: after a statement end, after a word
/// that is the name, after a quoted `community`, and under a block or banner.
#[test]
fn a_secret_where_no_community_statement_stands_is_redacted() {
    secret_values_redacted(&[
        "community community; secret \"hunter2\";",
        "community [ a community ]; secret \"hunter2\";",
        "community; secret \"hunter2\";",
        "community add; secret \"hunter2\";",
        "community { secret \"hunter2\"; }",
        "community \"\" secret hunter2",
        "community ! secret hunter2",
        "\"community\" secret hunter2",
        "[edit snmp community]\n+   secret \"hunter2\";",
        "community {\n    secret \"hunter2\";",
    ]);
}

/// Punctuation glued into the word after `community` makes no name of it.
#[test]
fn a_secret_glued_to_the_word_after_community_is_redacted() {
    secret_values_redacted(&[
        "community x;secret hunter2",
        "community token;secret hunter2;",
        "community token{secret hunter2;}",
        "community c1;}secret hunter2",
        "community [a;secret hunter2]",
        "community x(secret hunter2",
        "community x,secret hunter2",
        "community x/secret hunter2",
    ]);
}

/// A list after `community` that holds a statement end or a second list before its
/// `]` is no list of names.
#[test]
fn a_secret_in_a_list_that_is_no_list_of_names_is_redacted() {
    secret_values_redacted(&[
        "community [ token secret \"Rs1\";]",
        "community [ token secret;] \"Rs1\"",
        "community [ token secret \"Rs1\" }]",
        "community [ token secret \"Rs1\" {]",
        "community [ token secret [ \"Rs1\" \"Rs2\" ];",
        "community [ token secret [ \"Rs1\" \"Rs2\" ]",
    ]);
}

/// After `community add`, a name is one only where the statement ends after it.
#[test]
fn a_secret_after_the_operator_form_is_redacted() {
    secret_values_redacted(&["community add secret \"Rs1\";"]);
}

/// Where the word after `community` and the token read inside it differ, where an
/// open quote runs the word to the end of the line, and where a list is not closed
/// before the statement ends, the secret is redacted as before.
#[test]
fn a_secret_beside_a_name_the_guards_refuse_is_redacted() {
    secret_values_redacted(&[
        "community \u{7}secret hunter2",
        "community token&#32;secret hunter2",
        "community cust\"token secret hunter2",
        "community [ token; secret \"Rs1\" ]",
        "community [ token other secret \"Rs1\"",
    ]);
}

/// An SNMP community going on with one of its sub-statements.
fn snmp_community_continuations(name: &str) -> Vec<String> {
    vec![
        format!("set snmp community {name} clients 192.0.2.0/24"),
        format!("set snmp community {name} view V1"),
        format!("set snmp community {name} routing-instance RI1"),
        format!("set snmp community {name} logical-system LS1"),
        format!("set snmp community {name} client-list-name CL1"),
    ]
}

/// An SNMP community named after a secret statement is left as it is with each way
/// its statement goes on.
#[test]
fn an_snmp_community_with_a_sub_statement_is_left_as_it_is() {
    unchanged_for_each_name(snmp_community_continuations);
}

/// A statement glued after a list's closing `]` makes no list of names: the words of
/// the list and the statement after it are read as before.
#[test]
fn a_secret_glued_after_a_list_of_names_is_redacted() {
    secret_values_redacted(&[
        "community [ a ];secret hunter2",
        "community [ token ];secret \"Rs1\";",
        "community [ a ];authentication-key hunter2",
        "community [ a ]}secret hunter2",
        "community [ a ];}secret hunter2",
        "community [ a b];secret hunter2",
        "community add [ a ];secret hunter2",
        "then { community add [ a b ];secret \"Rs1\"; accept; }",
        "from { community [ a b ];secret \"Rs1\"; }",
    ]);
}

/// Where `community` does not begin a statement, a continuation word after a secret
/// statement is part of the statement's value.
#[test]
fn a_secret_followed_by_a_continuation_word_is_redacted() {
    secret_values_redacted(&["set protocols bgp group community authentication-key view hunter2"]);
}

/// A `]` that comes from an entity does not close a list of names.
#[test]
fn a_list_closed_by_an_entity_is_no_list_of_names() {
    secret_values_redacted(&["community [ token secret \"Rs1\" &#x5d;"]);
}

/// `community` has a name place only where it begins a statement.
#[test]
fn a_community_that_does_not_begin_a_statement_has_no_name_place() {
    let out = r("set protocols bgp group G community secret members 65000:100");
    assert_eq!(
        out,
        format!("set protocols bgp group G community secret {REDACTED}")
    );
    assert_eq!(r(&out), out, "not idempotent");
    unchanged(&[
        "set policy-options community secret members 65000:100",
        "set snmp community secret authorization read-only",
        "set policy-options policy-statement P term T from community [ secret other ]",
        "inactive: community secret members 65000:100;",
        "+   community secret members 65000:100;",
    ]);
}

/// A name place's word is a name only as the whole word: a statement read out of it,
/// past a control character or whitespace from an entity, is a hit.
#[test]
fn a_statement_inside_a_word_in_a_name_place_is_a_hit() {
    secret_values_redacted(&[
        "community a\u{7}secret members hunter2",
        "community a&#32;secret members hunter2",
    ]);
}

// ---------------------------------------------------------------------------
// (c) Structure and robustness properties
// ---------------------------------------------------------------------------

#[test]
fn line_structure_is_preserved_exactly() {
    // The last input is redacted, and keeps its CRLF all the same.
    let redacted = "set system radius-server 192.0.2.1 secret \"$9$crlfXYZ\"\r\n\
                    set system host-name r1\r\n";
    for input in [
        "",
        "\n",
        "a\nb\n",
        "\n\n\n",
        "set snmp community x\r\nset snmp community y\r\n",
        redacted,
    ] {
        let out = r(input);
        assert_eq!(
            out.matches('\n').count(),
            input.matches('\n').count(),
            "line break count changed for {input:?} → {out:?}"
        );
        assert_eq!(
            out.matches('\r').count(),
            input.matches('\r').count(),
            "CR lost for {input:?} → {out:?}"
        );
    }
    assert!(!r(redacted).contains("crlfXYZ"), "{:?}", r(redacted));
}

/// The rare shapes that used to pass redaction untouched.
///
/// A PEM line whose BEGIN marker has no closing hyphens, with the END on the same
/// line, came back as it was, key body included; so did body text on the BEGIN or
/// the END line of a multi-line block. And an XML secret whose value starts on the
/// opening tag's line had that first part let through — only the lines after it
/// were redacted.
#[test]
fn rare_pem_and_xml_shapes_are_redacted() {
    let one_line = "key \"-----BEGIN PRIVATE KEY MIIEsecretBody -----END PRIVATE KEY-----\";";
    let body_on_marker_lines =
        "-----BEGIN PRIVATE KEY-----MIIEsecretHead\nMIIE\nsecretTail==-----END PRIVATE KEY-----";
    for input in [one_line, body_on_marker_lines] {
        let out = r(input);
        for body in ["secretBody", "secretHead", "secretTail", "MIIE"] {
            assert!(!out.contains(body), "key body leaked: {out}");
        }
        assert!(out.contains("-----BEGIN"), "{out}");
        assert!(out.contains("-----END PRIVATE KEY-----"), "{out}");
        assert_eq!(r(&out), out, "not idempotent");
    }

    let xml = "<authentication-key>hunter2\n</authentication-key>";
    let out = r(xml);
    assert!(!out.contains("hunter2"), "{out}");
    assert!(out.contains("<authentication-key>"), "{out}");
    assert!(out.contains("</authentication-key>"), "{out}");
    assert_eq!(r(&out), out, "not idempotent");
}

/// Several blocks can meet on one line — a chain whose newlines were lost, say. The
/// line is walked marker by marker, so a block that begins where another ends is
/// read on the lines that follow too, each by its own label. Seeing the END used to
/// end the look at the line, and the next block's body went out as it was.
///
/// The certificate is public and stays (0.7.0); the private key after it goes.
#[test]
fn blocks_that_meet_on_one_line_are_each_read_by_their_label() {
    let chain = "-----BEGIN CERTIFICATE-----\nMIIBcertBody\n\
                 MIIBcertTail==-----END CERTIFICATE----------BEGIN PRIVATE KEY-----\n\
                 MIIEsecretKey\n-----END PRIVATE KEY-----";
    let out = r(chain);
    assert!(!out.contains("secretKey"), "the key leaked: {out}");
    for public in ["certBody", "certTail"] {
        assert!(
            out.contains(public),
            "{public} is public, and is gone: {out}"
        );
    }
    assert!(
        out.contains("-----END CERTIFICATE----------BEGIN PRIVATE KEY-----"),
        "{out}"
    );
    assert!(out.contains("-----END PRIVATE KEY-----"), "{out}");
    assert_eq!(r(&out), out, "not idempotent");

    // Two whole blocks on one line, body between every pair of markers.
    let one_line = "-----BEGIN A-----MIIBfirst-----END A-----\
                    -----BEGIN B-----MIIBsecond-----END B-----";
    let out = r(one_line);
    assert!(!out.contains("first") && !out.contains("second"), "{out}");
    assert!(out.contains("-----BEGIN B-----"), "{out}");
    assert_eq!(r(&out), out, "not idempotent");
}

#[test]
fn idempotent_and_never_panics() {
    let ugly = "$$$ $9$ $9 \"unbalanced secret \n\t{}[]; ## SECRET-DATA\n-----BEGIN X\næøå secret ÆØÅ\n<secret>$9$x</secret>";
    let once = r(ugly);
    let twice = r(&once);
    assert_eq!(once, twice, "redaction is not idempotent");
}

#[test]
fn utf8_is_kept() {
    let line = "set interfaces ge-0/0/1 unit 5 description \"Bodø – Ålesund æøå\"";
    assert_eq!(r(line), line);
}

// ---------------------------------------------------------------------------
// (d) The diff and the drift protection
// ---------------------------------------------------------------------------

/// `extract_compare_diff` hands back the text exactly as it is given. The session
/// redacts the reply before this runs, unless the policy lets secrets through
/// (0.5.11) — so a fresh diff under the same policy reads the same way, and the
/// drift comparison holds in both cases. The function itself changes nothing.
#[test]
fn extract_compare_diff_hands_back_what_it_is_given() {
    let secret_diff = "[edit system login user drift authentication]\n\
-  encrypted-password \"$9$oldHASH\"; ## SECRET-DATA\n\
+  encrypted-password \"$9$newHASH\"; ## SECRET-DATA";
    let xml = format!(
        "<rpc-reply><configuration-information><configuration-output>{}</configuration-output></configuration-information></rpc-reply>",
        secret_diff.replace('<', "&lt;")
    );
    let raw = netconf::rpc::extract_compare_diff(&xml).unwrap();
    assert_eq!(raw, secret_diff, "the function changed the text");
    assert!(raw.contains("oldHASH"));

    // Redaction is its own operation, idempotent, so a reply the session has
    // already redacted comes through it unchanged.
    let shown = redact_secrets(&raw);
    assert!(!shown.contains("oldHASH"));
    assert_ne!(shown, raw);
    assert_eq!(redact_secrets(&shown), shown);
}

/// A diff that carries secrets — as it does under a policy with `allow_secrets` —
/// has a safe `redacted_diff()`, and `has_secrets()` says so; a diff without them
/// is its own redacted diff.
#[test]
fn a_diff_that_carries_secrets_has_a_safe_redacted_diff() {
    use netconf::PreparedChange;
    let c = PreparedChange::from_diff(
        "+  encrypted-password \"$9$secretHASH\"; ## SECRET-DATA".to_string(),
    );
    assert!(c.diff.contains("secretHASH"));
    assert!(!c.redacted_diff().contains("secretHASH"));
    assert!(c.has_secrets());

    let clean = PreparedChange::from_diff("+  encapsulation vlan-ccc;".to_string());
    assert!(!clean.has_secrets());
    assert_eq!(clean.redacted_diff(), clean.diff);

    // The fingerprint is FNV-1a, 64-bit, over the diff: the empty diff gives the
    // offset basis.
    assert_eq!(
        PreparedChange::from_diff(String::new()).fingerprint(),
        0xcbf2_9ce4_8422_2325
    );
    assert_ne!(c.fingerprint(), clean.fingerprint());
    assert_eq!(clean.fingerprint(), 0x215c_d1d8_7de3_5aea);
}

// ---------------------------------------------------------------------------
// (e) Idempotence and structure, on lines that end in punctuation
// ---------------------------------------------------------------------------

/// **Redaction must be idempotent on ordinary lines, not only on odd ones.**
///
/// The guard against a second pass compared the whole value against `[REDACTED]`,
/// so it missed `[REDACTED];` — and the trailing-punctuation strip then took the
/// `]` off the marker and put it back next to the `;`, giving `[REDACTED]];`. Each
/// further pass added a bracket. Nearly every real configuration line ends in a
/// semicolon, so this was the common case, not the rare one.
#[test]
fn redaction_is_idempotent_on_lines_ending_in_punctuation() {
    for line in [
        "+  encrypted-password \"$9$abc123\";",
        "+  encrypted-password \"$9$abc123\"; ## SECRET-DATA",
        "   authentication-key \"$9$xyz\";",
        "set system radius-server 1.1.1.1 secret \"$9$q\";",
    ] {
        let once = r(line);
        let twice = r(&once);
        let thrice = r(&twice);
        assert_eq!(once, twice, "second pass changed it: {line}");
        assert_eq!(twice, thrice, "third pass changed it: {line}");
        assert!(!once.contains("]]"), "a bracket was duplicated: {once}");
    }
}

/// A secret inside a Junos set keeps the list's structure. The closing bracket is
/// a terminator, not part of the value.
#[test]
fn a_secret_in_a_list_does_not_eat_the_closing_bracket() {
    let out = r("set system login user x authentication ssh-rsa [ \"$9$aaa\" \"$9$bbb\" ]");
    assert!(out.contains(']'), "the closing bracket disappeared: {out}");
    assert!(!out.contains("$9$aaa"), "the first secret survived: {out}");
    assert!(!out.contains("$9$bbb"), "the second secret survived: {out}");
}

/// Same for a comma, on the heuristic path — where there is no known statement
/// name, so only the `$9$` literal itself is replaced and what follows must stay.
#[test]
fn a_hash_literal_before_a_comma_keeps_what_follows() {
    let out = r("some-unknown-field $9$abc,next-field value");
    assert!(out.contains(','), "the comma disappeared: {out}");
    assert!(
        out.contains("next-field"),
        "what followed the comma was eaten: {out}"
    );
    assert!(!out.contains("$9$abc"), "the secret survived: {out}");
}

/// **An attribute on the element must not stop the redaction.**
///
/// The check required the whole tag to be free of whitespace, so any element
/// carrying an attribute was skipped — and Junos annotates freely, marking changed
/// leaves with `junos:changed`. A secret under such a tag went out in full.
#[test]
fn an_attribute_on_the_tag_does_not_protect_the_secret() {
    for line in [
        "<authentication-key junos:changed=\"changed\">hunter2</authentication-key>",
        "<pre-shared-key  format=\"ascii-text\" >hunter2</pre-shared-key>",
        "<nc:encrypted-password xmlns:nc=\"urn:x\">hunter2</nc:encrypted-password>",
    ] {
        let out = r(line);
        assert!(!out.contains("hunter2"), "the secret survived: {out}");
        assert!(out.contains(REDACTED), "nothing was redacted: {out}");
    }
}

/// A `/>` inside a quoted attribute value does not end the tag: the element is no
/// self-closing one, and its value goes, in double and in single quotes.
#[test]
fn a_slash_gt_in_an_attribute_value_does_not_protect_the_secret() {
    for (line, kept) in [
        (
            "<authentication-key junos:note=\"foo/>\">hunter2</authentication-key>",
            "<authentication-key junos:note=\"foo/>\">",
        ),
        (
            "<authentication-key junos:note='foo/>'>hunter2</authentication-key>",
            "<authentication-key junos:note='foo/>'>",
        ),
    ] {
        assert_eq!(r(line), format!("{kept}{REDACTED}</authentication-key>"));
    }
}

/// The same over several lines: the element is opened, and the value on the lines
/// after it goes until its closing tag.
#[test]
fn a_slash_gt_in_an_attribute_value_does_not_protect_a_multiline_secret() {
    for open in [
        "<authentication-key junos:note=\"foo/>\">",
        "<authentication-key junos:note='foo/>'>",
    ] {
        let xml = format!("{open}\n  hunter2\n</authentication-key>\n<name>kept</name>");
        assert_eq!(
            r(&xml),
            format!("{open}\n  {REDACTED}\n</authentication-key>\n<name>kept</name>")
        );
    }
}

/// A `>` alone inside a quoted attribute value: the value goes, and the attribute
/// with it, on one line and over several lines.
#[test]
fn a_gt_in_an_attribute_value_does_not_protect_the_secret() {
    let line = "<authentication-key junos:note=\"foo>\">hunter2</authentication-key>";
    assert_eq!(r(line), format!("<authentication-key {REDACTED}"));
    let xml = "<authentication-key junos:note=\"foo>\">\n  hunter2\n</authentication-key>";
    assert_eq!(
        r(xml),
        format!("<authentication-key {REDACTED}\n  {REDACTED}\n</authentication-key>")
    );
}

/// A secret element that does close itself, with a `/>` inside an attribute value,
/// has nothing to hide, and what follows it is read as before.
#[test]
fn a_self_closing_element_with_a_slash_gt_in_an_attribute_value_is_untouched() {
    for text in [
        "<authentication-key junos:note=\"foo/>\"/>",
        "<authentication-key junos:note='foo/>'/>\n<name>kept</name>",
        "<authentication-key junos:note=\"foo/>\"/><name>kept</name>",
    ] {
        assert_eq!(r(text), text);
    }
    let text = "<authentication-key junos:note=\"foo/>\"/><secret>hunter2</secret>";
    assert_eq!(
        r(text),
        format!("<authentication-key junos:note=\"foo/>\"/><secret>{REDACTED}</secret>")
    );
}

/// A self-closing element carries no value, so there is nothing to redact and the
/// line survives unchanged.
#[test]
fn a_self_closing_element_without_attributes_is_untouched() {
    assert_eq!(r("<authentication-key/>"), "<authentication-key/>");
}

/// With an attribute too (0.5.13): a tag is read by the element rules, and a
/// self-closing element carries no value. The statement rule used to take
/// `<authentication-key` for a statement and redact the attribute and the `/>`.
#[test]
fn a_self_closing_element_with_an_attribute_is_untouched() {
    let line = "<authentication-key junos:changed=\"changed\"/>";
    assert_eq!(r(line), line);
}

/// **A secret split across lines must not walk out whole.**
///
/// Redaction works line by line, so a value written as its own line between an
/// opening and a closing tag had no statement name beside it — only the `$9$` and
/// key-blob heuristics could catch it, and a cleartext value matched neither.
#[test]
fn a_multiline_xml_secret_is_redacted() {
    let xml = "<configuration>\n  <authentication-key>\n    hunter2\n  </authentication-key>\n</configuration>";
    let out = r(xml);
    assert!(!out.contains("hunter2"), "the secret survived: {out}");
    assert!(out.contains(REDACTED), "nothing was redacted: {out}");
    // The structure around it is untouched.
    assert!(out.contains("<authentication-key>"), "{out}");
    assert!(out.contains("</authentication-key>"), "{out}");
    assert!(out.contains("<configuration>"), "{out}");
    assert_eq!(
        out.lines().count(),
        xml.lines().count(),
        "the line structure changed"
    );
}

/// The same with a namespace prefix on both tags.
#[test]
fn a_multiline_xml_secret_with_a_prefix_is_redacted() {
    let xml = "<nc:pre-shared-key>\n  hunter2\n</nc:pre-shared-key>";
    let out = r(xml);
    assert!(!out.contains("hunter2"), "the secret survived: {out}");
}

/// A harmless element spanning lines is left alone: the state must only follow a
/// secret statement, not any open tag.
#[test]
fn a_multiline_non_secret_element_is_left_alone() {
    let xml = "<description>\n  a long free-text description\n</description>";
    assert_eq!(r(xml), xml, "an ordinary element was redacted");
}

/// **A child must not close its parent.** The multi-line state remembered which
/// element it was inside, but ended the block on any `</…>` whose text merely
/// CONTAINED that name. A `<key>` was therefore closed by its own
/// `</key-algorithm>` child, and the secret on the next line left the crate in
/// cleartext. The shorter the secret element's name, the more children could end it.
#[test]
fn a_child_closing_tag_does_not_end_the_secret_block() {
    let xml = "<md5>\n<name>1</name>\n<key>\n  <key-algorithm>hmac</key-algorithm>\n  hunter2\n</key>\n</md5>";
    let out = r(xml);
    assert!(!out.contains("hunter2"), "the secret walked out: {out}");
}

/// The same trap one level down, and with the prefixed form the fix must keep
/// supporting: `</nc:authentication-key>` still closes `<nc:authentication-key>`,
/// because both sides are compared on the local name.
#[test]
fn only_the_matching_element_closes_the_block() {
    let nested = "<authentication-key>\n  <key-algorithm>hmac</key-algorithm>\n  hunter2\n</authentication-key>";
    assert!(!r(nested).contains("hunter2"), "{}", r(nested));
    let prefixed = "<nc:authentication-key>\n  hunter2\n</nc:authentication-key>";
    let out = r(prefixed);
    assert!(!out.contains("hunter2"), "the secret survived: {out}");
    assert!(
        out.contains("</nc:authentication-key>"),
        "the closing tag must still be recognised and kept: {out}"
    );
}

/// **The diff marker is a token.** The `## SECRET-DATA` safety net spliced at the
/// second token, which on a compare diff is the STATEMENT NAME rather than the
/// value — so the line came back as `-  [REDACTED];` and the operator could no
/// longer see which field had changed. Hiding the value is the point; hiding what
/// it belongs to is not.
#[test]
fn the_secret_data_net_keeps_the_statement_name_on_a_diff_line() {
    for marker in ["-", "+", "!"] {
        let line = format!("{marker}   custom-auth-field \"topsecret\"; ## SECRET-DATA");
        let out = r(&line);
        assert!(!out.contains("topsecret"), "the value survived: {out}");
        assert!(
            out.contains("custom-auth-field"),
            "the statement name was eaten: {out}"
        );
        assert!(out.trim_start().starts_with(marker), "{out}");
    }
    // And a line with no marker still splices at the value, as it always did.
    let plain = r("    custom-auth-field \"topsecret\"; ## SECRET-DATA");
    assert!(!plain.contains("topsecret"), "{plain}");
    assert!(plain.contains("custom-auth-field"), "{plain}");
}

/// **A list value keeps its own closing bracket.** A secret given as a list —
/// `secret [ "$9$a" "$9$b" ];` — ends in a `]` that belongs to the VALUE, and a `;`
/// that belongs to the statement. The trailing-punctuation strip could not tell
/// them apart, so the `]` was kept as if it were punctuation and the line came out
/// `secret [REDACTED]];`, with one bracket too many.
#[test]
fn a_list_value_does_not_leave_a_stray_bracket() {
    let out = r("secret [ \"$9$abc\" \"$9$def\" ];");
    assert_eq!(out, format!("secret {REDACTED};"), "{out}");
    assert_eq!(r(&out), out, "a second pass must change nothing");
    // A value that is not a list keeps its punctuation, exactly as before.
    assert_eq!(
        r("encrypted-password \"$9$abc\";"),
        format!("encrypted-password {REDACTED};")
    );
}

// ---------------------------------------------------------------------------
// L2-226: the filter, measured (0.5.13)
// ---------------------------------------------------------------------------

/// **An XML element with an attribute, its value on the lines after it, is
/// redacted** (0.5.13), and the XML stays as it was around the value. The segment
/// rule took `<authentication-key` for a statement, cut the line after it — `>`
/// included — and the element rule then found no open tag, so the value went out.
#[test]
fn an_xml_secret_with_an_attribute_and_its_value_on_the_next_line_is_redacted() {
    let xml = "<authentication-key junos:changed=\"changed\">\n  hunter2\n</authentication-key>";
    let out = r(xml);
    assert!(!out.contains("hunter2"), "the secret walked out: {out}");
    assert_eq!(
        out,
        format!(
            "<authentication-key junos:changed=\"changed\">\n  {REDACTED}\n</authentication-key>"
        )
    );
    // The start tag itself cut by the line end, its attribute on the next line.
    let split = "<authentication-key\n   junos:changed=\"changed\">hunter2</authentication-key>";
    assert!(!r(split).contains("hunter2"), "{}", r(split));
    let one_line = "<authentication-key junos:changed=\"changed\">hunter2</authentication-key>";
    assert_eq!(
        r(one_line),
        format!("<authentication-key junos:changed=\"changed\">{REDACTED}</authentication-key>"),
        "the closing tag stays"
    );
}

/// **Text that looks like the marker gets no way round the filter** (0.5.13). A
/// value beginning with the marker was taken for one already redacted, and the
/// `SECRET-DATA` net skipped any line holding the marker.
#[test]
fn text_that_looks_like_the_marker_is_redacted_like_any_other() {
    let spliced = format!("set system radius-server 1.2.3.4 secret {REDACTED}hunter2;");
    let out = r(&spliced);
    assert!(!out.contains("hunter2"), "{out}");
    assert_eq!(
        out,
        format!("set system radius-server 1.2.3.4 secret {REDACTED};")
    );

    let netted = format!("foo \"{REDACTED}\" bar hunter2; ## SECRET-DATA");
    let out = r(&netted);
    assert!(!out.contains("hunter2"), "{out}");
    assert!(out.ends_with("; ## SECRET-DATA"), "{out}");
}

/// **Redaction is idempotent on every path** (0.5.13): a second pass changes
/// nothing, so `contains_secrets` is false on what the filter let out. The `$tag$`
/// path was not — a second pass took `$9$[SENSITIVE:` for a new value and the
/// marker grew.
#[test]
fn redaction_is_idempotent_on_each_rule() {
    let inputs = [
        // `$tag$`, alone and in a statement, and `$sha1$`
        "foo $9$abcDEF bar",
        "foo bar $9$abc; ## SECRET-DATA",
        "set x authentication-key \"$9$abcDEF\";",
        "hash $sha1$12345$salt$hashvalue end",
        // statements in set, text and diff form
        "set system radius-server 1.2.3.4 secret hunter2",
        "+  encrypted-password \"$9$x\"; ## SECRET-DATA",
        "secret [ \"$9$a\" \"$9$b\" ];",
        // the SECRET-DATA net
        "-  unknown-leaf hunter2; ## SECRET-DATA",
        // XML leaf, multi-line, with an attribute
        "<secret>$9$x</secret>",
        "<authentication-key junos:changed=\"changed\">\n  hunter2\n</authentication-key>",
        // PEM and SSH key blobs
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
        "ssh-ed25519 \"AAAAC3NzaC1lZDI1NTE5AAAAIabc\";",
        "key AAAAB3NzaC1yc2EAAAADAQAB end",
        // a URL with a password, and entity-encoded text
        "archive-sites scp://admin:pw123@host/path;",
        "<data>foo &#x24;9&#x24;abcDEF bar</data>",
        "<configuration-text>authentication-&#107;ey &quot;hunter2&quot;;</configuration-text>",
        // a keyword after a control character
        "x \u{7}secret s3cr3t",
        // a marker that makes a word of what it was glued to, or ends a value
        "keyAAAAB3NzaC1,",
        " ## SECRET-DATA$9$key",
        "hunter2$9$policy-options*/key;/*)key—",
    ];
    for input in inputs {
        let once = r(input);
        let twice = r(&once);
        assert_eq!(once, twice, "not idempotent for {input:?}");
        assert!(!contains_secrets(&once), "contains_secrets on {once:?}");
    }
}

/// **A keyword is a keyword whatever is glued to it** (0.5.13): a control
/// character in front of `secret` hid it from the filter.
#[test]
fn a_keyword_glued_to_a_control_character_is_recognised() {
    for line in [
        "x \u{7}secret s3cr3t",
        "x secret\u{7}s3cr3t",
        "x(secret s3cr3t",
    ] {
        let out = r(line);
        assert!(!out.contains("s3cr3t"), "{line:?} gave {out:?}");
    }
}

/// **No entity hides a keyword or a value** (0.5.13). `compare()` redacted the
/// diff after its entities were decoded, while `rpc()`, `get_configuration` and
/// `command` redacted the XML with them still encoded, so `&#x24;9&#x24;` was no
/// `$9$` and `authentication-&#107;ey` no keyword. The filter reads entities as
/// the characters they stand for, and leaves the text it does not redact as it was.
#[test]
fn no_entity_hides_a_keyword_or_a_value() {
    let dollar = "<data>foo &#x24;9&#x24;abcDEF bar</data>";
    let out = r(dollar);
    assert!(!out.contains("abcDEF"), "{out}");
    assert!(
        out.starts_with("<data>foo &#x24;9&#x24;"),
        "the tag stays: {out}"
    );
    assert!(out.ends_with(" bar</data>"), "{out}");

    let keyword =
        "<configuration-text>authentication-&#107;ey &quot;hunter2&quot;;</configuration-text>";
    let out = r(keyword);
    assert!(!out.contains("hunter2"), "{out}");
    assert!(
        out.starts_with("<configuration-text>authentication-&#107;ey "),
        "{out}"
    );

    let untouched = "<description>a &amp; b &lt;c&gt;</description>";
    assert_eq!(
        r(untouched),
        untouched,
        "text with nothing to redact is left as it was"
    );
}

/// **A `$sha1$` hash is redacted** (0.5.13), with no secret's name on the line: the
/// rule took tags of one to three characters, and `sha1` has four.
#[test]
fn a_sha1_hash_is_redacted() {
    let out = r("foo $sha1$12345$abcdefghij bar");
    assert_eq!(out, format!("foo $sha1${REDACTED} bar"));
}

/// **The password in a URL is redacted** (0.5.13) — `scp://admin:pw@host`, an
/// archive site — and the user, the host and the path stay.
#[test]
fn the_password_in_a_url_is_redacted() {
    assert_eq!(
        r("archive-sites scp://admin:pw123@host/path;"),
        format!("archive-sites scp://admin:{REDACTED}@host/path;")
    );
    assert_eq!(
        r("url \"ftp://bob:s3cr3t@10.0.0.1/x\";"),
        format!("url \"ftp://bob:{REDACTED}@10.0.0.1/x\";")
    );
    let no_password = "url \"https://bob@example.net/x\";";
    assert_eq!(r(no_password), no_password);
}

/// **A password in a URL that holds a `;`, a `,` or a `'` is redacted** (0.8.0): the
/// reading of the URL stopped at them, and the password went out. The user, the host and
/// the path stay.
#[test]
fn a_password_in_a_url_holding_a_semicolon_a_comma_or_a_quote_is_redacted() {
    assert_eq!(
        r("\"scp://backup:Se;cret@192.0.2.10/configs\";"),
        format!("\"scp://backup:{REDACTED}@192.0.2.10/configs\";")
    );
    assert_eq!(
        r("set system archival configuration archive-sites \"ftp://u:pa,ss@192.0.2.1/x\""),
        format!(
            "set system archival configuration archive-sites \"ftp://u:{REDACTED}@192.0.2.1/x\""
        )
    );
    assert_eq!(
        r("\"scp://backup:it's@192.0.2.10/configs\";"),
        format!("\"scp://backup:{REDACTED}@192.0.2.10/configs\";")
    );
    assert_eq!(
        r("'scp://host','ftp://u:p;w@h/x'"),
        format!("'scp://host','ftp://u:{REDACTED}@h/x'")
    );
    assert_eq!(
        r("url \"https://192.0.2.1,scp://backup:pw;1@192.0.2.10/configs\";"),
        format!("url \"https://192.0.2.1,scp://backup:{REDACTED}@192.0.2.10/configs\";")
    );
}

/// **A URL without a `;`, a `,` or a `'` before its `@` is redacted as before** (0.8.0):
/// an ordinary password, and a `,` after a URL that has no user part.
#[test]
fn a_url_without_a_semicolon_a_comma_or_a_quote_is_redacted_as_before() {
    assert_eq!(
        r(
            "set system archival configuration archive-sites \"scp://backup:pw123@192.0.2.10/configs\""
        ),
        format!(
            "set system archival configuration archive-sites \"scp://backup:{REDACTED}@192.0.2.10/configs\""
        )
    );
    assert_eq!(
        r("url \"https://192.0.2.1,scp://backup:pw123@192.0.2.10/configs\";"),
        format!("url \"https://192.0.2.1,scp://backup:{REDACTED}@192.0.2.10/configs\";")
    );
}

/// **Only a tag as XML writes it is markup** (0.5.13). A statement name in a
/// comment, a CDATA section, a tag that is not well formed, or text that came from
/// `&lt;…&gt;` is a statement name like any other, and its value goes.
#[test]
fn only_a_tag_as_xml_writes_it_is_markup() {
    for line in [
        "<output><![CDATA[set system radius-server 1.1.1.1 secret hunter2]]></output>",
        "<!-- secret hunter2 -->",
        "<output>&lt;x secret hunter2&gt;</output>",
        "<x secret hunter2>",
    ] {
        let out = r(line);
        assert!(!out.contains("hunter2"), "{line:?} gave {out:?}");
    }
}

/// **The filter's output is text the filter leaves alone** (0.5.13), whatever went
/// in. A few thousand inputs are put together from the pieces the rules read —
/// names, values, markup, entities, annotations, the marker, line breaks — by a
/// generator with a fixed seed, so every run reads the same ones. A second pass
/// changes nothing, so `contains_secrets` is false on what the filter gave back.
#[test]
fn a_second_pass_changes_nothing_on_generated_input() {
    const PIECES: &[&str] = &[
        "secret",
        "key",
        "password",
        "authentication-key",
        "pre-shared-key",
        "encrypted-password",
        "community",
        "policy-options",
        "hash-key",
        "key-chain",
        "description",
        "set system ",
        "hunter2",
        "x",
        " ",
        "  ",
        "\t",
        "\n",
        ";",
        ",",
        "\"",
        "'",
        "[",
        "]",
        "(",
        ")",
        "{",
        "}",
        "<",
        ">",
        "</",
        "/>",
        "=",
        ":",
        "-",
        "+",
        "!",
        "*",
        "/",
        "/*",
        "*/",
        "##",
        "## SECRET-DATA",
        "SECRET-DATA",
        "$9$",
        "$1$",
        "$sha1$",
        "$junos-x",
        "AAAAB3NzaC1",
        "AAAAC3NzaC1",
        "scp://",
        "://",
        "@",
        "user:",
        "&lt;",
        "&gt;",
        "&amp;",
        "&quot;",
        "&#x24;",
        "&#107;",
        "&#7;",
        "\u{7}",
        "<![CDATA[",
        "]]>",
        "<!--",
        "-->",
        "<?pi ",
        "?>",
        "<x ",
        "<output>",
        "</output>",
        "<secret>",
        "</secret>",
        "<authentication-key junos:changed=\"c\">",
        "</authentication-key>",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----END RSA PRIVATE KEY-----",
        "—",
        "æ",
        REDACTED,
    ];
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..4000 {
        let pieces = 2 + (next() % 14) as usize;
        let input: String = (0..pieces)
            .map(|_| PIECES[(next() % PIECES.len() as u64) as usize])
            .collect();
        let once = r(&input);
        assert_eq!(
            r(&once),
            once,
            "a second pass changed the output of {input:?}"
        );
        assert!(
            !contains_secrets(&once),
            "contains_secrets on the output of {input:?}"
        );
    }
}

/// Each of `inputs` loses `secret`.
fn hides(secret: &str, inputs: &[&str]) {
    for input in inputs {
        let out = r(input);
        assert!(
            !out.contains(secret),
            "«{secret}» survived:\n  in:  {input:?}\n  out: {out:?}"
        );
        assert!(out.contains(REDACTED), "no marker: {out:?}");
    }
}

// ---------------------------------------------------------------------------
// The statements that carry a secret (0.5.13), in set, text and XML format, with
// values in cleartext so that the list, not a net, is what redacts them.
// ---------------------------------------------------------------------------

#[test]
fn the_passwords_of_users_are_redacted() {
    hides(
        "Pw1",
        &[
            "set system root-authentication encrypted-password \"Pw1\"",
            "root-authentication {\n    encrypted-password \"Pw1\";\n}",
            "<root-authentication>\n<encrypted-password>Pw1</encrypted-password>\n</root-authentication>",
            "set system login user u authentication plain-text-password-value \"Pw1\"",
            "challenge-password \"Pw1\";",
        ],
    );
}

#[test]
fn the_authentication_keys_of_protocols_are_redacted() {
    hides(
        "K1",
        &[
            "set protocols bgp group g authentication-key \"K1\"",
            "set protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key \"K1\"",
            "set protocols ospf area 0 interface ge-0/0/0.0 authentication simple-password \"K1\"",
            "set protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key \"K1\"",
            "authentication {\n    md5 1 {\n        key \"K1\";\n    }\n}",
            "[edit protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1]\n+      key \"K1\";",
            "<md5>\n<name>1</name>\n<key>K1</key>\n</md5>",
            "<bgp><group><name>g</name><authentication-key>K1</authentication-key></group></bgp>",
        ],
    );
}

#[test]
fn shared_secrets_are_redacted() {
    hides(
        "S1",
        &[
            "set system radius-server 10.0.0.1 secret \"S1\"",
            "set security authentication-key-chains key-chain kc key 0 secret \"S1\"",
            "key 0 {\n    secret \"S1\";\n}",
            "<key>\n<name>0</name>\n<secret>S1</secret>\n</key>",
            "set access profile p client c chap-secret \"S1\"",
            "set access profile p client c pap-password \"S1\"",
            "set access profile p client c l2tp shared-secret \"S1\"",
            "set interfaces pp0 unit 0 ppp-options chap default-chap-secret \"S1\"",
            "set interfaces pp0 unit 0 ppp-options pap local-password \"S1\"",
            "set interfaces pp0 unit 0 ppp-options pap default-pap-password \"S1\"",
            "set event-options policy p then event-script f.slax remote-execution remote-hostname h passphrase \"S1\"",
        ],
    );
}

#[test]
fn pre_shared_keys_are_redacted() {
    hides(
        "P1",
        &[
            "set security ike policy p pre-shared-key ascii-text \"P1\"",
            "pre-shared-key {\n    hexadecimal \"P1\";\n}",
            "<pre-shared-key>\n<ascii-text>P1</ascii-text>\n</pre-shared-key>",
            "set security macsec connectivity-association ca pre-shared-key ckn abcd cak \"P1\"",
            "cak \"P1\";",
        ],
    );
}

#[test]
fn snmp_v3_keys_and_passwords_are_redacted() {
    hides(
        "V1",
        &[
            "set snmp v3 usm local-engine user u authentication-sha authentication-password \"V1\"",
            "set snmp v3 usm local-engine user u authentication-sha authentication-key \"V1\"",
            "set snmp v3 usm local-engine user u privacy-aes128 privacy-password \"V1\"",
            "privacy-aes128 {\n    privacy-key \"V1\";\n}",
            "<authentication-sha>\n<authentication-key>V1</authentication-key>\n</authentication-sha>",
        ],
    );
}

#[test]
fn the_value_of_an_ntp_key_is_redacted() {
    hides(
        "N1",
        &[
            "set system ntp authentication-key 1 type md5 value \"N1\"",
            "authentication-key 1 {\n    type md5;\n    value \"N1\";\n}",
            "<authentication-key>\n<name>1</name>\n<type>md5</type>\n<value>N1</value>\n</authentication-key>",
        ],
    );
}

#[test]
fn the_key_of_a_manual_security_association_is_redacted() {
    hides(
        "M1",
        &[
            "set security ipsec security-association sa manual direction bidirectional authentication key ascii-text \"M1\"",
            "set security ipsec security-association sa manual direction bidirectional encryption key hexadecimal \"M1\"",
            "authentication {\n    key ascii-text \"M1\";\n}",
            "<encryption>\n<key>\n<hexadecimal>M1</hexadecimal>\n</key>\n</encryption>",
        ],
    );
}

#[test]
fn a_password_beside_a_user_or_an_address_is_redacted() {
    hides(
        "W1",
        &[
            "set access profile p client c firewall-user password \"W1\"",
            "set access profile p ldap-options search admin-search password \"W1\"",
            "set forwarding-options dhcp-relay authentication password \"W1\"",
            "set system archival configuration archive-sites \"scp://u@h/p\" password \"W1\"",
            "<archive-sites>\n<name>scp://u@h/p</name>\n<password>W1</password>\n</archive-sites>",
            "set system license autoupdate url \"https://x\" password \"W1\"",
            "set system services dynamic-dns client h password \"W1\"",
            "set security ike gateway g aaa client password \"W1\"",
            "<client>\n<name>h</name>\n<password>W1</password>\n</client>",
            "set system proxy password \"W1\"",
        ],
    );
}

/// **What only looks like a secret goes out as it came in** (0.5.13): a word that
/// holds `key`, `secret` or `password` is no statement from the list, and nor is
/// one of them where it is not the secret leaf.
#[test]
fn what_only_looks_like_a_secret_is_left_alone() {
    for text in [
        "set snmp community public authorization read-only",
        "set forwarding-options hash-key family inet layer-3",
        "set security authentication-key-chains key-chain kc key 0 start-time \"2024-01-01.00:00\"",
        "key-chain kc {\n    key 0 {\n        start-time \"2024-01-01.00:00\";\n    }\n}",
        "<key-chain>\n<name>kc</name>\n<key>\n<name>0</name>\n</key>\n</key-chain>",
        "set protocols bgp group g authentication-key-chain kc",
        "set system license keys key \"JUNOS123\"",
        "set system login user u authentication load-key-file /var/tmp/u.pub",
        "set system services ssh hostkey-algorithm ssh-ed25519",
        "set system services ssh key-exchange curve25519-sha256",
        "set system authentication-order [ radius password ]",
        "set security ike proposal p authentication-method pre-shared-keys",
        "key-type rsa;",
        "set system login password minimum-length 8",
        "set system master-password iteration-count 1000",
        "set system master-password pseudorandom-function hmac-sha2-512",
        "set system login user secret-agent class super-user",
        "<name junos:key=\"key\">ge-0/0/0</name>",
        "    description \"uplink key customer\";",
        "no pinned host key — refusing to authenticate against an unverified device. \
         Use observe_host_key() to fetch the fingerprint for approval first.",
    ] {
        assert_eq!(r(text), text);
    }
}

/// What reads on past a value or a tag (0.5.13), one assert each.
#[test]
fn the_filter_reads_on_past_a_value_and_a_closing_tag() {
    // The net fires when the first secret statement has no value.
    assert!(!r("foo hunter2 secret ## SECRET-DATA").contains("hunter2"));
    // An annotation is a word of its own; inside a quoted value it is the value.
    assert_eq!(r("secret \"a ## b\";"), format!("secret {REDACTED};"));
    // What follows a closing tag on its line is read like any line.
    assert!(
        !r("<authentication-key>\n hunter2\n</authentication-key> secret s3cr3t")
            .contains("s3cr3t")
    );
    // Several secret elements can be open at once, each until its own closing tag.
    assert!(
        !r("<secret><authentication-key>\n hunter2\n</authentication-key>\n s3cr3t\n</secret>")
            .contains("s3cr3t")
    );
}

/// **A PEM rule is one rule among the others on its line** (0.5.13): a line that
/// went on past the end of a block went out as it was.
#[test]
fn what_follows_a_pem_block_on_its_line_is_read() {
    let pem = "-----BEGIN CERTIFICATE-----\nMIIabc\n-----END CERTIFICATE----- secret hunter2";
    assert!(!r(pem).contains("hunter2"), "{}", r(pem));
}

/// **A token that authenticates to a service is redacted** (0.5.13), by its exact
/// name; a name that merely holds `token` is no statement.
#[test]
fn tokens_are_redacted() {
    hides(
        "T1",
        &[
            "set services security-intelligence url https://feeds.example.net/api authentication-token \"T1\"",
            "set services example api-token \"T1\"",
            "<example>\n<bearer-token>T1</bearer-token>\n</example>",
        ],
    );
    let bucket = "set class-of-service schedulers s token-bucket 100";
    assert_eq!(r(bucket), bucket);
}

/// **A private key does not leak when another rule takes its BEGIN line** (0.7.0).
/// The filter reads a line at a time and has to know it is inside a key. A secret
/// statement, or Junos' own `SECRET-DATA` mark, in front of the `-----BEGIN` takes
/// the marker with the value it redacts — and the key on the lines after it went out
/// as it was, under a first line that showed a marker.
#[test]
fn a_private_key_does_not_leak_when_another_rule_takes_its_begin_line() {
    let body = "MIIEowIBAAKCAQEAkeymaterial0123456789";
    for first in [
        "    secret \"-----BEGIN RSA PRIVATE KEY-----",
        "set system x passphrase -----BEGIN RSA PRIVATE KEY-----",
        "    private-key \"-----BEGIN RSA PRIVATE KEY-----  ## SECRET-DATA",
    ] {
        let text =
            format!("{first}\n{body}\n-----END RSA PRIVATE KEY-----\";\nset system host-name r1");
        let out = r(&text);
        assert!(
            !out.contains("keymaterial"),
            "{first}: the key leaked: {out}"
        );
        // The block ends where it ends: what follows it is read as usual.
        assert!(out.contains("set system host-name r1"), "{out}");
        assert_eq!(r(&out), out, "{first}: not idempotent");
    }
}

/// **A certificate is public, and is left as it is** (0.7.0). It was redacted like a
/// key, and the certificate a change was about went out as a marker.
#[test]
fn a_certificate_is_public_and_stays() {
    for label in ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"] {
        let text =
            format!("-----BEGIN {label}-----\nMIICcertBody\nMIICcertTail==\n-----END {label}-----");
        assert_eq!(r(&text), text, "{label}");
    }
    // On one line, as Junos writes it in a configuration.
    let one_line = "    local-certificate \"-----BEGIN CERTIFICATE-----\\nMIICcertBody\\n-----END CERTIFICATE-----\\n\";";
    assert_eq!(r(one_line), one_line);
    // A line Junos itself marks as secret is redacted, whatever it holds.
    let marked = format!("{one_line} ## SECRET-DATA");
    assert!(!r(&marked).contains("certBody"), "{}", r(&marked));
    // So is the value of a secret statement — the lines after it too, when the
    // statement has taken the `BEGIN` marker with it.
    let under_a_secret =
        "    secret \"-----BEGIN CERTIFICATE-----\nMIICcertBody\n-----END CERTIFICATE-----\";";
    let out = r(under_a_secret);
    assert!(!out.contains("certBody"), "{out}");
    assert_eq!(r(&out), out, "not idempotent");
}

/// **Only a certificate is let through** (0.7.0). A private key is the secret; a
/// public key on its own cannot be told from an SSH key in PEM form, and SSH public
/// keys are redacted; a label the filter does not know is redacted like a key.
#[test]
fn every_pem_block_but_a_certificate_is_redacted() {
    for label in [
        "PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "PUBLIC KEY",
        "RSA PUBLIC KEY",
        "SSH2 PUBLIC KEY",
        "CERTIFICATE REQUEST",
        "SOMETHING ELSE",
    ] {
        let text = format!("-----BEGIN {label}-----\nMIIEblockBody\n-----END {label}-----");
        let out = r(&text);
        assert!(!out.contains("blockBody"), "{label}: {out}");
        assert!(out.contains(&format!("-----BEGIN {label}-----")), "{out}");
    }
    // An SSH public key is redacted as before.
    let ssh = "set system login user x authentication ssh-rsa \"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7keybody x@y\"";
    assert!(!r(ssh).contains("AAAAB3NzaC1yc2E"), "{}", r(ssh));
}

/// A public key block in RFC 4716 form, with a header and three base64 lines.
const RFC4716_BLOCK: &str = "\
---- BEGIN SSH2 PUBLIC KEY ----
Comment: \"2048-bit RSA, an example key for x@example.com\"
AAAAB3NzaC1yc2EAAAADAQABAAABAQC7exampleKeyLineOne0123456789abcdef
exampleKeyLineTwo0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN
exampleKeyLineThree0123456789==
---- END SSH2 PUBLIC KEY ----";

/// A public key block in RFC 4716 form with no END line, and two ordinary lines after it.
const RFC4716_CUT: &str = "\
---- BEGIN SSH2 PUBLIC KEY ----
Comment: \"an example key\"
exampleKeyLineTwo0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN
set system host-name r1
set system domain-name example.net";

/// **A public key block in RFC 4716 form is hidden whole** (0.8.0): every line between the
/// marker lines, the header too; the marker lines stay.
#[test]
fn a_public_key_block_in_rfc4716_form_is_hidden_whole() {
    let want = format!(
        "---- BEGIN SSH2 PUBLIC KEY ----\n{REDACTED}\n{REDACTED}\n{REDACTED}\n{REDACTED}\n\
         ---- END SSH2 PUBLIC KEY ----"
    );
    assert_eq!(r(RFC4716_BLOCK), want);
}

/// A public key block in RFC 4716 form with no END line is hidden to the end of the text
/// (0.8.0).
#[test]
fn a_public_key_block_in_rfc4716_form_with_no_end_line_is_hidden_to_the_end() {
    let want =
        format!("---- BEGIN SSH2 PUBLIC KEY ----\n{REDACTED}\n{REDACTED}\n{REDACTED}\n{REDACTED}");
    assert_eq!(r(RFC4716_CUT), want);
}

/// A text with a PEM block and no block in RFC 4716 form is filtered as it was (0.8.0).
#[test]
fn a_pem_block_with_no_rfc4716_block_is_filtered_as_before() {
    let text = "-----BEGIN SSH2 PUBLIC KEY-----\nMIIEblockBody\n-----END SSH2 PUBLIC KEY-----\n\
                set system host-name r1";
    let want = format!(
        "-----BEGIN SSH2 PUBLIC KEY-----\n{REDACTED}\n-----END SSH2 PUBLIC KEY-----\n\
         set system host-name r1"
    );
    assert_eq!(r(text), want);
}

/// A second pass over a public key block in RFC 4716 form changes nothing (0.8.0).
#[test]
fn a_second_pass_over_a_public_key_block_in_rfc4716_form_changes_nothing() {
    for text in [RFC4716_BLOCK, RFC4716_CUT] {
        let once = r(text);
        assert_eq!(r(&once), once, "{text}");
    }
}

/// A character reference is read however many digits it has (0.7.0). `$` written
/// with leading zeros is a `$` to every XML reader, and it was none here: the
/// value went out as it came, for the consumer's reader to decode.
#[test]
fn a_character_reference_with_leading_zeros_is_read() {
    for dollar in [
        "&#x24;",
        "&#36;",
        "&#x0000000024;",
        "&#0000000000036;",
        "&#X00000000000000000000000000000024;",
    ] {
        let line = format!("description {dollar}9{dollar}abcdefgh");
        let out = r(&line);
        assert!(!out.contains("abcdefgh"), "{dollar}: {out}");
        assert!(out.starts_with("description "), "{out}");
        assert_eq!(r(&out), out, "not idempotent");
    }
    // What is no character reference is still none: no digits, no `;`, a code
    // past the last character.
    for not_one in ["&#;", "&#x;", "&#x24", "&#xFFFFFFFFFF;"] {
        let line = format!("description {not_one}9{not_one}abcdefgh");
        assert_eq!(r(&line), line);
    }
}

/// A statement on the line of the tag that closes the element around it keeps the
/// tag (0.7.0). The value used to run to the end of the line, the tag with it, and
/// what went out was no longer XML.
#[test]
fn a_closing_tag_after_a_statement_is_kept() {
    for (line, tail) in [
        (
            "<configuration-text>secret \"abc\";</configuration-text>",
            ";</configuration-text>",
        ),
        ("authentication-key \"$9$abc\"; </bgp>", "; </bgp>"),
        ("key { secret \"abc\"; }</a> </b>", " }</a> </b>"),
    ] {
        let out = r(line);
        assert!(!out.contains("abc"), "{out}");
        assert!(out.ends_with(tail), "{line}: {out}");
        assert_eq!(r(&out), out, "not idempotent");
    }
}

/// The tag is kept only where the statement has ended before it, with a `;` or a
/// `}` (0.7.0). A value that runs up to the tag, or a quote still open in front of
/// it, may hold the tag's text itself, and is redacted to the end of the line as
/// before.
#[test]
fn a_closing_tag_the_value_may_hold_is_redacted_with_it() {
    for line in [
        "secret abc</x>",
        "secret \"abc\"</x>",
        "secret \"abc;</x>",
        "secret \"abc</x>\";",
        "secret abc&#59;</x>",
        "secret \"abc\";&lt;/x&gt;",
    ] {
        let out = r(line);
        assert!(!out.contains("abc"), "{line}: {out}");
        assert!(!out.contains("/x"), "{line}: {out}");
    }
}

/// A control character, or whitespace written as a character reference, between
/// `key` and its value separates them as a plain space does (0.7.0): the value
/// went out as it came.
#[test]
fn a_control_character_or_an_encoded_space_after_key_separates_its_value() {
    for line in [
        "authentication md5 1 key\u{7}hunter2",
        "authentication md5 1 key&#32;hunter2",
        "authentication md5 1 key&#9;hunter2",
        "set protocols ospf area 0 interface ge-0/0/0 authentication md5 1 key\u{7}hunter2",
    ] {
        assert_redacted(line, "hunter2", "authentication md5 1 key");
    }
}

/// Each name that needs its context, where it is a secret, loses its value the same
/// way with a control character or an encoded space after it as with a plain space
/// (0.7.0).
#[test]
fn each_name_that_needs_its_context_is_separated_from_its_value_by_any_separator() {
    for (name, template) in [
        (
            "key",
            "set protocols ospf area 0 interface ge-0/0/0 authentication md5 1 key{SEP}K1",
        ),
        ("password", "set system proxy password{SEP}\"W1\""),
        (
            "value",
            "authentication-key 1 {\n    type md5;\n    value{SEP}\"N1\";\n}",
        ),
        (
            "ascii-text",
            "pre-shared-key {\n    ascii-text{SEP}\"P1\";\n}",
        ),
        (
            "hexadecimal",
            "pre-shared-key {\n    hexadecimal{SEP}\"P1\";\n}",
        ),
    ] {
        let plain = template.replace("{SEP}", " ");
        let plain_out = r(&plain);
        let redacted = format!("{name} {REDACTED}");
        assert!(
            plain_out.contains(&redacted),
            "{plain:?} gave {plain_out:?}"
        );
        for sep in ["\u{7}", "&#32;"] {
            let line = template.replace("{SEP}", sep);
            let expected = plain_out.replace(&redacted, &format!("{name}{sep}{REDACTED}"));
            assert_eq!(r(&line), expected, "{line:?}");
        }
    }
}

/// Where a name that needs its context is no secret with a plain space after it, it
/// is none with a control character or an encoded space either: the context is
/// still read (0.7.0).
#[test]
fn a_name_outside_its_context_stays_shown_with_any_separator() {
    for template in [
        "set security authentication-key-chains key-chain kc key{SEP}0 start-time \"2024-01-01.00:00\"",
        "set system login password{SEP}minimum-length 8",
        "set system ntp trusted-key 1 type md5 value{SEP}10",
        "set system login announcement ascii-text{SEP}welcome",
        "set firewall filter f term t from payload hexadecimal{SEP}0x1f",
    ] {
        for sep in [" ", "\u{7}", "&#32;"] {
            let line = template.replace("{SEP}", sep);
            assert_eq!(r(&line), line, "{line:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// A `\` directly followed by a `"` (0.8.0): the line is hidden from that `\` to its
// end, on top of what the rules hide.
// ---------------------------------------------------------------------------

/// The value after a `\"` goes to the end of the line, the annotation, the `;` and
/// what a secret statement after it holds included.
#[test]
fn the_rest_of_a_line_after_a_backslash_quote_is_hidden() {
    for (line, expected) in [
        (
            r#"set system root-authentication plain-text-password-value "foo\" ## bar""#,
            format!("set system root-authentication plain-text-password-value {REDACTED}"),
        ),
        (
            r#"    plain-text-password-value "foo\" /* part2";"#,
            format!("    plain-text-password-value {REDACTED}"),
        ),
        (
            r#"set access profile "p\"q" radius-server 1.2.3.4 secret hunter2"#,
            format!("set access profile \"p{REDACTED}"),
        ),
    ] {
        assert_eq!(r(line), expected, "{line:?}");
    }
}

/// A line that holds no secret is hidden from its `\"` on too.
#[test]
fn a_line_with_no_secret_is_hidden_after_a_backslash_quote() {
    let line = r#"    description "say \"hi\" to them";"#;
    assert_eq!(r(line), format!("    description \"say {REDACTED}"));
}

/// A `\` or a `"` written as a character reference counts as one written as it is.
#[test]
fn a_backslash_before_a_quote_written_as_a_character_reference_counts() {
    let line = r#"    description "say \&#34;hi\&#34; to them";"#;
    assert_eq!(r(line), format!("    description \"say {REDACTED}"));
    let line = r#"    description "say &#92;"hi&#92;" to them";"#;
    assert_eq!(r(line), format!("    description \"say {REDACTED}"));
}

/// The closing tags that end the line stay: the line is hidden from its `\"` up to them.
#[test]
fn the_closing_tags_that_end_a_line_stay_after_a_backslash_quote() {
    let line = r#"    <description>say \"hi\" to them</description>"#;
    assert_eq!(
        r(line),
        format!("    <description>say {REDACTED}</description>")
    );
}

/// A secret element holding a `\"` on one line keeps its closing tag, the line after it
/// is read as before, and a second pass over the output changes nothing.
#[test]
fn a_secret_element_holding_a_backslash_quote_keeps_its_closing_tag() {
    let xml = "<secret>a\\\"b</secret>\n<name>kept</name>";
    let out = r(xml);
    assert_eq!(
        out,
        format!("<secret>{REDACTED}</secret>\n<name>kept</name>")
    );
    assert_eq!(r(&out), out, "a second pass changed it");
}

/// A `\` with no `"` straight after it changes nothing.
#[test]
fn a_backslash_not_before_a_quote_changes_nothing() {
    let line = r#"set interfaces ge-0/0/0 description "C:\path\to\file""#;
    assert_eq!(r(line), line);
}

/// The lines after a `\"` are read as before: a secret element opened after it on its
/// line, hidden with the rest of the line, still carries its value on the lines after.
#[test]
fn the_lines_after_a_backslash_quote_are_read_as_before() {
    let xml = "<description>say \\\"hi\\\"</description><authentication-key>\n  hunter2\n\
               </authentication-key>\n<name>kept</name>";
    assert_eq!(
        r(xml),
        format!(
            "<description>say {REDACTED}\n  {REDACTED}\n</authentication-key>\n<name>kept</name>"
        )
    );
}

/// The longest line the filter reads, in bytes (0.8.0).
const MAX_LINE: usize = 256 * 1024;

/// What the filter gives for a line of `n` bytes, past [`MAX_LINE`], and all that follows
/// it, outside anything secret.
fn past_the_bound(n: usize) -> String {
    format!(
        "[SENSITIVE: a line of {n} B is over the 262144 B netconf's filter reads in one line; \
         it and what follows are hidden — allow_secrets() on the policy shows them]"
    )
}

/// **A line longer than the filter reads is not read** (0.8.0): it and everything after
/// it are one marker that says how long the line was, and what stands before it goes
/// out as it does alone. A secret after the long line goes with it, a second pass
/// changes nothing, and a text with such a line holds secrets.
#[test]
fn a_line_past_the_bound_and_what_follows_it_are_one_marker() {
    let first = "set system radius-server 192.0.2.1 secret \"$9$firstXYZ\"";
    let long = "x".repeat(MAX_LINE + 1);
    let input =
        format!("{first}\n{long}\nset system tacplus-server 192.0.2.2 secret \"hunter2\"\n");
    let out = r(&input);
    assert!(
        out == format!("{}\n{}", r(first), past_the_bound(MAX_LINE + 1)),
        "{out:.300}"
    );
    assert!(out.contains(REDACTED), "{out:.300}");
    assert!(
        !out.contains("firstXYZ") && !out.contains("hunter2"),
        "{out:.300}"
    );
    assert_eq!(r(&out), out, "not idempotent");
    assert!(contains_secrets(&long));
}

/// **Inside something secret, a line past the bound is the ordinary marker** (0.8.0), as
/// any line there is: in a secret element left open and in a private-key block. Anywhere
/// else, after a certificate block or after ordinary lines, it is the marker that gives
/// the line's length. Either way a second pass changes nothing.
#[test]
fn a_line_past_the_bound_inside_something_secret_is_the_ordinary_marker() {
    let long = "x".repeat(MAX_LINE + 1);
    for (before, hidden) in [
        ("<secret>", REDACTED.to_string()),
        ("<authentication-key>", REDACTED.to_string()),
        ("-----BEGIN RSA PRIVATE KEY-----", REDACTED.to_string()),
        (
            "-----BEGIN CERTIFICATE-----\nMIIBcertBody\n-----END CERTIFICATE-----",
            past_the_bound(MAX_LINE + 1),
        ),
        (
            "set system host-name r1\nset system location building b1",
            past_the_bound(MAX_LINE + 1),
        ),
    ] {
        let out = r(&format!("{before}\n{long}\nset system host-name r2"));
        assert!(
            out == format!("{}\n{hidden}", r(before)),
            "after {before:?}: {out:.300}"
        );
        assert_eq!(r(&out), out, "not idempotent after {before:?}");
    }
}

/// **A line of exactly the bound is read as any line is** (0.8.0): its secret is hidden
/// by the ordinary rules, and the line after it is read too.
#[test]
fn a_line_of_exactly_the_bound_is_read() {
    let tail = " secret \"hunter2\";";
    let line = format!("{}{tail}", "x".repeat(MAX_LINE - tail.len()));
    assert_eq!(line.len(), MAX_LINE);
    let input = format!("{line}\nset system host-name r1");
    let out = r(&input);
    assert!(
        out == format!(
            "{} secret {REDACTED};\nset system host-name r1",
            "x".repeat(MAX_LINE - tail.len())
        ),
        "{:.300}",
        out.trim_start_matches('x')
    );
}

/// The most elements the filter keeps open at once (0.8.0).
const MAX_OPEN: usize = 1024;

/// What the filter gives for the line that takes the elements open past [`MAX_OPEN`], and
/// all that follows it, outside anything secret.
fn past_the_open_bound() -> String {
    "[SENSITIVE: more than 1024 elements are open at once, the most netconf's filter keeps \
     track of; this line and what follows are hidden — allow_secrets() on the policy shows them]"
        .to_string()
}

/// `n` lines that each open one element.
fn opening_lines(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("<e{i}>")).collect()
}

/// **As many elements open as the filter keeps track of, and a line after them, go out as
/// they came** (0.8.0).
#[test]
fn as_many_open_elements_as_the_filter_keeps_and_a_line_after_them_pass_unchanged() {
    let input = format!(
        "{}\nset system host-name r1",
        opening_lines(MAX_OPEN).join("\n")
    );
    assert_eq!(r(&input), input);
}

/// **The line that opens one element more than the filter keeps track of, and everything
/// after it, are one marker** (0.8.0): what stands before it goes out as it does alone, a
/// secret after it goes with it, and a second pass changes nothing.
#[test]
fn the_line_past_the_open_elements_bound_and_what_follows_it_are_one_marker() {
    let lines = opening_lines(MAX_OPEN + 1);
    let input = format!(
        "{}\nset system radius-server 192.0.2.1 secret \"hunter2\"",
        lines.join("\n")
    );
    let out = r(&input);
    assert_eq!(
        out,
        format!(
            "{}\n{}",
            lines[..MAX_OPEN].join("\n"),
            past_the_open_bound()
        )
    );
    assert_eq!(r(&out), out, "not idempotent");
}

/// **The elements a line opens count while they are open** (0.8.0): a line that opens one
/// more than the filter keeps track of passes the bound, though it closes them all again.
#[test]
fn elements_opened_and_closed_on_one_line_count_while_they_are_open() {
    let line = format!(
        "{}{}",
        "<a>".repeat(MAX_OPEN + 1),
        "</a>".repeat(MAX_OPEN + 1)
    );
    assert_eq!(
        r(&format!(
            "set system host-name r1\n{line}\nset system host-name r2"
        )),
        format!("set system host-name r1\n{}", past_the_open_bound())
    );
}

/// **Inside something secret, the line past the open elements bound is the ordinary
/// marker** (0.8.0), as a line past the length bound is there: in a secret element left
/// open and in a private-key block. After a certificate block or ordinary lines it is the
/// marker that names the bound. Either way a second pass changes nothing.
#[test]
fn the_line_past_the_open_elements_bound_inside_something_secret_is_the_ordinary_marker() {
    let opened = "<a>".repeat(MAX_OPEN + 1);
    for (before, closing, hidden) in [
        ("<secret>", "</secret>", REDACTED.to_string()),
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----",
            REDACTED.to_string(),
        ),
        (
            "-----BEGIN CERTIFICATE-----",
            "-----END CERTIFICATE-----",
            past_the_open_bound(),
        ),
        (
            "set system host-name r1",
            "set system location building b1",
            past_the_open_bound(),
        ),
    ] {
        let out = r(&format!(
            "{before}\n{closing}{opened}\nset system host-name r2"
        ));
        assert_eq!(out, format!("{before}\n{hidden}"), "after {before:?}");
        assert_eq!(r(&out), out, "not idempotent after {before:?}");
    }
}

/// How long the filter may take on the inputs below, which are read in a fraction of
/// that, and took minutes while its time grew with the square of the input.
const LINEAR_TIME: Duration = Duration::from_secs(5);

/// The filter's output for `input`, which must come within [`LINEAR_TIME`].
fn redacted_in_linear_time(input: &str) -> String {
    let start = Instant::now();
    let out = r(input);
    let took = start.elapsed();
    assert!(took < LINEAR_TIME, "{} bytes took {took:?}", input.len());
    out
}

/// Guards that a run of `<` is not read as one element name from each `<` to the `>` (0.8.0).
#[test]
fn a_run_of_open_angle_brackets_is_read_in_linear_time() {
    let input = format!("{}>", "<".repeat(40_000));
    assert_eq!(redacted_in_linear_time(&input), input);
}

/// Guards that a run of `</` is not read to the next `>` from each `</` (0.8.0).
#[test]
fn a_run_of_closing_tag_starts_is_read_in_linear_time() {
    let inside_a_secret = format!("<secret>\n{}>", "</".repeat(131_071));
    assert_eq!(
        redacted_in_linear_time(&inside_a_secret),
        format!("<secret>\n{REDACTED}")
    );
}

/// Guards that the elements open around a line are not copied for every line (0.8.0): as
/// many open as the filter keeps, then many lines.
#[test]
fn deep_xml_over_many_lines_is_read_in_linear_time() {
    let input = format!("{}{}", "<a>".repeat(MAX_OPEN), "\n".repeat(30_000));
    assert_eq!(redacted_in_linear_time(&input), input);
}

/// Guards that the words of the blocks open around a line are not collected for every line (0.8.0).
#[test]
fn deep_text_blocks_over_many_lines_are_read_in_linear_time() {
    let input = format!("{}{}", "a { ".repeat(36_000), "\n".repeat(36_000));
    assert_eq!(redacted_in_linear_time(&input), input);
}

/// Guards that each secret statement does not walk past every tag after its value (0.8.0).
#[test]
fn many_statements_before_many_tags_are_read_in_linear_time() {
    let input = format!("{}{}", "secret a ## ".repeat(15_000), "<x>".repeat(15_000));
    assert_eq!(redacted_in_linear_time(&input), past_the_open_bound());
}

/// Guards that an end tag that names no open element does not search every open element on its
/// line (0.8.0).
#[test]
fn end_tags_that_close_nothing_are_read_in_linear_time() {
    let input = format!("{}{}", "<a>".repeat(20_000), "</b>".repeat(20_000));
    assert_eq!(redacted_in_linear_time(&input), past_the_open_bound());
}

/// Guards that an end tag that names no open element does not search every element open around
/// its line (0.8.0): as many open as the filter keeps, then many such lines.
#[test]
fn end_tags_that_close_nothing_over_many_lines_are_read_in_linear_time() {
    let input = format!("{}{}", "<a>".repeat(MAX_OPEN), "\n</b>".repeat(20_000));
    assert_eq!(redacted_in_linear_time(&input), input);
}

/// Guards that a line that closes an element deep among the open ones walks no more of them
/// than the filter keeps track of (0.8.0): one element, 10 000 inside it, then 10 000 lines
/// whose closing tag of the first goes with a secret's value took seconds.
#[test]
fn lines_closing_an_element_deep_among_many_open_ones_are_read_in_linear_time() {
    let input = format!(
        "<b>{}{}",
        "\n<a>".repeat(10_000),
        "\nsecret x </b>".repeat(10_000)
    );
    assert_eq!(
        redacted_in_linear_time(&input),
        format!(
            "<b>{}\n{}",
            "\n<a>".repeat(MAX_OPEN - 1),
            past_the_open_bound()
        )
    );
}

/// Guards that a line past the bound is not read (0.8.0): 16 MB of empty elements on one
/// line took half a minute.
#[test]
fn a_line_past_the_bound_is_hidden_in_linear_time() {
    let input = "<a/>".repeat(4 * 1024 * 1024);
    let out = redacted_in_linear_time(&input);
    assert!(out == past_the_bound(input.len()), "{out:.300}");
}
