// SPDX-License-Identifier: MIT OR Apache-2.0
//! Doc guard (0.5.1): the public functions, constants, types, traits and modules
//! the test finds in the crate's sources must appear by name in the shipped
//! contract doc (`docs/API.md`); enum variants, fields and trait methods are not
//! collected.
//! A surface change that skips the docs fails `cargo test` — the same fence
//! `tests/version.rs` puts around the changelog.
//!
//! The contract doc is the crate's own; nothing outside it is checked from here.

use std::collections::BTreeSet;
use std::fs;

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn ident_prefix(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// Whether `text` holds `name` as a whole identifier: with no letter, digit or
/// underscore directly before or after it, so a name inside a longer word does not
/// count.
fn mentions(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(word)
            && !text[at + name.len()..].chars().next().is_some_and(word)
    })
}

/// The name one entry of a `pub use` re-exports, with the path in front of it taken
/// off: `B`, or `C` for `B as C`. An entry that still holds a `::`, a `*` or a `{` is
/// a form the reader does not read, and is refused. `item` is the whole `pub use`, for
/// the messages.
fn reexported_name(entry: &str, item: &str) -> String {
    assert!(
        !entry.contains("::") && !entry.contains('*') && !entry.contains('{'),
        "src/lib.rs: the `pub use` reader does not read the form of the entry `{entry}`: {item}"
    );
    let name = entry
        .split_once(" as ")
        .map_or(entry, |(_, alias)| alias)
        .trim();
    assert!(
        !name.is_empty(),
        "src/lib.rs: a `pub use` without a name: {item}"
    );
    name.to_string()
}

/// The names the `pub use` items of `lib` re-export, each read up to its `;`: the last
/// name of its path, or every name in its braces, each the new name after `as` when
/// one is written.
fn pub_use_names(lib: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = lib;
    while let Some(i) = rest.find("pub use ") {
        rest = &rest[i + 8..];
        let end = rest
            .find(';')
            .unwrap_or_else(|| panic!("src/lib.rs: a `pub use` without a `;`: {rest}"));
        let item = &rest[..end];
        if let Some((_, braced)) = item.split_once('{') {
            let (inner, _) = braced.split_once('}').unwrap_or_else(|| {
                panic!("src/lib.rs: a `pub use` with a `{{` and no `}}` before its `;`: {item}")
            });
            for entry in inner.split(',') {
                let entry = entry.trim();
                if !entry.is_empty() {
                    names.insert(reexported_name(entry, item));
                }
            }
        } else {
            // The path is everything up to the last `::` before an `as`.
            let source_end = item.find(" as ").unwrap_or(item.len());
            let start = item[..source_end].rfind("::").map_or(0, |at| at + 2);
            names.insert(reexported_name(item[start..].trim(), item));
        }
        rest = &rest[end..];
    }
    names
}

/// Every root re-export/const/module, and every `pub fn/const/struct/enum/
/// trait/type` in the public modules.
fn pub_names() -> BTreeSet<String> {
    let lib = read("src/lib.rs");
    let mut names = pub_use_names(&lib);
    for line in lib.lines() {
        let l = line.trim_start();
        for p in ["pub mod ", "pub const "] {
            if let Some(r) = l.strip_prefix(p) {
                names.insert(ident_prefix(r));
            }
        }
    }

    for f in [
        "change.rs",
        "error.rs",
        "framing.rs",
        "junos.rs",
        "mock.rs",
        "policy.rs",
        "redact.rs",
        "rpc.rs",
        "russh_transport.rs",
        "session.rs",
        "transport.rs",
    ] {
        let t = read(&format!("src/{f}"));
        for line in t.lines() {
            let l = line.trim_start();
            // `pub const fn ` stands before `pub const `, and the first prefix that
            // matches is the only one read, so a const fn gives its own name.
            for p in [
                "pub fn ",
                "pub async fn ",
                "pub const fn ",
                "pub const ",
                "pub struct ",
                "pub enum ",
                "pub trait ",
                "pub type ",
            ] {
                if let Some(r) = l.strip_prefix(p) {
                    let name = ident_prefix(r);
                    if !name.is_empty() {
                        names.insert(name);
                    }
                    break;
                }
            }
        }
    }
    names
}

#[test]
fn every_public_name_is_in_the_contract_docs() {
    let names = pub_names();
    assert!(
        names.len() >= 100,
        "the extractor found suspiciously few names ({}) — is it broken?",
        names.len()
    );
    // The session's requests are `pub async fn`, and `all_deny` is a `pub const fn`;
    // both kinds must be collected by their names.
    for function in [
        "prepare_change",
        "confirm_commit",
        "commit_confirmed",
        "observe_host_key",
        "all_deny",
    ] {
        assert!(
            names.contains(function),
            "the extractor did not collect the function {function} — is it broken?"
        );
    }
    // The `pub use` reader is asked on its own: on a text that holds each form it
    // reads, and on `src/lib.rs` for two re-exports without braces, which the scan of
    // the modules finds too.
    let forms = "pub use one::Plain;\n\
                 pub use two::Original as Renamed;\n\
                 pub use three::{\n    First,\n    Second,\n};\n\
                 pub use four::{Kept, Inner as Outer};\n";
    assert_eq!(
        pub_use_names(forms),
        BTreeSet::from(["Plain", "Renamed", "First", "Second", "Kept", "Outer"].map(String::from)),
        "the `pub use` reader misread its own forms — is it broken?"
    );
    let reexported = pub_use_names(&read("src/lib.rs"));
    for name in ["PreparedChange", "NetconfSession"] {
        assert!(
            reexported.contains(name),
            "the `pub use` reader did not collect {name} — is it broken?"
        );
    }
    // One document, so no loop: clippy rejects a for-loop over a single element,
    // and that lint has broken this crate's CI before.
    let doc = "docs/API.md";
    let text = read(doc);
    let missing: Vec<&String> = names.iter().filter(|n| !mentions(&text, n)).collect();
    assert!(
        missing.is_empty(),
        "{doc} does not mention these public names: {missing:?} — \
         the contract doc must follow the surface"
    );
}
