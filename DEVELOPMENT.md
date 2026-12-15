# Development

How netconf's code is laid out, and the rules a change has to follow. Several of the rules are
held by tests, named as the guard under the rule. A guard checks what is said beside it; where
that is only a part of the rule, the text says which part. What netconf is and how to use it is in
the [README](README.md) and under [`docs/`](docs/Home.md).

## Layout

| Path | What it is |
|---|---|
| `src/` | The crate. `lib.rs` is the root: `VERSION`, the modules and the re-exports. Each module is one area: `change` (compare-then-commit: `prepare_change`, `confirm_commit`), `error` (the error model), `framing` (RFC 6242 framing, end-of-message and chunked), `junos` (typed Junos helpers on the generic RPC layer), `mock` (`MockTransport`, an in-memory transport for tests), `policy` (`ConfigPolicy`, the configuration filter), `redact` (the read filter: redacting the device's secrets out of configuration and diff text), `rpc` (building and parsing NETCONF messages), `russh_transport` (the real SSH transport, feature `russh-transport`), `session` (`NetconfSession`: the hello, framing selection, generic RPC), `transport` (the `NetconfTransport` trait and the connect options); private: `wire` (what the device writes on the wire, read strictly) |
| `tests/` | Integration tests, one file per area; unit tests sit in `junos`, `wire`, `transport` and `russh_transport` |
| `docs/` | `API.md` is the contract; `Usage.md` is the guide, with the examples; `Filter.md` tells the filter rules in prose; `Home.md` says what the crate is; `Reviews.md` lists the reviews |
| `spec/` | The specification: what the crate is for, its principles and structure, and the choices with their reasons; it holds no code. `README.md` there is the index |
| `.gitea/workflows/`, `.github/workflows/` | CI on Gitea and on GitHub, with the same jobs in both |
| `deny.toml` | The `cargo deny` configuration: advisories, licenses, banned crates and sources |
| `.cargo/` | `config.toml` (crates.io for a bare `cargo publish`) |

## Fixed design constraints

- **netconf is narrow, and built for Junos.** A YANG model layer and a multi-vendor abstraction
  are non-goals; what is built is Junos and Junos Evo, beside the in-memory `MockTransport`. There
  is no connection pooling, no retry policy and no scheduler. This rule has no guard: it is read
  against the code.
- **The device password is the only authentication, and it is taken only as a
  `krypto::SecretString`.** SSH keys are not used, and netconf holds no private key. For the SSH
  login `RusshTransport` makes one transient copy, wiped when dropped (`Zeroizing`), and russh keeps
  its own while it logs in. `Auth` and `ConnectOptions` have no `Debug` and no `Clone`. The type
  system holds the first sentence; the rest has no guard: it is read against the code.
- **The configuration filter is default-deny, with an absolute floor, and it is not relaxed from
  outside.** A session without a policy permits nothing. Under every policy but `all_free`,
  `delete` of a protected top-level tree is refused; only the consumer's own source sets the floor
  aside, with `ConfigPolicy::new` (a floor of its own) or `all_free` (no filter). The raw `rpc` is
  the one deliberate way around the filter: no policy is asked, the text must be one request, and
  the reply is redacted. Guards: `nothing_is_permitted_without_a_policy` in `tests/junos.rs`, which
  fails when one of the six helpers it calls is not refused on a session without a policy, or when
  anything is sent, and
  `absolute_floor_denies_deleting_a_top_level_tree` in `tests/policy.rs`, which fails when `delete`
  of a tree of the default floor passes. Guards, for the lists: there,
  `the_protected_trees_are_the_ones_the_filter_document_lists` and
  `the_sensitive_read_trees_are_the_ones_the_filter_document_lists`, which fail when
  `DEFAULT_PROTECTED_ROOTS` or `SENSITIVE_READ_ROOTS` is not the list in `docs/Filter.md`, and
  `routing_is_the_only_known_tree_that_is_a_prefix_of_a_protected_one`, which fails when another
  name in `KNOWN_TOP_LEVEL_HIERARCHIES` is a prefix of a protected tree. The rest has no guard: it
  is read against the code.
- **Fail-closed.** What cannot be understood well enough to judge is refused, an unknown verb
  included, and what the filter judges is what is sent. Guard, for the unknown verb:
  `unknown_verb_gives_parse_error_not_silent_skip` in `tests/policy.rs`, which fails when a payload
  with one is parsed. The rest has no guard: it is read against the code.
- **The read filter redacts the device's secrets in what comes back: the value, never the
  structure.** This holds for the replies, `PreparedChange::diff` and the raw `rpc` reply alike,
  unless the policy has `allow_secrets` or is `all_free`. Guard, for `command`, `get_configuration`
  and the raw `rpc`:
  `what_the_device_returns_is_redacted_unless_the_policy_allows_secrets` in `tests/junos.rs`, which
  fails when a `$9$` password comes back as it was. Its time grows with its input. Guards, for
  eight inputs whose time grew with their square:
  `a_run_of_open_angle_brackets_is_read_in_linear_time`,
  `a_run_of_closing_tag_starts_is_read_in_linear_time`,
  `deep_xml_over_many_lines_is_read_in_linear_time`,
  `deep_text_blocks_over_many_lines_are_read_in_linear_time`,
  `many_statements_before_many_tags_are_read_in_linear_time`,
  `end_tags_that_close_nothing_are_read_in_linear_time`,
  `end_tags_that_close_nothing_over_many_lines_are_read_in_linear_time` and
  `lines_closing_an_element_deep_among_many_open_ones_are_read_in_linear_time` in
  `tests/redact.rs`, which fail when one of them takes five seconds or more.
- **The NETCONF layer is written against the `NetconfTransport` trait, and the transport owns
  time.** Only `src/russh_transport.rs` uses russh. `NetconfSession` keeps no clock:
  `RusshTransport` enforces the time limits, `MockTransport` does not. The session sends one
  request at a time, and none on top of one that got no answer; the framing is chosen from the
  capabilities the hello announces. Guards: `after_a_timeout_the_session_sends_nothing_more` in
  `tests/session.rs`, which fails when a request after one that timed out is not refused,
  `a_call_given_up_while_it_waits_leaves_its_request_unanswered` there, which fails when a call
  after one whose future was dropped while it waited is not refused before anything is sent, and
  `both_1_1_negotiates_chunked`, which fails when a hello that announces 1.1 does not give chunked
  framing. The rest has no guard: it is read against the code.
- **Compare-then-commit: what is committed is exactly what the operator saw, or nothing.**
  `confirm_commit` commits only when a fresh diff equals the approved one, compared as the device
  wrote it; a change rebuilt with `PreparedChange::from_diff` is compared with the fresh diff
  filtered under the session's policy, and under a policy that lets secrets through also with the
  fresh diff as it is, so both a stored `diff` and a stored `redacted_diff()` match there. On
  drift it discards and unlocks. Guard: `drift_between_review_and_commit_aborts` in
  `tests/change.rs`, which fails when a diff that drifted is committed.
- **The SSH policy is chosen per device, never globally, and russh's crypto backend is ring.**
  russh is taken with `default-features = false`, since its defaults bring in aws-lc-rs, and
  `deny.toml` bans `aws-lc-rs` and `aws-lc-sys`. The `rsa` crate comes in only through russh's RSA
  host-key support, where it verifies a device's host key; no RSA private-key operation runs.
  Guards: `rsa_is_never_a_direct_dependency` in `tests/rsa_fence.rs`, which fails when a line of
  `Cargo.toml` begins `rsa ` or `rsa=`, and `our_own_code_never_calls_rsa`, which fails when a
  `.rs` file under `src/` contains `use rsa` or `rsa::`. The aws-lc ban is checked by the `deny`
  job in CI. That the policy is per device has no guard: it is read against the code.
- **Logging goes through the `tracing` facade, and the consumer attaches the subscriber.** netconf
  writes nothing to standard output or standard error itself, and its events are part of the
  contract (below). Guard, in part: the event tests in `tests/ssh_policy.rs`, run with
  `russh-transport`, such as `a_refused_connect_is_one_log_line`, which fails when a refused
  `connect` logs anything but one `ssh_connect_refused` with its fields.
- **No `unsafe`, and no public item without a doc comment:** `src/lib.rs` has
  `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`. The compiler holds both.
- **The SSH transport is optional:** the feature `russh-transport`, off by default. Without it the
  crate builds without russh and tokio; CI lints and tests both ways. netconf's own dependency on
  zeroize comes with the feature too, but zeroize is built either way, through krypto. That a build
  without the feature leaves russh and tokio out has no guard: it is read against `Cargo.toml`.
- **The Rust version is `rust-version` in `Cargo.toml`, and every CI job uses exactly that one.**
  The jobs run on `ubuntu-latest`, in the `rust:1-trixie` container. Guard: the CI step «Use the
  Rust the crate asks for», which fails when `rustc` is not that version once it is installed.

## Input

**Input is validated before it is used,** fail-closed; unknown values and verbs are refused.
`docs/API.md` states this rule at its top, for type, length, range and character set; length is
bounded only where the next paragraph says. There is no guard for the rule as a whole: it is read
against the code, and the checks (`check_target`, `Timeouts::validate`, the commit comment,
`parse_set_payload`) have tests of their own.

**An input a change adds gets an upper bound, an error that says when it is hit, and a line in
`docs/API.md`.** Refused past a bound today: a message from the device over `DEFAULT_MAX_MESSAGE`
(64 MiB) or in more than `MAX_CHUNKS` chunks, a chunk size of more than ten digits, a reply whose
errors gather more than 1 MiB of the device's text, a fixed cost per error and per entry, and the
names and a fixed cost of the elements that open inside an error's fields, a commit history in one
reply that holds more than 1 MiB of the device's text and names and a fixed
cost per entry and per field, a hello whose elements and capabilities hold more than 1 MiB of names
and text and a fixed cost per element and per capability, a reply that holds a line longer than
256 KiB, the most the read filter reads in one line, when the policy filters (wherever else the
filter meets such a line, it and everything after it are one marker), a reply or a diff with more
than `MAX_OPEN_ELEMENTS` (1024) elements open at once, the most the read filter keeps track of,
when the policy filters (a `<name>` written as it is counts as one, also in text and inside quotes,
until it is closed; wherever else, the line that passes the bound and everything after it are one
marker), a reply or a diff whose filtered text would pass `MAX_FILTERED` (128 MiB), where the read
filter stops, when the policy filters (wherever else, the line whose output would pass the bound
and everything after it are one marker), a commit comment over
`MAX_COMMIT_COMMENT` characters, a confirm timeout outside 1 to 65535 minutes, port 0, and
`Timeouts` with a ceiling outside one to ten minutes. Capped, and the text says so: the device's
stderr at 4096 bytes a session, the login banner at 4096 bytes, and what it sends after the close
at `DEFAULT_MAX_MESSAGE`. Among inputs with no length limit: the host and the
username (checked for being empty and for control characters, the host for whitespace too), a set
payload, a filter, a command and the raw `rpc` request. Guards, for the message size, the chunk
count, the chunk size, the errors of one reply, the commit history of one reply, the hello, the
line the read filter reads, the elements open it keeps track of, the filtered text it gives out
and the commit comment:
`chunked_over_max_gives_protocol`, `eom_without_terminator_over_max_gives_protocol` and
`a_whole_eom_message_over_max_gives_protocol` in `tests/framing.rs`, which fail when a decoder
lets a chunk or a message past the cap it was given through (they set a small cap; the 64 MiB
value has no guard);
`a_message_in_too_many_chunks_gives_protocol` there, which fails when a message in more than
`MAX_CHUNKS` chunks is not refused; `a_chunk_size_of_more_than_ten_digits_is_refused_at_once`
there, which fails when a chunk size of eleven digits is not refused before its line feed;
`the_text_the_errors_of_a_reply_gather_is_bounded` and `what_the_errors_of_a_reply_hold_is_bounded`
in `tests/rpc_error.rs`, which fail when a reply whose errors reach the bound, by their text or by
the fixed cost per error and per entry, is not refused as `Protocol`;
`what_one_hello_holds_is_bounded` there, which fails when a hello past the bound, by nested open
elements or by very many capabilities, is not refused as `Protocol` with the bound's text, or an
ordinary hello is not read as before; `commit_history_refuses_a_history_past_the_bound` in
`tests/junos.rs`, which fails when a history past the bound through many empty elements is not
refused as `Protocol`, or when 50 ordinary entries are not read as before;
`a_reply_with_a_line_past_the_filters_bound_is_refused_unless_secrets_are_allowed` there, which
fails when a reply with a line one byte past the bound is not refused as `Protocol` with the
bound's text and the filter's marker in place of the line, for `get_configuration` and the raw
`rpc`, or is not returned whole under `allow_secrets`;
`a_line_past_the_bound_and_what_follows_it_are_one_marker` in `tests/redact.rs`, which fails when
a line one byte past the bound and what follows it are not one marker with the line's length, or
a second pass changes it;
`a_line_past_the_bound_inside_something_secret_is_the_ordinary_marker` there, which fails when
such a line in a secret element left open or a private-key block is not the ordinary marker, or
after a certificate block or ordinary lines is not the marker with the line's length, or a second
pass changes either; `a_line_of_exactly_the_bound_is_read` there, which fails when a line of
exactly the bound, or the line after it, is not read as any line is;
`a_line_past_the_bound_is_hidden_in_linear_time` there, which fails when 16 MB on one line takes
five seconds or more;
`a_reply_past_the_filters_bound_on_open_elements_is_refused_unless_secrets_are_allowed` in
`tests/junos.rs`, which fails when a reply with 1025 elements open is not refused as `Protocol`
with the bound's text and the filter's marker in place of the line that passes it, for
`get_configuration` and the raw `rpc`, or is not returned whole under `allow_secrets`;
`compare_refuses_a_diff_past_the_filters_bound_on_open_elements` and
`prepare_change_refuses_a_diff_past_the_filters_bound_on_open_elements` in `tests/change.rs`, which
fail when a diff of 1025 lines `description "<cust-N>";` is not refused with the bound's text, or
`prepare_change` does not discard and unlock after it;
`the_line_past_the_open_elements_bound_and_what_follows_it_are_one_marker` in `tests/redact.rs`,
which fails when the line that opens the 1025th element and what follows it are not one marker, or
a second pass changes it;
`as_many_open_elements_as_the_filter_keeps_and_a_line_after_them_pass_unchanged` there, which fails
when 1024 elements open and a line after them are not read as before;
`lines_closing_an_element_deep_among_many_open_ones_are_read_in_linear_time` there, which fails when
one element, 10 000 inside it and 10 000 lines that close the first take five seconds or more;
`filtered_text_of_exactly_the_bound_is_unchanged`,
`the_line_past_the_filtered_bound_and_what_follows_it_are_one_marker`,
`the_line_past_the_filtered_bound_inside_something_secret_is_the_ordinary_marker` and
`a_second_pass_over_the_filtered_bound_changes_nothing` in `src/redact.rs`, which fail when
filtered text of exactly the bound is not given out as before, the line whose output passes it and
what follows it are not one marker, that marker is not the ordinary one inside something secret,
or a second pass changes it (they set a small bound; the 128 MiB value has no guard); and
`a_commit_comment_is_at_most_512_characters` in
`tests/junos.rs`, which fails when a comment over the limit is not refused, or is sent.

**No input makes the crate panic.** `src/error.rs`, `src/framing.rs`, `src/rpc.rs` and
`docs/API.md` state it, each for its part: malformed input, the de-framer and the parser. Guards,
for single cases: `chunked_hostile_chunk_size_gives_protocol_not_panic`
in `tests/framing.rs` and `malformed_xml_is_protocol_error` in `tests/rpc_error.rs`, which fail when
a hostile chunk size or an unfinished reply panics or is accepted. For the read filter,
`a_second_pass_changes_nothing_on_generated_input` in `tests/redact.rs` runs four thousand inputs
from a generator with a fixed seed through it, and fails when one panics, or when a second pass
changes the output or `contains_secrets` finds a secret in it. There is no corpus, and the rule as
a whole has no random-input guard: it is read against the code.

## Answers

**An error names what failed.** `NetconfError` has three branches a consumer tells apart without
parsing text, `Transport`, `Protocol` and `Device`, and variants of their own for a timeout, a
refused request, the outcomes around a commit, a partial failure or a failed cleanup, a failed
close, and an error with what the device wrote on stderr around it; §8 of `docs/API.md` gives each
text. Guards, for the text: `every_branch_names_itself` in
`tests/error_text.rs`, which fails when the text of a `Protocol`, `Policy`, `Timeout`, `Transport`,
`Device` or `ChangedSinceConfirmed` error does not begin with its prefix, and
`the_detail_survives_the_prefix`, which fails when the detail of a `Protocol` or `Policy` error,
or the `op` of a `Timeout`, is dropped from its text.

**No log event carries a secret the crate can recognize, and an error carries the device's
content redacted like a reply.** No event carries configuration or diff content, or the text the
device writes on stderr. An error carries what the device said in fields of its own, through the
same filter as a reply, so under `allow_secrets` or `all_free` it holds the secrets the reply
would. Device text is made printable before it goes into an error's text or a log line. Guards,
in part: `error_info_is_redacted_like_the_rest` and
`a_protocol_error_from_a_public_parser_carries_the_document_redacted` in `tests/rpc_error.rs`,
which fail when a `$9$` value reaches the `info` of an `<rpc-error>`, or the document a public
parser's `Protocol` error carries; `the_log_does_not_carry_what_the_device_wrote_on_stderr` in
`tests/russh_loopback.rs`, which fails when the `netconf_subsystem_stderr` event carries the text.

## The public surface

**`docs/API.md` is the contract, and its version is a floor.** The authoritative source is
`src/lib.rs` and `CHANGELOG.md`; on divergence the code wins. The version at the top is the lowest
netconf the contract describes: it is raised only when the public surface itself changes, to the
crate version at that moment, and it is never ahead of `Cargo.toml`. Guard:
`every_public_name_is_in_the_contract_docs` in `tests/docs.rs`, which fails when a name it collects
is not in `docs/API.md`: the `pub use` lists and the `pub mod` and `pub const` lines of
`src/lib.rs`, and the `pub fn`, `pub async fn`, `pub const fn`, `pub const`, `pub struct`,
`pub enum`, `pub trait` and `pub type` lines of the eleven module files it names. It collects no
enum variants, fields or trait methods. Guard, for the floor:
`the_contract_floor_is_not_ahead_of_the_crate` in `tests/repository.rs`, which fails when one of
the four places at the top that state it (the title, «is the LOWEST», «onwards» and «where the
public surface last changed») is missing or is not a whole version, when they do not all say the
same version, or when that version is ahead of the crate's. No test checks what the document says
about behaviour: that is read against the code.

**The log events are part of the contract,** in the logging section of `docs/API.md`. Guard, in
part: the event tests named above check the name and fields of what they capture; no test compares
the events with the document.

**A `#[non_exhaustive]` type can grow in any release,** among them `NetconfError`,
`TransportError`, `ParseError` and `Scope`. Guard, for `ParseError` only: the `compile_fail`
doctest in `src/policy.rs`, which fails when a `match` on it without a wildcard arm compiles; it
runs with `cargo test --locked --doc`.

**Code examples live in `docs/Usage.md`; the README has two.** In `src/`, the only example in a doc
comment is the pair on `ParseError` in `src/policy.rs`; `src/redact.rs` shows a redacted diff, as
text. No test compiles the examples in the README or the guide. This rule has no guard: it is read
against the code.

## Dependencies

`Cargo.lock` is committed, and CI lints, tests and documents with `--locked`. The `deny` job runs
`cargo deny check` against `deny.toml`, with every feature on: advisories (yanked crates refused,
and an unmaintained crate anywhere in the tree), a license allow list, banned crates (`aws-lc-rs`,
`aws-lc-sys`) and sources. `Cargo.toml` gives the reason beside the dependencies that need one:
russh is taken with `default-features = false`, and krypto comes from crates.io as published, with
no `path` and no `registry`.

**A new crate gets a row in `THIRD_PARTY_LICENSES.md`.** Guard: the tests in
`tests/third_party.rs`, which fail when a crate in `Cargo.lock` has no row, a row names a crate
that is not in `Cargo.lock`, a row has no license, or a crate is listed twice.

**Dependencies come from crates.io only.** `deny.toml` allows no other registry and no git source,
and `publish = ["crates-io"]` and `.cargo/config.toml` send the crate to crates.io only. Guard, for
the sources: the `deny` job in CI.

## Language, changelog and commits

- Everything in the repository is in English: code and names, comments, documentation,
  `CHANGELOG.md` and commit messages.
- Every change has an entry in `CHANGELOG.md`, in the same commit: a bullet that begins with its
  date, under the heading of the version being built, and it says in a few lines what changed for
  the one who uses netconf. A change that breaks an existing use is marked **Breaking**. The
  heading gets its date at the release, a release candidate's too, and the final release says
  which candidates it takes in. Older entries have other forms.
- An entry that is written is not rewritten. When a later change overtakes it, the new entry says
  so and refers back.
- An entry refers to nothing outside netconf: no case or issue numbers and no other systems.
- The documentation says what the code does, and no more. The repository carries no notes on the
  state of the work: nothing in it says what has been run or what is left to do. The Status section
  of the README says how mature the crate is, which is another thing.
- A commit message is short and names nothing outside the crate.
- The developer approves every changelog entry and every commit message before the commit is made.

## Reviews

A review of netconf is added to `docs/Reviews.md` with its date, reviewer, version and kind, and
its reviewer is named in the Reviews section of `README.md` and `docs/Home.md`.

## Versions and comments

- The version is written in `Cargo.toml`, and `CHANGELOG.md` has a heading for it; the code
  derives it from there, `VERSION` being `env!("CARGO_PKG_VERSION")`. Guards:
  `changelog_has_an_entry_for_the_current_version` in `tests/version.rs`, which fails when
  `CHANGELOG.md` has no `## [<version>]` heading, and `version_constant_mirrors_cargo_toml`, which
  fails when `VERSION` is not the version in `Cargo.toml`. Written by hand, and held by tests in
  `tests/repository.rs`: `the_dependency_lines_name_this_version`, which fails when a line
  beginning `netconf = ` in `README.md` or `docs/Usage.md` does not name `major.minor` of the
  version (the whole version for a pre-release), when a `krypto` line there does not name the
  requirement in `Cargo.toml`, or when the README has fewer than two such `netconf` lines, the
  guide fewer than one, or either no `krypto` line; `security_md_names_this_version`, which fails
  when the table in `SECURITY.md` is not the two rows `major.minor.x` yes and `< major.minor` no;
  `the_contract_floor_is_not_ahead_of_the_crate`, which fails on the floor of `docs/API.md`, as
  under «The public surface»; and `the_rust_version_comment_matches_rust_version`, which fails
  when the comment lines directly over `rust-version` in `Cargo.toml` do not contain that version.
- Every `.rs` file in `src/` and `tests/` starts with its SPDX line,
  `// SPDX-License-Identifier: MIT OR Apache-2.0`. Guard:
  `every_source_file_starts_with_its_spdx_line` in `tests/repository.rs`, which fails when a `.rs`
  file under `src/` or `tests/` does not begin with that line, or when it finds fewer than 20
  of them.
- A doc comment or comment marks the version in which a behaviour is new or changed: `(x.y.z)`.
  This rule has no guard: it is read against the code.
- A comment is in English. A new one says in a sentence or two what the thing is, and why when that
  is not obvious, with no status and no history; many existing comments are longer and tell what
  the code did before. This rule has no guard: it is read against the code.

## Tests

- CI runs, the same in both workflow files:
  - in the `build-test` job: `cargo fmt --all --check`,
    `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked --all-targets`,
    `cargo test --locked --doc` (the doctests, which `--all-targets` skips),
    `cargo test --locked --all-targets --features russh-transport`,
    `cargo clippy --all-targets --locked --features russh-transport -- -D warnings` and
    `cargo doc --locked --no-deps --all-features` with `RUSTDOCFLAGS` set to `-D warnings`;
  - in the `deny` job: `cargo deny check`, with a pinned cargo-deny checked against its SHA-256.
- Each point of a change gets one simple test of its own.
- A new rule the code is to hold gets a test that fails when the rule is broken.
- CI runs on a push to `main` and on pull requests. `.gitea/workflows/ci.yml` and
  `.github/workflows/ci.yml` run the same jobs with the same steps but the checkout; the GitHub file
  also has a `permissions` block. Guard: `both_ci_files_run_the_same_steps` in
  `tests/repository.rs`, which fails when the two files differ once blank lines, comment lines,
  every checkout step and the top-level `permissions:` block are left out of both, or when only
  one of the two exists. Where neither exists, which is the published crate, it is skipped.
