# SPEC-filter — the policy and the read filter

**Spec version:** 0.1 (2026-12-06) · **Applies from:** netconf 0.8.0-rc4

This document specifies the two filters netconf carries: the policy, which decides what may be
changed, which configuration may be read and which commands may run, and the read filter, which
takes the device's secrets out of what comes back. It covers the terms, why the filter exists and
where it sits, the policy model, what is judged and what is refused, the read gate and the command
gate, the deliberate ways out, the read filter, and what the filter does not reach.

It stands on netconf alone: it points only to other documents of this specification and to public
sources, which are listed under References.

## 1. Scope and definitions

The policy covers the operations for the equipment; the raw request and closing a session ask
nothing of it. The read filter covers the answers, the diffs, the hello, the errors and what the
device said over SSH; the device's capabilities are made printable and not filtered.

- A **policy** is the caller's statement of what a session may change, read and run, and whether
  the device's secrets come through.
- A **rule** is one permission in a policy: a place in the configuration, whether it means that
  node or what lies below it, and the kinds of operation allowed there.
- A **grant** is a permission added to a policy: a named place at an access level, a sensitive
  tree to read, a command to run, or the device's secrets let through.
- The **floor** is the set of deletions no rule can allow.
- A **protected tree** is a top-level part of the configuration, such as `system`, `interfaces` or
  `protocols`, that the floor keeps from being deleted whole.
- A **sensitive tree** is a top-level part of the configuration that carries the device's
  authentication secrets and key material, and that the read gate keeps behind a read grant.
- A **payload** is a change the caller asks to load into the candidate configuration (RFC 6241).
- A **secret** is a value that gives access or is key material — a password, a key, a shared
  secret, a token — or that the read filter treats as one.
- The **marker** is the text the read filter leaves in place of a secret:
  «[SENSITIVE: hidden by netconf — allow_secrets() on the policy shows it]». It says that
  something is there, that it is hidden because it is sensitive, and how to read it.

## 2. Why the filter exists, and where it sits

Automation that can change anything will one day do so, through a payload built wrong, an empty
variable or the wrong device; `delete interfaces` is valid, and leaves the device unreachable.
netconf lets a program change network equipment without that program being trusted to do it
responsibly: whatever is wrong above ends up pointed at the network, and the network gets no second
chance. **The filter is not configuration; it is the product.**

**The protection sits below the thing that might be wrong.** The policy is bound to the session, and
the operations for the equipment ask it before anything is sent; the raw request does not, and
closing a session asks nothing. Binding another policy replaces it. **With no policy, those
operations permit nothing**: until the caller decides, netconf does nothing on its behalf.

**netconf gives the mechanism, never the policy.** It owns the model, the enforcement, the floor and
the read filter, and a library that decided the policy would be useless to anyone with a slightly
different need. The caller sets the policy in its own source; netconf reads none from a file, the
environment or the device. **A policy cannot be relaxed from outside**, because a policy that could
be changed from outside would not be a boundary.

## 3. The policy model

### 3.1 Rules: where and what

**Everything not expressly allowed is denied.** That is not a setting but where every policy
begins, and it keeps safe whatever the floor does not hard-block. A rule names a place as a path of
words, in which a word may stand for any one word (`interfaces * unit *`), says whether it means
**that node** or **what lies strictly below it**, and names the kinds of operation allowed there.
The difference between the node and what lies below it is the point: a rule that allows deletion
below a protocol does not allow deleting the protocol, so a caller can clean up inside without
being able to rip out.

Every verb the filter accepts is **adding or changing** (`set`, `insert`, `copy`, `annotate`,
`activate`, `protect`) or **removing** (`delete`, `deactivate`, `unprotect`, `rename`, `replace`,
`wildcard delete`). **Disabling a statement counts as removing it**, because it takes away the
statement's effect; lifting a protection is the step before deleting, and a rename removes its
source, so both count as removing too.

### 3.2 Named grants

A caller does not have to write paths for the common cases. A named grant adds the rules for a named
place at an access level: read only, read and write, or read, write and delete. The places are the
logical units of the interfaces, the interface descriptions, and what lies below each protocol,
never the protocol node itself, which other services share. **A place is named after where it sits,
never after why a caller wants it**, because the name has to outlive callers with other purposes.

### 3.3 The floor

**Under every policy but the open one, a whole protected tree cannot be deleted, whatever the rules
grant**: deleting, disabling or emptying it (`delete system`, `deactivate interfaces`) is refused
before any rule is asked, because precisely those lines make a device unreachable or unmanageable in
one second. The protected trees are netconf's list, or one the caller gives. A whole logical system
or tenant, one or all of them at once, cannot be deleted whatever the list holds, nor can one that
stands inside another, at every nesting depth; since one holds a
configuration of the same kind as the top level, what stands under it is judged as it would be at
the top level, and the trees on the list are protected inside it too, at every nesting depth: in
a tenant inside a logical system as in the logical system itself.

**The floor is deliberately narrow, so that it does not make the library useless.** Changes below a
protected tree pass when the rules allow them, and the floor does not block deleting a single
interface, which is often exactly what a caller wants. **The floor ignores letter case, where the
rules compare names exactly**: it is the one rule meant to hold on its own, and a floor that
refused `delete system` but not `delete System` would hold only because the default denial happens
to catch the other spelling. **Where the floor refuses, a word that is a prefix of a protected
tree's name is read as that tree**, since the device may read the shorter word as the tree, unless
the word is itself the name of a known top-level tree.

### 3.4 Four kinds of policy

| Kind | Changes | Reading | Commands beyond `show` | Floor | Secrets |
|---|---|---|---|---|---|
| ordinary | where a rule allows | open; a sensitive tree with a grant | with a grant | netconf's, or the caller's own | hidden unless granted |
| read-only | none, whatever is granted | as the ordinary policy | none, whatever is granted | no change passes | hidden unless granted |
| open | any path, up to its access level | everything | none at read only, with a grant at read and write, any at the widest level | none | shown |
| permits nothing | none | none, not even `show` | none | no change passes | hidden |

The **ordinary policy** is the one anyone starts from and adds grants to. The **read-only policy**
changes nothing whatever is added to it, as its name promises. The **open policy** grants one access
level on every path, with no rules, no floor, no read gate and no read filter: the filter is off,
deliberately, for a caller that needs everything. Open means that every tree is open at the access
level given, the sensitive ones among them: at the read-only level everything can be read, and
nothing can be changed. **The policy that permits nothing** is what a session without a policy has;
a caller binds it to say so out loud.

## 4. What is judged, and what is refused

### 4.1 What is judged is what is sent

**What the filter judges is exactly what is sent.** A payload is read line by line, every line is
judged before anything is sent, and the payload goes without its comments, so the device reads what
the policy judged. A filter for a configuration read is written out again from what was read, so
the gate and the device cannot disagree about it. A character the device reads as a line break and
the filter would not, such as a carriage return inside a line, is refused, because the line after
it would reach the device unchecked.

**A verb, a quote, a comment or a character the reading does not understand refuses the whole
payload, not just the line.** Skipping the line would send it unchecked, and that is not a gap in
the filter but the road around it. **A false refusal is preferred to a hole**, and it is never
mended by accepting more syntax, because accepting more widens what can get past. Only a double
quote quotes a value, and a single quote outside one is refused: read as text, it would split a
quoted phrase into words, and the policy would decide on a path nobody wrote.

### 4.2 What the filter cannot read

**Only the line form of a change, the Junos set format, is read.** The text and XML forms, and
loading a previous configuration whole, cannot be read into changes. **Deleting or replacing by
pattern** (`wildcard delete`, `replace`) cannot be judged either: the filter cannot know what a
pattern matches, and does not guess, so what is to be deleted is named path by path. All of these
need the open policy at its widest level. **Moving the context** (`edit`, `top`, `up`, `exit`) is
refused under every policy: the filter reads every line as a full path, and would judge a path the
device never touches.

**A policy that can change nothing does not touch the candidate.** It refuses loading and
committing, and also locking, unlocking, discarding and rolling back, which count as changes
because the candidate is shared: a lock shuts others out of it, and a discard throws away what they
had in it. It refuses a commit check too, which on this equipment confirms a pending confirmed
commit (SPEC-session).

### 4.3 Renaming and copying

A rename removes its source and writes its target; a copy writes its target. **Both ends of a
rename, and the target of a copy, are judged**, and since both write everything under the target, a
rule must let everything under it be set: a rule for the node alone would let a copy write what a
`set` of the same lines is refused. **A rename or a copy creates; it does not overwrite**: the
candidate is read first, and a target that is there already, or that an earlier line writes, stops a
payload in the line form under every policy. Overwriting what is already there has consequences that
are hard to foresee, so netconf does not do it: better safe than sorry. **When the candidate cannot
be read, the answer is no**, because no answer is not a «no».

### 4.4 Letter case

**The equipment's own keywords are lower case; names the user defined are compared as written.**
The verbs are accepted only in lower case, as the device reads them, and so are `logical-systems`,
`tenants`, `show` and the other keywords wherever a path or a command is judged by its words: one
in another case is refused rather than read as something else the device might accept. User-defined
names are compared exactly, because they are case-sensitive on the device: `policy-statement
EXPORT` and `policy-statement export` are two things, and a rule for one must not let the other
through. The floor and the read gate recognise their trees in any letter case, and the floor, as
the gate does on a display command, by a prefix of the name too; both do so only to refuse.

## 5. The read gate and the command gate

### 5.1 Sensitive trees need a grant, a diff does not

**Reading is open, except the sensitive trees** — `system`, `security`, `access`, `groups`,
`apply-groups` and `event-options` — which carry the device's authentication secrets and key
material; reading the whole configuration needs a grant on each. `snmp`, `protocols` and
`interfaces` are left out on purpose: an SNMP community is not sensitive in this sense, and the
other two are the working area, where the read filter takes care of any secret. The gate holds for
configuration reads and for the display commands that show configuration; `show system rollback`,
and reading the rescue configuration through `show system configuration rescue`, are held to it as
reads of the whole configuration. It recognises a tree in any case and, on a display command,
abbreviated (`show conf sys` reads `system`): refusing what might be a sensitive tree errs on the
safe side.

**The diff of the candidate comes whole, whatever the read grants are**, with the secrets hidden as
everywhere. A diff is what a change does and what the caller approves before a commit; a change that
could not be seen would be approved unseen. The candidate is shared, so the diff also shows what
others have left there.

### 5.2 Commands

**By default only the plain display command runs**: `show`, written in full and in lower case. It
runs under what the login is allowed on the device, and netconf does not try to replicate that.
Everything else (`request`, `clear`, `restart`) changes state and needs a grant, a prefix of whole
words compared as written; an empty grant grants nothing, because an empty string is exactly what a
missing configuration value becomes. Pipes go only on `show`, and only those that filter or format
what is shown; one that writes a file, messages users or keeps the command running is refused, and
so is any pipe not on that list.

**The form of a command holds for every policy**: one line of printable ASCII and tabs, every quote
closed, and no single quote or hash outside a quoted string in the command itself. A line break in a
command is a second command to the device, whoever sent it. The open policy at its widest level
lifts what a command may do, never how it is written.

## 6. The ways out

Three deliberate ways out exist. **Each is a choice the caller makes in its own source, and its
consequences are the caller's.**

| Way out | For | What it gives up | What still holds |
|---|---|---|---|
| the raw request | what netconf has no operation for | every gate: no policy is asked, also when none is bound, and the session does not know what the request did | the text is one request; the answer and any error are filtered as any other |
| own rules on an own floor | a caller that needs another floor | netconf's protected trees; an empty list protects none | default denial, the strict reading, both gates, the read filter, the floor on a whole logical system or tenant, one or all of them |
| the open policy | full control, chosen on purpose | the rules, the floor, the read gate and the read filter; at its widest level the unreadable forms, the patterns and any command | the access level, the form of the input, a rename or copy that does not overwrite, the filter on the SSH error stream |

**The open policy lifts what the caller is allowed to do, never the form**: that the input is well
formed holds for everyone. It is not a shortcut for a rule that was hard to write; under it netconf
runs without the feature it exists for.

## 7. The read filter

### 7.1 What is filtered, and what counts as a secret

**The read filter removes the secrets it recognises from what the device sends back**, unless the
caller's policy deliberately lets them through: from the answers, the raw request's too, the diffs,
the hello, the errors and what the device said over SSH; the list of what the device can do, its
capabilities, is made printable and not filtered. Configuration carries the device's own secrets,
and they would otherwise end up in a diff, a log or a backup. The same filter is offered to the
caller for text it holds itself.

A secret is recognised **by statement and context**: a name from a fixed list of the statements the
equipment keeps a secret in (`encrypted-password`, `authentication-key`, `secret` and others), where
a word that merely holds `key` or `password` is none, and where the name alone does not say it, its
context does. It is recognised **by form**: the equipment's hashed and obfuscated values (`$9$…` and
its kin), the body of a key block, the base64 of an SSH public key, the password in a URL. And the
equipment's own **`SECRET-DATA` mark** is a safety net for a secret the list does not know. Text is
read as XML writes it, so a secret written with character references is still found. A public key
block in RFC 4716 form is hidden whole: the lines between its `---- BEGIN SSH2 PUBLIC KEY ----` and
`---- END SSH2 PUBLIC KEY ----` lines, header lines included, go as the lines of a key block do, and
so does every line to the end of the text when it has no END line; the two marker lines stay.

| What | Hidden or shown | Why |
|---|---|---|
| passwords, shared secrets, authentication and pre-shared keys, tokens | hidden | they give access |
| hashed and obfuscated values | hidden; the form's tag stays | a secret by its form; the tag shows which form |
| private keys | hidden; the begin and end lines stay | a private key is always a secret |
| SSH public keys, a public key block on its own, a block with an unknown label | hidden | An SSH public key is not a secret. It is hidden all the same, because the filter was built that way: it lets through only the blocks labelled as certificates and hides every other block, and it hides the base64 of an SSH public key wherever it stands; in doubt, too much |
| the password in a URL | hidden; user, host and path stay | the value goes, the structure stays |
| a line marked `SECRET-DATA`, a certificate on it included | hidden | what the equipment marks a secret is one |
| certificates | shown | public, made to be shown |
| SNMP and BGP communities | shown, unless hashed or marked | useful, and readable on the device by anyone who can read its configuration |
| the NTP authentication key | not regarded as sensitive; hidden where it is written as a key | of the same kind as a community. It is written with the statement and in the forms of the keys that are secrets, and the filter hides it with them; that it is shown somewhere is no fault |
| look-alikes: the password policy, a key chain's name, a host key | shown | they hold no secret |

### 7.2 How a secret is replaced, and when it is not

**In doubt, the filter hides too much rather than too little**: a key block whose label it does not
know, or cannot read, is hidden. **The value is replaced and the structure kept wherever the filter
can tell the two apart**: the lines, the indentation, the statement name, the punctuation, the
banners and markers of a diff all stay, so the caller can still see that something is there and
which field changed, and a filtered diff still reads as a diff. Where it cannot, it takes more: the
safety net for lines the equipment marks as secret takes the whole value between the statement's
name and the mark, and a value that runs into a closing tag takes the tag. After a `\"` on a line
the filter does not know where a string ends, so the line is hidden from there on, whatever stands
on it, up to the closing tags the line ends in. **A second pass changes nothing in ordinary text**,
and text the filter does not touch goes out as it came in: the caller may filter again what the
session already filtered, a diff it stores for instance, and gets the same text back. On unusual
input a second pass can hide more than the first. A stored diff that was filtered twice then no
longer matches a fresh one, and the change is refused as drift. **Device text is filtered before it
is made printable**: once its control characters and line breaks are written out as escapes, they
are no longer the separators the filter reads by, and that order lets secrets through.

**A line longer than the filter reads is not read**: the filter holds many times a line while it
reads it, so a line may be at most 256 KiB long. Such a line and everything after it in the text
are replaced by one marker that says how long the line was, or, inside a secret block, by the
ordinary marker, as any line there is; what stands before it is filtered as any text is. The
filter carries what it reads from one line to the next and cannot know what an unread line opened
or closed, so hiding only the line could hide less than the filter would; hiding the rest cannot.
A session whose policy hides secrets refuses a reply that holds such a line, so the bound is not
reached in silence.

**The filter keeps track of at most 1024 elements open at once**: a line that closes an element
deep among them searches them, so with no bound the time could grow with the square of the text.
A `<name>` written as it is counts as one, also in text and inside quotes, until it is closed. The
line that takes the number past the bound and everything after it are replaced by one marker that
says so, or, where that line begins inside a secret block, by the ordinary marker, as for a line
past the length bound; below the bound nothing changes. A session whose policy hides secrets
refuses a reply and a diff in which the filter stopped there, so this bound is not reached in
silence either, and for a change built from a stored diff such a fresh diff is drift.

**The filter stops where its output would pass 128 MiB**: inside a secret block every line becomes
a marker, so the filtered text can be many times the text read. The line whose output would take
the filtered text past the bound and everything after it are one marker, chosen as for the other
two bounds, and a session whose policy hides secrets refuses a reply and a diff in which the
filter stopped there; for a change built from a stored diff such a fresh diff is drift.

**Only a deliberate choice lets secrets through**: the secrets grant on the ordinary or the
read-only policy, or the open policy; an error then carries the secrets its answer would. The policy
that permits nothing hides them even with the grant, and so does a session with no policy. **Some
text is filtered whatever the policy**: what the device writes on the SSH error stream, free text
that is also kept apart, bounded and never logged, and wiped where the transport keeps it
(SPEC-transport); what the device sent before a policy could be bound, in an error from setting up
the session; and a payload line quoted in a refusal.

## 8. What the filter does not reach

**The filter reads what is loaded, not what a commit puts into operation.** A commit takes the whole
shared candidate, with what others left there and what was loaded with the raw request. The change
flow that locks, shows the diff and commits only what was shown is the tool for this
(SPEC-session). A bare commit is not refused: where a tool for doing something safely exists,
netconf does what it is told, and states what the bare operation gives up. **The raw request is not
read**: no policy is asked, and the session does not know what the request did to the device.

**The read filter has known limits.** A secret written on the SSH error stream in a form the filter
does not know reaches the caller the text is handed to. A name of the caller's own that is also the
name of a statement that is a secret wherever it stands (`secret`, `token`) is not supported, a
community's name excepted: in the line form, and in the text form on one line, it is read as that
statement, and what follows it on the line is hidden. A secret element in XML is read as a leaf: one
that holds another element on the same line is hidden up to the first closing tag on the line, and
the text after it is not. Inside a device's error, a comment or a processing instruction inside a
secret element is read as text, and the element it stands in does not hide it. A password in a URL
is not hidden when it holds an `@` together with a `;`, a `,` or a `'`, or a character that cannot
stand unencoded in that part of a URL (a space, an ASCII control character, `/`, `?`, `#`, `"`,
`<`, `>`, `{`, `}`).

## 9. References

Inside netconf:

- SPEC-session — the change flow that shows a change before it is committed.
- SPEC-transport — the SSH error stream.

Outside netconf:

- RFC 6241 — Network Configuration Protocol (NETCONF)

## 10. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-12-06 | First version |
| 0.1 | 2026-12-14 | Corrected: what the safety net for marked lines takes |
| 0.1 | 2026-12-14 | Added: the longest line the read filter reads |
| 0.1 | 2026-12-15 | Added: a line is hidden from a `\"` on |
| 0.1 | 2026-12-15 | Corrected: what a second pass through the filter changes |
| 0.1 | 2026-12-15 | Added: the most open elements the read filter keeps |
| 0.1 | 2026-12-15 | Narrowed a known limit: a password in a URL holding ; , or ' is hidden |
| 0.1 | 2026-12-15 | A secret element inside a device's error is hidden |
| 0.1 | 2026-12-15 | The floor applies at every nesting level |
| 0.1 | 2026-12-15 | A public key block in RFC 4716 form is hidden whole |
| 0.1 | 2026-12-15 | Added: the most filtered text the read filter gives out |
| 0.1 | 2026-12-16 | A nested system is held by the floor at every nesting level |
| 0.1 | 2026-12-16 | Added reasons: a rename or a copy never overwrites, what the open policy opens, why an SSH public key is hidden |
