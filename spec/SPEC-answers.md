# SPEC-answers — failures, outcomes, bounds and logging

**Spec version:** 0.1 (2026-12-06) · **Applies from:** netconf 0.8.0-rc4

This document specifies what netconf tells the caller: the three kinds of failure and the refusals
of its own, the outcomes told apart by what happened at the device, how the device's content travels
with an answer, how input is validated and bounded, what the log carries, and which kinds of answer
may grow.

It stands on netconf alone: it points only to other documents of this specification and to public
sources, which are listed under References.

## 1. Scope and definitions

netconf executes and reports; the caller decides. The caller holds the whole logic and can decide
well only when it is told the truth, so every call ends in an answer that says what happened, in a
form the caller can act on without reading text.

- An **answer** is what a call gives the caller: a result, or a failure. Elsewhere in this
  specification a request's answer is the device's reply to it; such a reply is part of what an
  answer here carries.
- A **failure** is an answer that says the call did not do what was asked, and why.
- An **outcome** is what a failure says happened at the device: whether anything was sent, and
  whether a change took effect.
- The **device's content** is anything the device sent that an answer carries: a reply, a diff, the
  part of a message it left incomplete, what it said over SSH.
- A **bound** is a fixed limit on how much an input may hold, or how far it may range.
- An **event** is a structured record netconf emits for the log.

## 2. Three kinds of failure

### 2.1 The network, the conversation, the device

**A failure is one of three kinds, told apart without reading text: the network failed, the two
sides spoke wrongly, or the device said no.** The first is the connection: it could not be made, it
broke, or the device ended it. The second is the conversation: a message could not be framed or
parsed, the hello could not be used, an answer did not belong to its request. The third is the
device answering with an error. They are three different decisions for the caller, so each is a kind
of its own, and the text of each also begins with its kind.

**A time limit that ran out is a kind of its own.** It names the limit that ran out and its value,
what was going on as far as that is known, such as connecting, sending or waiting for an answer, and
through a session the request it cut off. When the limit is the session's lifetime, it is routing,
not a network failure: the next task opens a new session.

### 2.2 Refusals by netconf itself

**A refusal by the policy is a kind of its own.** A request the session refuses under its policy, or
under a rule of form that holds under every policy, such as how a command or a commit comment is
written, is not sent (SPEC-filter). **A refusal of the caller's own connection options is a kind of
its own among the connection failures**: options that cannot be used, such as a host key pin of the
wrong form, an SSH policy that breaks its rules, time limits outside their range or an empty host,
are refused before anything is sent, and the text says the options cannot be used. The refusals that
keep the conversation in step, a raw request that is not one request and every request on a session
that is out of step (SPEC-session), are of the kind for the two sides speaking wrongly; nothing is
sent for them either.

### 2.3 What a failure carries to act on

**A failure carries the facts the caller needs to act on it, from the attempt that broke.** A
negotiation that finds no common algorithm carries what the device offered: against an old device
"negotiation failed" is useless, while what it offered is immediately actionable. A refused host key
carries the key the device presented in the handshake that broke, when one was seen, so the evidence
is not what answered when asked again. A refused login carries the methods the device named, and
whether it accepted the password and asks for more (SPEC-transport). The device's error carries
every field it sent, up to the bound on what the errors of one reply may hold; for some of the
standard error tags of RFC 6241 a plain explanation is added, and the device's own words are always
kept.

## 3. Outcomes told apart by what happened at the device

**Around a commit and in the change flow, a failure says what happened at the device**, since that
is what the caller has to act on. The outcome follows from whether a request went out and what came
back, never from the text of an error.

| Outcome | What it tells the caller about the device |
|---|---|
| Nothing was sent | The refused request did not go out, and changed nothing at the device. |
| The change is live, and a later step failed | The commit went in; a step after it did not. |
| The outcome is unknown | A commit was sent, and no answer that could be read came back. |
| Clean-up failed | A step failed, and so did the discard or the unlock after it. |
| A failure with the answers gathered before it | Some requests went through before one failed. |

**A live change is reported as live.** When the device answered the commit without an error and a
step after it failed, such as the unlock, nothing is discarded, and the device's answer to the
commit goes with the failure.

**An unknown outcome is reported as unknown.** The device has not said whether the commit took
effect, and the session it was sent on sends nothing more (SPEC-session). The device's commit
history, read on a new session, says what it holds: netconf reads what the device holds and judges
nothing. A commit the session refused before sending it is the plain refusal, since nothing went
out.

**A failed clean-up is reported beside the failure it followed**, each failed step by name, so the
caller knows the change may still be loaded, or the candidate locked.

**Answers that came are not lost with a failure.** When an operation of several requests fails after
some went through, the device's answers to the steps that changed the candidate or its lock, the
lock, the load, the discard and the unlock, go with the failure in the order they were sent; the
answers to reads are not carried. The two ways the change flow stops on purpose, a drift and a
withheld confirming commit, commit nothing, and each carries what changed (SPEC-session).

## 4. The device's content

### 4.1 Never swallowed, always filtered

**What the device said goes with every answer, a failure included, through the same filter as a
reply** (SPEC-filter). A failure carries the device's content in places of its own beside the
explanation, so the caller can take it out as data: a reply that could not be read, the diff that
drifted, the part of a message cut off by a timeout or a closed connection, what the device said
over SSH. Of a message cut off in chunked framing it carries the content without the chunk
framing, so that part passes the filter as a finished answer does. Its secrets are replaced unless
the policy lets them through, as in a reply; before a policy is bound, while connecting and in the
hello, it is always filtered. The device's error is kept whole, up to the bound on what the errors
of one reply may hold: every field, every other error and warning of the same reply, the children
netconf has no field for, and the rest of the reply when it holds more than an acknowledgement. A
field the device sends twice is kept, not overwritten, and bytes of an answer, or of a message cut
off, that are not valid UTF-8 are written out, so nothing the device sent is lost on the way.

### 4.2 Filtered before it is made printable

**Device text is filtered first and made printable after**, before it goes into an error's text or a
log line. Made printable, every control character is written out as an escape, so the text stays on
its line and shows what it holds. The other order has let secrets through: written out first, a
control character after an obfuscated value moved where the filter saw the value end, and the rest
of the value went out.

### 4.3 The SSH error stream

What the device writes on the SSH error stream is often the only text that says why something is
wrong with the subsystem itself. It is free text, and it is treated as sensitive: **kept apart from
the answers, filtered as one text on every way out whatever the policy, bounded, and never written
to a log as text.** It is filtered together with what the device wrote before it, so a secret
written a line at a time is caught as one, and is made printable after. At most 4096 bytes of it are
kept in a session, enough to carry an explanation and too little for a device that floods it to fill
memory, and the text says so when more came. The text the transport keeps is wiped when the
transport is dropped. Each piece is handed over once, to the one it concerns (SPEC-transport), such
as with a time limit that ran out, on the caller's asking after a request, or at the close. The
filter takes what it knows the shape of: a secret written there in a form it does not know reaches
the caller the text is handed to.

### 4.4 Exactly what failed, and what is missing

**A message says exactly what failed**: which operation, which step, which request. A time limit
names the request it cut off, a failed clean-up names each step that failed, a session out of step
names the request that got no answer, and a refusal names the rule it applied.

**A real failure and missing information are two different things, and are reported as such.** A
field the device left out of its error is reported as absent, and one it sent empty as present and
empty; a missing message identifier and a session identifier that is not a number are absence, not
failure (SPEC-session). When a piece of information beside an answer cannot be fetched, its failure
goes with the answer, not in place of it: a withheld confirming commit is reported as withheld even
when the diff that shows why could not be fetched. Absence is not emptiness either: an answer that
should hold a diff and holds none is a failure, since it does not say what the diff is.

## 5. Input and bounds

**Every input a device or a caller controls is validated before it is used**, and what the filter or
the reading of the conversation cannot read is refused, never skipped. **A value out of range is
refused, never adjusted**: time limits outside their frame, a confirm time outside the range the
vendor documents, a commit comment that is not one line of printable ASCII and tabs. Each refusal
says what was given and what is allowed, and nothing is silently clamped or trimmed.

**The caller's input is held to its form, and the commit comment to a length as well**: at most 512
characters, since the equipment takes a comment of up to 512 bytes on one line, and in printable
ASCII a character is a byte.

**What the device sends is held to fixed upper bounds**: each message on the NETCONF stream, the
number of chunks one message may come in, what the errors of one reply may hold, what the commit
history of one reply may hold, what the elements and capabilities of its hello may hold, the length
of a line the read filter reads, the number of elements open at once the read filter keeps track
of, the text it writes on the error stream, its login banner, and what it sends after the close.
Reaching a bound is never silent. A message past it, a reply whose errors or commit history hold
more, a hello that holds more, or a reply with a longer line or more elements open at once when the
policy hides secrets, is refused as a failure of the conversation that says so, with what the
device sent beside it, and so is a diff with more elements open at once; the error stream, the
banner and the data after the close, which netconf only carries along, are cut, and the text says
how much was kept. Wherever else the filter meets a longer line, or the line that takes the
elements open past its bound, that line and everything after it are hidden, and outside a secret
block the marker says how long the line was, or that more elements were open at once than the
filter keeps track of. An element counts as open from a `<name>` written as it
is, also in text and inside quotes, until it is closed. The bound
on chunks exists because what the de-framer keeps to track the chunks would otherwise grow past the
bound on the message itself, the bound on a line because the filter holds many times a line
while it reads it, and the bound on open elements because a line that closes one deep among them
searches them. The read filter also stops at 128 MiB of filtered text, because inside a secret
block every line becomes a marker: the line whose output would pass the bound and
everything after it are hidden, and a reply or a diff in which the filter stopped there is refused
when the policy hides secrets.

**A reply larger than the bound on a message cannot be read.** NETCONF has no streaming of a single
reply, so a large configuration is read in parts, subtree by subtree, and the caller has to be
deliberate about what it asks for. The bound is set generously for large configurations.

**No input makes netconf fail abruptly.** Malformed input, from the device or the caller, gives a
failure that says what was wrong, never a crash: nothing a device sends may be able to take netconf
down.

## 6. Logging

**netconf logs through a facade, and the caller decides where the events go.** netconf writes
nothing to standard output or standard error itself, and without a subscriber the events cost close
to nothing. **The events are part of the contract**: their names, levels and fields are documented
with the API, and a caller can build on them.

**An event never carries a secret netconf can recognise, configuration or diff content, or the text
the device wrote on the error stream.** When the device writes there, the event says that it wrote,
how much, and whether the bound was reached; the text goes to the caller it concerns. When a diff
carries the device's secrets because the policy lets them through, the warning about it carries a
fingerprint, not the diff. Text from the device that does go into an event, such as the names of
the algorithms it offers, is made printable where it is taken in, and the SSH library's text is
filtered first.

An error is not an event, and the caller may log its text as it stands, since device text in it is
made printable. Under a policy that lets secrets through, an error holds them as the reply would,
and the read filter is there for such a log line.

**A connection attempt logs its start, and logs how it ended when the session is established, when
the connection or the SSH handshake fails, and when the login is refused; a refusal before
connecting logs one line.**

## 7. What may grow

**Some kinds of answers are open-ended by design.** The kinds of failure, the kinds of connection
failure, the kinds of refusal from the set-line parser, and the steps and verdicts of the device
check may each gain a member in a later netconf. A caller that tells them apart keeps a general case
for a kind it does not know.

## 8. References

Inside netconf:

- SPEC-session — the hello, requests and answers, and changing a configuration.
- SPEC-filter — the policy and the read filter.
- SPEC-transport — the transport, SSH, the host key, login and time.

Outside netconf:

- RFC 6241 — Network Configuration Protocol (NETCONF).

## 9. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-12-06 | First version |
| 0.1 | 2026-12-14 | Added: the bounds on the commit history, on the hello and on the length of a line the read filter reads |
| 0.1 | 2026-12-15 | Added: the most open elements the read filter keeps |
| 0.1 | 2026-12-15 | Added: the most filtered text the read filter gives out |
