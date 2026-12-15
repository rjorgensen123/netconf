# SPEC-session — the hello, requests and answers, and changing a configuration

**Spec version:** 0.1 (2026-12-06) · **Applies from:** netconf 0.8.0-rc4

This document specifies how a session with a device runs: the hello and the framing it settles,
how requests are sent and answers read, what follows a request that got no answer, the operations
built on the one generic request, the change made in two phases, the commit that must be
confirmed, and closing.

It stands on netconf alone: it points only to other documents of this specification and to public
sources, which are listed under References.

## 1. Scope and definitions

The session is the NETCONF layer. It is written against a transport (SPEC-transport), never against
an SSH library, so another SSH implementation can take the transport's place without touching
anything above it.

- A **session** is one NETCONF conversation with one device over one connection, from the hello to
  the close; one session per connection, and no pooling.
- The **hello** is the first message each side sends: its capabilities and, from the device, the
  identifier of the session.
- **Framing** is how messages are told apart on the byte stream: the end-of-message marker of
  base:1.0, or the chunked framing of base:1.1 (RFC 6242).
- A **request** is one RPC the session sends, with a message identifier, the message-id of RFC 6241.
- An **answer** is the reply the device sends to a request; a reply that holds an error is one too.
- An **unanswered request** is a request that ended in anything but the device's answer.
- The **candidate** is the device's candidate configuration, which a commit puts into operation.
  It is shared by everyone on the device.
- A **change** is anything that alters the device or its candidate: a load, a commit, a rollback,
  and also a lock, an unlock, a discard and a commit check.
- **Drift** is a difference between what the device showed when the change was approved and what
  it shows when the change is to be committed.

## 2. The hello and the framing

**Each side opens with a hello, and the device's first message must be one.** netconf announces
base:1.0, and base:1.1 when it offers chunked framing, which it always does when it makes the
connection itself. Both hellos travel in end-of-message framing, since chunked framing is not in
play until both sides have announced it. A document whose root is not a hello is refused, and a
capability is read only where RFC 6241 puts it, inside the capabilities of the hello, so that a
message that is no hello cannot choose the session's framing. A hello with no capability is
refused. A session identifier that is absent, or is not a number as RFC 6241 types one, reads as
absent: that deviation is not worth refusing the session over.

**Chunked framing is used only when both sides announced base:1.1: the framing is chosen from what
was announced, never from an assumption about the software version.** RFC 6242 makes the choice
this way, and netconf reads no version. The set of requests is stable across the generations of
equipment netconf serves; what differs is the SSH negotiation and how answers are framed and
written. That is why the framing and the reading of answers are the core of the session, not the
building of requests.

**The switch to chunked framing is made only with nothing left unread.** Data the device sends
after its hello and before the first request was framed end-of-message; carried into chunked
framing it would be misread rather than reported, and the protocol gives the device no reason to
send it. Such data refuses the switch, and the session is not established. Whitespace there is
tolerated, since a device may send it between messages.

## 3. Requests and answers

**The session sends one request at a time, and reads its answer before it sends the next**, so the
next message from the device is the answer to the request just sent.

**An answer without a message identifier is accepted; one whose identifier is not, byte for byte,
the request's is refused.** The equipment leaves the identifier out of some replies, and refusing
those would break ordinary use for no gain. One that is present must match: otherwise a late reply
to an earlier request is read as this request's result, and in the change flow that means approving
one diff and committing against another. The identifier is compared as text, since RFC 6241 has
the device echo it as it was sent. When an attribute of the reply's root element cannot be read,
whether an identifier is among them cannot be told, and the reply is refused rather than taken for
one without.

**Answers are read by the local names of their elements, ignoring prefixes and namespaces**, so
that both styles of reply the equipment has are understood: its classic replies, which do not
follow RFC 6241 to the letter, and those of its rfc-compliant mode.

**What is read off the wire to keep the conversation in step is read strictly, by one rule each.** A
chunk size is read as RFC 6242 writes it, the session identifier as RFC 6241 types it, and the
message identifier is compared as sent. A hello or an answer must be UTF-8, parse as XML with no
element left open, and use no entity in its text beyond the five that XML predefines and character
references: an unknown entity from a device is a deviation, not something to guess at. Outside its
root element there may be only whitespace, comments, processing instructions, the declaration and a
document type; anything else refuses the message. A reply that begins with a byte order mark is
refused. Each rule stands in one place and is used wherever the device's bytes are read, so that two
places cannot read the same thing two ways; a reader that quietly accepts a number written another
way cannot be told what it accepted.

**What the caller means as one request reaches the device as one request, or is refused with
nothing sent.** A raw request must be one XML element with nothing but whitespace around it, and in
end-of-message framing it must not hold the end-of-message marker. Text that would be two requests
to the device, such as two elements side by side or an end tag that closes the envelope it is sent
in, is refused: the device would answer each, the session would read one answer, and the answer to
the second would be read as the answer to whatever is sent next. The check reads the form of the
text, nothing of what it means, and the requests of the operations pass it too.

An error in an answer is the device saying no: the call fails with the device's first error, which
carries every other error and warning of the reply. **Warnings alone do not fail a call**: the
equipment sends them with operations that succeed, older releases often with a commit. They are
kept for the caller, and handed over at the close when nobody took them. **Every answer passes the
read filter under the session's policy before it leaves the session** (SPEC-filter), the
operations' and the raw request's alike.

## 4. After a request that got no answer

A request is unanswered when it ends in anything but the device's answer: a time limit that ran
out, a connection that failed or ended, a framing violation, an answer whose identifier is another
or cannot be read, an answer that came whole and was refused for what it holds, a call given up
while it waits. **A request is recorded as outstanding before it is sent**, so a call that is given
up while it waits leaves its request unanswered too. The session keeps no clock: the time limits
are the transport's (SPEC-transport), and one that runs out reaches the session as the failure of
the request. An answer that holds an error is an answer, and changes nothing.

**After an unanswered request the session sends nothing more.** The answer may still come, and a
request sent now would read it as its own; since the equipment leaves the identifier out of some
replies, nothing would tell. An answer that came whole and was refused for what it holds has come,
and what the request did on the device is not known. Every later request is refused before
anything is sent. The session says which request it was, by identifier and element, on which
session and to whom as far as it knows them, what happened instead of an answer, and whether its
answer may still come or what it did is not known; the failure itself comes back as it was.

**Data from the device that no request asked for puts the session out of step the same way.** With
every request answered nothing is due, data that is there would be read as the next answer, and
more may come. Before it sends the request of an operation or a raw request, the session looks at
what it has read and not used, and takes what the transport can hand over without waiting; with
data there, the request is not sent. What arrives after that look is read as the request's answer
and held to every check an answer is held to.

**Refusing further use is the chosen landing**: the session says what actually happened, sends
nothing more and does not guess. The device may have carried the request out, and finding out is
the caller's: closing the session hands over what the device still sends and lets go of its lock, a
separate check tells whether the device answers at all, and the device's commit history, read on a
new session, tells whether a commit took effect.

## 5. The operations

**The operations for this equipment are built on the one generic request**, so a caller does not
write the request around what it gives them by hand. Each builds the request the equipment expects
and sends it along the path a raw request takes: the same one-request check, the same reading of the
answer, the same read filter. **Every operation that sends something passes the policy first, before
anything goes on the wire** (SPEC-filter); without a policy nothing is permitted. Since the
candidate is shared, a lock shuts others out of it and a discard throws away what they had in it, so
locking, unlocking and discarding are changes too.

**The set is kept small on purpose.** The requests are stable across the equipment generations, and
a set small enough to reason about whole is a property, not a gap. What it does not cover is
reached through the raw request, the deliberate way around the policy: still one request, and its
answer still filtered.

## 6. Changing a configuration in two phases

**A change is shown before it is committed, and what is committed is what was shown, or nothing.**
The first phase checks the change against the session's policy before anything is sent, locks the
candidate, loads the change, and fetches the diff the device shows for it (show | compare); the
load checks the same policy again. The change stays loaded and locked while a person looks at the
diff. The second phase fetches the diff again, commits only when it equals the approved one, and
unlocks.

**For a change it prepared, the session compares the two diffs byte for byte as the device wrote
them, not as they were shown.** A person sees the filtered diff, and compared that way a change
inside a hidden value would look the same. The device's text of the approved diff is kept for this
comparison alone, never shown and never logged, so a change inside a hidden value counts as drift
too. An approval carried across a restart as the shown diff has no device text, and is compared as
shown.

**The flow takes its own lock and holds it from before the load until after the commit.** The
candidate is shared by everyone on the device; without the lock it can change between the compare
and the commit, and what is committed is then not what was compared. The session remembers whether
it holds the lock, and a lock taken with the raw request is not seen. A lock or an unlock counts
only when the device confirms it with the ok of RFC 6241: any other answer without an error is
refused, and what the session remembers of the lock stays as it was. Without the lock the second
phase is refused with nothing sent, and so is an abort, since what is in the candidate may then be
someone else's.

**On drift nothing is committed**: the candidate is discarded and unlocked, and the failure carries
the fresh diff, filtered as the approved one was, so a person can see what changed. **Once the
flow holds the lock, every failure before the commit goes in discards and unlocks before it is
returned**, under the session's own lock only, so the device is not left locked with a change
nobody approved; when that cleanup fails too, both are reported. What the second phase refuses
before it sends anything, such as a commit comment it cannot take, cleans nothing: the lock and the
loaded change are kept, and the call can be made again. After an unanswered request, or data no
request asked for, no cleanup is sent, since the session sends nothing more: closing the session
then ends the lock, and the device lets go of what it held.

**The bare commit stays available, and what it gives up is stated plainly**: when a tool for doing
something safely exists, the bare operation is not refused, with the one exception of the commit
check under the guard on a confirmed commit, below. A bare commit puts the whole shared candidate
into operation, with what someone else left there and anything loaded with the raw request; the
policy read what this session loaded, not what the commit puts into operation. On its own it shows
nothing of what goes into operation, holds no lock, and checks nothing against what was approved.
That is the caller's to choose.

## 7. The commit that must be confirmed

A confirmed commit, the commit confirmed of Junos, is one the device rolls back by itself unless it
is confirmed in time: the safety net under the change flow. On this equipment a commit, or a commit
check, confirms a pending confirmed commit, so the commit meant to confirm it would also commit
whatever someone else loaded in between. **The confirming commit is therefore held to the state the
confirmed commit was made in.**

**The session records the confirmed commit only when it can tell that the commit is its own.** It
reads the device's commit history before the commit and after it, and records the one new entry
above the commit that was last before, when the device has it under the user the session logged in
as. Taking the newest entry as it stood would record a commit by someone else that landed in
between, and the confirming commit would then find the device unchanged. When the session cannot
tell, the confirmed commit is live, the caller is told so with what the session found, and nothing
is recorded. A history that cannot be read before the commit fails the call with nothing committed.

**Before the confirming commit, the session reads the commit history and the candidate's diff
again.** If the device's last commit is no longer the recorded one, or the candidate holds changes,
the commit is withheld, and the device rolls the confirmed commit back by itself when its time runs
out. The caller is told what changed, as data: which check failed, the recorded entry and the last
entry now, and the diff, or why there is none. **The record, and with it the guard, belongs to the
session that made the confirmed commit.** What the guard does not cover:

- A confirming commit made on another session, or sent as a raw request, makes no check.
- When the session could not tell which commit was its own, the next commit is not checked against
  that commit.
- The record does not follow the device: the session does not ask the device, and the record stays
  after the device has rolled the commit back by itself, or the commit was confirmed in another way.
- A session that does not know the user it logged in as recognises its commit by its place in the
  history alone.

**Checking a commit counts as a change, because it confirms a pending confirmed commit.** A policy
that permits no change refuses it, and the session refuses it, with nothing sent, while it keeps
the record of its own confirmed commit: the commit is the operation that confirms, with its check.
This is the one place where a bare operation is refused although a tool for doing it safely
exists. A commit check sent on another session, or as a raw request, is not stopped.

## 8. Closing

**Closing sends the close request and waits for the answer before the connection is taken down.**
Closing at once is an abrupt disconnect from the device's point of view, and loses whatever the
device had to say. The wait is bounded by the transport's time limit for a read.

**What the device said at the end reaches the caller.** Closing hands over every warning the
session still holds, and what the device said over SSH as the connection closed: the login banner,
an exit status or signal, a disconnect message, and what it wrote on the error stream that nobody
had taken. A device that ends the session without answering has ended it, unless it left a message
incomplete, or ended with an exit status, a signal or a disconnect message; the close then fails,
carrying what it left or said. Text on its error stream alone goes into what the close returns. A
close that fails still hands over the warnings.

**After an unanswered request the close request is not sent**, since what came back would be read
as its answer. The connection is closed, and the late answer, when it comes on the way, is handed
over with the failure of the close. Ending the session lets go of its lock on the device.

## 9. References

Inside netconf:

- SPEC-answers — failures, outcomes, bounds and logging.
- SPEC-filter — the policy and the read filter.
- SPEC-transport — the transport, SSH, the host key, login and time.

Outside netconf:

- RFC 6241 — Network Configuration Protocol (NETCONF).
- RFC 6242 — Using the NETCONF Protocol over Secure Shell (SSH).

## 10. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-12-06 | First version |
| 0.1 | 2026-12-14 | Corrected: which failures of the change flow discard and unlock |
| 0.1 | 2026-12-15 | Corrected: what the session says after a reply it refused |
| 0.1 | 2026-12-15 | A lock and an unlock need the device's `<ok/>` |
