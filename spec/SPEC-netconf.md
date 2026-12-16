# SPEC-netconf — what netconf is for, its principles and its structure

**Spec version:** 0.1 (2026-12-06) · **Applies from:** netconf 0.8.0-rc4

This document specifies what netconf is for and what it deliberately is not, the principles its
design follows, its structure, the other documents of this specification, what a caller may rely
on as the contract, and the vocabulary the documents share.

It stands on netconf alone: it points only to other documents of this specification and to public
sources, which are listed under References.

## 1. What netconf is for

netconf exists for one job: to let a program change network equipment without that program being
trusted to do it responsibly. A program that holds both the intent and the connection grows, gets
new callers, gets a bug, gets an operator in a hurry, and whatever is wrong in it ends up pointed
at the network. The network gets no second chance.

The answer is a small part between the program and the equipment that speaks only the protocol,
NETCONF over SSH (RFC 6241, RFC 6242), and carries the filter for what may pass. The protection
sits below the thing that might be wrong: no read, command or change made through netconf's
operations for the equipment reaches the device unless the policy bound to the session allows it,
whatever the layer above decided to send. The one request the caller writes itself stands outside
the policy by design, as one of the deliberate ways out below. **The filter is not configuration;
it is the product.** The caller writes its policy in its own source, because a policy that could
be changed from outside would not be a boundary.

**netconf gives the mechanism, never the policy.** It is a building block, not a service, meant to
sit beneath the program that owns the intent: a component that is the only one in its system
allowed to reach the equipment. netconf owns the policy model, its enforcement and the read
filter; which policy is right for a task is the caller's to decide, since a library that decided
it would be useless to anyone with a slightly different need.

The equipment is one vendor's, Junos and Junos Evo, older generations and newer, and that whole
span is the governing requirement. The set of requests is stable across it. The difficulty is in
the SSH negotiation, where the older equipment needs old algorithms, and in reading the answers,
whose shape varies. That is why the framing and the error model are the core of netconf, not the
building of requests.

## 2. What netconf is not

The non-goals are not gaps waiting to be filled: they keep netconf small enough to reason about,
and that is a property.

- **No data-model layer.** What the content of an answer means is the caller's business.
- **No multi-vendor layer.** With one vendor that layer costs more than it gives.
- **No connection pool, no retry, no scheduler.** A session is one connection to one device;
  pooling, retrying and scheduling belong in the layer above.
- **No key-based login.** Access is per user against a central service, which gives revocation in
  one place and attribution per user; keys would have to be placed on and removed from every
  device.
- **No keepalive.** A session lives under its own deadline.

## 3. Principles

These are the rules the design follows everywhere, and they decide the cases no document names.

**netconf executes and reports; the caller decides.** The caller holds the whole logic, and can
decide well only when it is told the truth. So netconf gives tools rather than automatic
behaviour: it does not retry, reconnect or check the device by itself, and never acts on its own
judgement of the device. Where a tool for doing something safely exists, the bare operation is not
refused: it does what it is told, and the documentation says plainly what it gives up. A bare
commit, for example, puts the whole shared candidate into operation, with no diff shown and no
lock held. One bare operation is refused although a tool exists: a commit check, while the session
keeps the record of its own confirmed commit, since on this equipment the check would confirm that
commit (SPEC-session).

**netconf refuses rather than accepts what it cannot verify.** What is not classified is refused,
and what is opened is opened on purpose: a session without a policy permits nothing, and the SSH
transport does not log in to a device whose host key the caller has not pinned. A false refusal is
preferred to a hole, and is never fixed by accepting more syntax, because accepting more widens
what can get past. Three leniencies are deliberate, because Junos does not always answer as the
standard writes: answers are read by their element names, whatever their namespace; an answer
without a message identifier is accepted, while one that is present must match; and a session
identifier in the hello that is missing or not a number is read as absent.

**What is judged is exactly what is sent.** A line the filter did not understand is never skipped:
it would reach the device unchecked, and that is the road around the filter. So unknown input
refuses the whole payload, a change is sent as the filter read it, and a read is written out to the
device from what the gate read, so the gate and the device cannot disagree about it.

**The ways out are deliberate, and the caller's own.** Three exist, each chosen in the caller's own
source, with consequences the caller owns. The raw request, for what netconf has no operation for,
stands outside the policy entirely, but is still checked to be one request and still has its
answer filtered. A policy can be built from the caller's own rules on a floor of its own. The open
policy, netconf's own widest choice, turns the filter off. It lifts what is allowed, never the
form: that the input is well formed holds under every policy.

**The device's secrets do not leave unless the caller says so.** Answers, the device's hello, and
the device's own words in an error or over SSH pass the read filter, which replaces every secret of
a form it knows; the device's capabilities are made printable and not filtered. Only a deliberate
choice of the caller lets secrets through, and what the device writes on the SSH error stream is
filtered even then. In doubt the filter hides too much rather than too little. It replaces the
value and keeps the structure wherever it can tell the two apart, so the caller still sees that
something is there. Device text is filtered before it is made printable: the other order has shown
secrets.

**One request at a time, and nothing on top of a request that got no answer.** The answer to such a
request may still come, and a request sent after it would read that answer as its own; since some
answers carry no message identifier, nothing would tell. Refusing further use is the soft landing:
the session says what actually happened and sends nothing more. It does not guess.

**The time is the caller's; inside netconf the transport counts it.** The program that uses netconf
owns the time and gives the limits; netconf counts against them and never extends one. The session
keeps no clock. The SSH transport bounds every send and read, under a deadline for the whole session
that starts with the connection and lies within a ceiling given with every connection, within a
fixed frame; past the deadline no request is sent or answered. Limits out of range are refused,
never silently adjusted. Each single send and each single read waits its limit once: what the device
sends beside the data, such as text on its error stream, does not start that clock again, and an
answer that comes in pieces gets the limit for each piece, under the session's deadline. Slack for
real slowness belongs in the limit, which the caller sets.

**Errors tell the truth about what happened at the device.** Three kinds of failure are told apart
without reading text: the network failed, the two sides spoke wrongly, the device said no. They are
three different decisions for the caller. Further outcomes are told apart by what happened at the
device: nothing was sent; the change is live but a later step failed; the outcome is unknown. What
the device said is never swallowed: it travels beside the explanation, in its own place, through
the same filter as an answer. A real failure and missing information are reported as the two
different things they are.

**No input makes netconf fail abruptly.** Every input a device or a caller controls is validated
before it is used, and a message from the device has a fixed upper bound, so a device that never
ends one cannot make the caller hold it without end. What cannot be used ends in an error that
says what failed.

## 4. The structure

### 4.1 The parts

netconf is a stack of parts with narrow boundaries. From the bottom:

**The transport** carries bytes to and from the device: it connects, sends what the layer above has
framed, hands back what arrives in pieces of any size, and closes, returning what the device said
over SSH. It does not frame or read NETCONF messages, and it has no policy, so it filters the
device's words on the error stream itself, whatever the policy. The SSH transport opens the NETCONF
subsystem on an SSH session, verifies the pinned host key before anything secret is sent, logs in
with the password, negotiates under the algorithm policy chosen for that device, and keeps the time
limits. An in-memory transport, which keeps no clock, lets everything above run without a device.

**The framing** turns the pieces into whole messages and back, in both framings of RFC 6242, chosen
from what both sides announced in the hello, never from an assumption about the software version.
It bounds the size of a message and knows nothing of what a message means.

**The session** does the hello exchange and sends the one generic request: it builds the envelope,
sends one request at a time, checks that what comes back is the answer to that request, and records
a request that got none. The policy is bound to it, and every answer, and every error that carries
the device's content, leaves it through the read filter under that policy. It does not know what a
request the caller wrote itself does to the device.

**The operations for the equipment**, among them reading configuration, running a command,
loading, locking, committing, rolling back and reading the commit history, are built on the
session's one generic request, so the caller never writes the request around what it gives them; a
read filter or a load in XML is still the caller's own XML. Each asks the policy before it sends
anything.

**The policy** judges what a request would do from its text: a change by where it is in the
configuration and whether it sets or deletes, a read by the trees it reaches, a command by its
words. It is expressed over configuration paths and operations, never over what a change means to
the caller, and it knows nothing of the session or the wire.

**The read filter** replaces the device's secrets in a text with a marker and keeps everything else
as it was. It works on text alone too: the session decides from the policy whether to apply it, and
the caller can use the same filter on text it holds itself.

**The two-phase change** is built on the operations. The first phase asks the policy, takes the
lock, loads the change and fetches the diff for approval; the second commits only when a fresh diff
still equals the approved one, and otherwise discards the change, unlocks and says so. The
candidate is shared by everyone on the device, which is why the flow takes its own lock and why
locking and discarding count as changes. A commit that must be confirmed is guarded per session in
the same spirit: the session's commit that confirms it is withheld, and the caller told, when the
device's last commit or its candidate has changed since.

**The errors** are one model shared by every part: the kind of failure, the outcome at the device,
and the device's own content beside the explanation. Logging goes through a facade, and the caller
decides where it ends up; no event carries a secret netconf can recognise, configuration or diff
content, or the text the device wrote on its error stream.

### 4.2 Why the boundaries are where they are

**The protocol logic is written against a transport abstraction**, so that it can be exercised
without a device: the same code above the transport runs over the in-memory transport and over SSH,
and a different SSH implementation can be put in without touching it.

**The SSH implementation is optional**, so that netconf can be built without it: the crate then
builds without the SSH library and its asynchronous runtime, with the protocol layer and the
in-memory transport.

**The filter is bound to the session**, so that every operation for the equipment passes it before
anything is sent: one binding, one point of enforcement, and no operation that offers a path around
it.

## 5. The documents

SPEC-filter specifies the policy and the read filter: the model of where and what, the floor, the
gates for reads and commands, what the filter can read and why the rest is refused, and what counts
as a secret.

SPEC-session specifies the session: the hello and the choice of framing, a request and its answer,
an unanswered request, the change in two phases, and the guard on a commit that must be confirmed.

SPEC-transport specifies the SSH transport: NETCONF as a subsystem of SSH, the pinned host key and
how a key is first observed, the password login, the algorithm policy per device, and time.

SPEC-answers specifies what netconf answers: the kinds of failure and the outcomes at the device,
the device's content beside the explanation, the bounds on what comes in, and logging.

THREAT-MODEL specifies who is on the other side of netconf, what netconf promises against each,
and what is left to the caller.

## 6. What is the contract

A caller relies on the public surface as the API reference describes it: the operations, what each
accepts and refuses, and what it answers; where the reference and the code disagree, the code is
the authority. Some texts and names are part of the contract too, because callers and operators
read them: the marker the read filter leaves in place of a secret, the names of the log events, and
the names of the steps an error reports.

The API reference names at its top the lowest version of netconf it describes. That version is
raised only when the public surface itself changes, and never ahead of the crate, since a reference
newer than the code would promise what the code does not do. Every release from that version
onwards has what the reference describes.

Some kinds of answer are open-ended by design, the kinds of error among them, so that a new kind
can be added in any release. A caller that tells the kinds apart keeps a branch for a kind it does
not know.

## 7. Vocabulary

- **The caller** is the program that uses netconf. It chooses the policy and makes the decisions.
- **The device** is the network equipment a session talks to: a Junos or Junos Evo device.
- **A session** is one NETCONF session with one device over one connection, from the hello to the
  close, with a policy bound to it.
- **The transport** is the byte stream beneath a session, the NETCONF subsystem of an SSH connection
  or an in-memory stand-in. The SSH transport keeps the time limits; the in-memory transport keeps
  no clock.
- **A policy** is the caller's statement of what a session may change, read and run, and whether
  the device's secrets come through. There are four kinds: the ordinary policy of rules and grants
  on a floor; the read-only policy; the open policy, which allows by access level alone; and the
  policy that permits nothing, which is what a session without a policy has.
- **The floor** is the set of deletions no rule can allow: a whole top-level tree on its list, and
  a whole logical system or tenant, one or all of them, whatever the list holds (SPEC-filter). A
  caller may give a list of its own; the open policy has no floor.
- **A grant** is a permission added to a policy beyond what it allows by itself: a change at a
  place, a read of a sensitive tree, a command beyond show, or the device's secrets let through.
- **The read filter** replaces the device's secrets with a marker that says a value was hidden and
  how a policy shows it.
- **The candidate** is the device's candidate configuration (RFC 6241): the working copy a change
  is loaded into before a commit puts it into operation, shared by everyone on the device.
- **A request** is one NETCONF remote procedure call the session sends; **its answer** is the
  device's reply to it, whether the reply reports success or an error.
- **An unanswered request** is one that ended in anything but its answer: a time limit that ran
  out, a connection that failed or ended, a reply that could not be read as its answer, a call
  given up while it waited (SPEC-session). After one, as after data that no request asked for, the
  session sends nothing more.
- **A way out** is one of the three deliberate choices that let something past the filter: the raw
  request, a policy on a floor of the caller's own, and the open policy.

## 8. References

Inside netconf:

- SPEC-filter — the policy and the read filter.
- SPEC-session — the hello, the framing, requests, the change flow and the confirmed commit.
- SPEC-transport — SSH, the host key, the login, the algorithm policy and time.
- SPEC-answers — failures, outcomes, bounds and logging.
- THREAT-MODEL — who is on the other side, what is promised, and what is the caller's.

Outside netconf:

- RFC 6241 — Network Configuration Protocol (NETCONF).
- RFC 6242 — Using the NETCONF Protocol over Secure Shell (SSH).

## 9. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-12-06 | First version |
| 0.1 | 2026-12-16 | Said who owns the time |
