# SPEC-transport — the transport, SSH, the host key, login and time

**Spec version:** 0.1 (2026-12-06) · **Applies from:** netconf 0.8.0-rc4

This document specifies the transport beneath the NETCONF session: the boundary between the
protocol and the bytes on the wire, NETCONF over SSH, how netconf knows which device answers, the
login, the SSH algorithm policy, how time is kept, and what else the device says over SSH.

It stands on netconf alone: it points only to other documents of this specification and to public
sources, which are listed under References.

## 1. Scope and definitions

- A **transport** is the layer beneath the session that connects to one device, carries bytes to
  and from it, and closes the connection.
- The **SSH transport** is the transport netconf ships for real devices: NETCONF over SSH. It keeps
  the time limits.
- The **in-memory transport** connects to nothing: it hands the session bytes given to it in
  advance and can record what is sent, so the protocol can be exercised without a device. It keeps
  no clock.
- A **host key** is the public key a device presents during the SSH key exchange, before any
  login, to show which device it is.
- A **fingerprint** is the SHA-256 digest of a host key, written as SHA256: followed by base64
  without padding: the form an SSH client shows an operator.
- A **pin** is the fingerprint the caller expects for a device, given with each connection.
- An **algorithm policy** is the set of SSH algorithms offered to one device, in order of
  preference, for key exchange, host keys, ciphers and message authentication: the modern set, the
  legacy set, or the caller's own selection from those two.
- The **ceiling** is the longest lifetime a session may be given. It is given with every
  connection, within a fixed frame.
- A **deadline** is the moment a session's lifetime ends. The lifetime is a limit the caller sets
  for each session, at most the ceiling, counted from when the connection is started.

## 2. The transport boundary

**The protocol logic is written against a transport abstraction, never against one SSH library.**
The governing requirement is the whole span of equipment generations, and a hard part of that span
is the SSH negotiation. With the boundary in place, a different SSH implementation can be put
beneath the session without touching anything above it; a device that offers only an algorithm
the SSH library lacks, such as hmac-md5, would need exactly that. Only the SSH transport knows the
SSH library.

**netconf ships two transports, and the SSH transport is optional.** The SSH transport serves real
devices, and the in-memory transport exercises the protocol without one. Without the SSH transport
the crate builds without the SSH library and its asynchronous runtime.

**A transport hands up bytes, in pieces of any size; the framing is done above it** (SPEC-session).
The layer above puts the pieces together, so a message the network split anywhere is still read
whole. An empty piece means the device closed. On closing, a transport hands back what the device
said over SSH beside the NETCONF stream. **Time is the transport's alone**: the session keeps no
clock, so a transport that does not bound its waits can wait forever.

**A caller may write a transport of its own; three hooks between the session and the transport stay
inside the crate.** They are kept off the public surface, so such a transport needs nothing for them
and can neither call nor replace them. It is never told which request is a commit, so whatever it
does with the limits applies to every request alike; and it cannot show the session data that
arrived unread before a request goes out, so the session sees only what it has read. The session
hands on error-stream text as it gets it, so such a transport must filter that text and make it
printable itself.

## 3. NETCONF over SSH

**NETCONF runs as the netconf subsystem of an SSH session, not on a port of its own** (RFC 6242).
The port the caller gives is the SSH server's.

**Connecting is complete only when the device has answered the subsystem request with a yes, or
has sent data, which only a running subsystem does.** The SSH library returns from the request as
soon as it is queued, so the transport waits for the answer itself. A device without NETCONF over
SSH refuses the subsystem and may leave the channel open: without the wait it would look
connected, and the first request would end as a timeout that names neither the cause nor the fix.
With it, the caller learns that the login went through and that the device did not open the
subsystem (on Junos it is enabled with the statement set system services netconf ssh), with what
the device wrote on its error stream.

## 4. Knowing which device answers

### 4.1 The pin, and observing a key

**The host key is pinned and compared exactly.** A connection without a pin is refused before
anything connects, and so is a pin that does not have the form of a fingerprint: that is a typing
error, not a different device. The fingerprint of the key the device presents is compared with the
pin byte for byte, with no normalisation; any difference refuses the connection.

**Nothing secret is sent before the host key is verified.** SSH presents the host key during the
key exchange, before any login, and netconf checks it there; the password goes out only after the
key has matched. **There is no trust on first use:** connecting sends the password, and without a
pin nobody knows who answers at the address.

**The ordering trap is solved by a separate way to observe a key, which takes no credential and
pins nothing.** A caller must not send a password to a device it has not verified, and cannot
verify a device without having seen its key. Taken seriously, the trap means a device can never be
taken into use, and in practice it turns into trust on first use anyway. The observation runs the
key exchange, reads the fingerprint and disconnects at once. It takes no credential at all, so no
password can leak from it: a property of its form, not a rule to remember. It runs under the same
time limits as connecting and refuses what connecting refuses of what it uses. **Turning an
observed key into a pin is a decision outside the crate:** it belongs to the caller and requires a
person.

### 4.2 What else is refused, and what the caller is told

**A host certificate is refused, pinned or not, even when the key it carries is the pinned one.**
netconf pins keys and knows no authority to trust, so a certificate proves nothing the pin can
check. No policy offers a host certificate algorithm; the refusal is the floor beneath that.

**The host key must be of a type the algorithm policy allows**, so leaving every algorithm of a key
type out of the policy leaves keys of that type out. The SSH library checks the rest: the key must
be of the type the negotiated algorithm names, and the signature made with exactly that algorithm,
so leaving ssh-rsa out leaves SHA-1 signatures out.

**A host-key failure is a failure of its own kind, and it carries the fingerprint the device
presented.** It may be the wrong device or someone in the middle, so the caller needs to know what
answered. The key is known before the error is built and travels with it: connecting again would
show what answered then, not what was presented in the handshake that failed. The fingerprint is
missing only where netconf never saw the key, because the key exchange did not get that far or the
SSH library refused the key or its signature first.

## 5. Login

**Login is by password only.** Access is per user against a central authentication service, which
gives revocation in one place and attribution to each user; keys would have to be placed on and
removed from every device. netconf holds no private key.

**The password is taken only as a dedicated secret type, and that it enters only in that form is
held by the types.** The options that carry it can be neither printed nor copied, so it cannot reach
a log line or an error through them by mistake. The SSH library needs it as text, so it is taken out
once, right before the login, into a copy that is wiped afterwards; the SSH library keeps a copy of
its own while it logs in, outside the crate's control.

## 6. The algorithm policy

### 6.1 Per device, modern first, legacy visible

**The algorithm policy is chosen per device, never globally.** Each connection carries the policy
for its device, and its lists are what is offered to that device. The choice is the caller's, and
netconf follows it: a caller may run the modern set and make an exception for a legacy device, or
run the legacy set and require the modern one of some devices, as its own record of its devices
says.

**The legacy set is a superset of the modern set: legacy is allowed, not preferred.** It holds the
whole modern set first and adds older algorithms after it, among them SHA-1 key exchanges, ssh-rsa
and ssh-dss host keys, CBC ciphers and hmac-sha1, so that older equipment stays reachable. SSH
takes the first name in the client's list that the device also has, so a modern device negotiates
modern algorithms under the legacy set too.

**The older algorithms are not forbidden, but their use is visible to the caller:** the span of
equipment needs them. A login under a policy that permits them is marked as legacy in the log, the
first to each device as a warning, and the list of legacy names is public, so the caller can mark
their use in its own logs and audit. The tag follows the policy, not what was negotiated, which the
transport does not learn.

**The post-quantum hybrid key exchanges come first in the modern set, and so in the legacy set.**
Each joins a post-quantum key exchange with a classical one: ML-KEM with X25519 or a NIST curve, and
sntrup761 with X25519. They keep the session keys safe from an adversary who records traffic in
order to decrypt it later, with a quantum computer; a device that has none of them negotiates as
before. **Every policy asks for strict key exchange**, the countermeasure to the Terrapin attack; it
takes effect only with a device that supports it, and the caller cannot leave it out.

### 6.2 The caller's own selection, and what is never offered

**The caller may make its own selection, but only from the names the two sets offer.** It is for
leaving out an algorithm the caller does not accept; a device that has nothing else then gets no
connection. Each list needs at least one name and holds none twice, in the caller's order. Any
other name, none, clear and 3des-cbc among them, is refused before connecting, and so is a name
the SSH library cannot use. **A choice the crate cannot honour is refused, never ignored:** an
interface must not promise what it cannot hold.

**No policy offers 3des-cbc, none, or a host certificate algorithm.** 3des-cbc is left out on
purpose, since no device surveyed needed it, and the SSH library is built without it.

**netconf uses one cryptographic backend.** The SSH library is taken without its default features,
which would bring a second cryptographic backend into the dependency tree; netconf picks its
backend explicitly, and the other is banned from the tree.

## 7. Time

**The time is the caller's, not netconf's.** The program that uses netconf decides how long things
may take and gives the limits with every connection; netconf has counters, and it respects them: it
never extends a limit, and a value outside the frame below is refused, not adjusted. **The SSH
transport enforces the time limits, and the session keeps no clock.** Every send and read there
waits under a limit, and never past the session's deadline; the in-memory transport keeps no clock.

### 7.1 The ceiling and a session's lifetime

**There is a ceiling on a session's lifetime**: it bounds the lifetime a caller may ask for. Past
its deadline no further request is sent or answered: every further send and read is refused,
whatever the activity, and closing still sends its end-of-file and disconnect when they go at once.
A connection that is held and left unused is ended by the SSH layer when its inactivity time, which
is the session's lifetime, runs out. **Under the ceiling, each session has a lifetime of its own,
set for its task:** small tasks do not need long lives, and a sequence that must span the window of
a commit that has to be confirmed needs more.

### 7.2 Each wait has its own limit, and limits are refused, never adjusted

**Every single send and read has a limit of its own**, and waits for that or for what is left of
the lifetime, whichever is smaller. A commit may have a limit of its own, because a commit on a
device can take far longer than an ordinary request. **Each single send and each single read waits
its limit once:** what the device sends beside the data, such as error-stream text or an exit
status, does not start that clock again, and an answer that comes in pieces gets the limit for each
piece, under the session's deadline. Slack for real slowness belongs in the limit, which the caller
sets.

**The SSH transport refuses limits out of range before anything connects, and never adjusts them**,
with a message that says what was given and what the range is. A zero connect or per-read limit is a
session that can never do anything, and would fail as if the device were at fault, so it is refused
too, and so is a commit limit above the ceiling. That the other limits fit inside a lifetime is
deliberately not required: each wait is bounded by the smaller of the two anyway, and the rule would
refuse the ordinary case of a small task with a short life.

### 7.3 Connecting under one deadline, and no keepalive

**Connecting runs under one limit, counted from the same moment as the lifetime and never past the
deadline:** the TCP connection, the handshake and host key check, the login, the channel and the
device's answer to the subsystem request. With one limit over every step, a device that takes the
handshake and never answers the login cannot hold the attempt for the whole lifetime, nor have it
reported as a wrong password. A step that would start after the limit has run out is not started,
so nothing, the password included, is sent after it. When connecting gives up, for whatever
reason, the TCP connection is closed at once, rather than left open until the SSH layer's own
timer runs out. A timeout names the phase it ran out in: connecting, waiting for the subsystem,
sending, waiting for an answer, or the session's lifetime. The steps of connecting share one limit
and one name, so a separate device check takes them one at a time and reports on each; netconf
never runs it by itself and decides nothing from it.

**There is no keepalive:** a session lives under its own deadline.

## 8. What else the device says over SSH

**What the device says over SSH beside the NETCONF stream reaches the caller:** its login banner
(RFC 4252), its error stream and the subsystem's exit status or signal (RFC 4254), and a
disconnect message with its reason code and description (RFC 4253). The SSH library's default
drops the banner and the disconnect message; the transport keeps them. The banner is kept up to a
fixed amount, then cut, and the text says so, as the error stream's is; where the banner is
filtered, the line the cut falls in is hidden whole by the filter's ordinary marker. They travel
with the error a closed channel or connection brings, with a refused subsystem, and with the close.

**The error stream is often the only text that says why something is wrong with the subsystem,
and it is treated as sensitive.** Each piece goes once to whoever it concerns: the error of a
request that ran out of time or found the connection gone, a refused subsystem, a failed hello,
the caller when it asks after a request that went well, or the close. The text is:

- **kept apart**, in a place of its own beside the explanation;
- **filtered whole, whatever the policy** (SPEC-filter): the transport has no policy to ask, so the
  text is filtered even under a policy that lets secrets through. The filter runs over all the
  device has written there in the session, since the name of a secret statement or the first line
  of a private key may be in an earlier piece; and a line goes out only once the device has ended
  it or the session ends, since what makes a word secret may follow it on its line. Then it is
  made printable;
- **bounded**: a fixed amount is kept in a session, enough for an explanation and too little for a
  device that floods the stream to fill memory; the rest is dropped unread, and the text says so.
  The line the cut falls in is hidden whole by the filter's ordinary marker, since what makes a
  word on it secret may be in what was dropped;
- **never logged as text**: the log says only that the device wrote, and how much;
- **wiped**: the text the transport keeps is wiped when the transport is dropped.

**The filter takes what it knows the shape of.** A secret written there in a form it does not know
reaches the caller the text is handed to; that is why the text is kept out of the log and bounded,
and why what the transport keeps of it is wiped. **In two cases the text reaches no one:** a session
dropped without being closed, and a device check whose own limit runs out while it closes the
transport, after the device ended the session without answering the request to close it.

## 9. References

Inside netconf:

- SPEC-session — the hello, requests and answers, and changing a configuration.
- SPEC-filter — the policy and the read filter.

Outside netconf:

- RFC 4252 — The Secure Shell (SSH) Authentication Protocol
- RFC 4253 — The Secure Shell (SSH) Transport Layer Protocol
- RFC 4254 — The Secure Shell (SSH) Connection Protocol
- RFC 6242 — Using the NETCONF Protocol over Secure Shell (SSH)

## 10. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-12-06 | First version |
| 0.1 | 2026-12-15 | The line a cap cuts is hidden |
| 0.1 | 2026-12-16 | Added reasons: the algorithm policy per device, and who owns the time |
