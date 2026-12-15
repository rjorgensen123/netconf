# THREAT-MODEL — what netconf protects, against whom, and what is the caller's

**Spec version:** 0.1 (2026-12-06) · **Applies from:** netconf 0.8.0-rc4

This document specifies the threat model of netconf: what netconf is for this purpose, what it
protects, who is on the other side, what it promises against each of them, what it leaves to the
caller, what the promises assume, and the limits that are known.

It stands on netconf alone: it points only to other documents of this specification and to public
sources, which are listed under References.

## 1. What netconf is, for this purpose

netconf is the part of a program that reaches the network equipment. It sits below the program's
logic and its policy layers, speaks NETCONF (RFC 6241) over SSH (RFC 6242) to one device per
session, and carries the filter that decides what may pass (SPEC-netconf). With the SSH transport,
no request is sent or answered past the deadline the caller gave the session. The login password is
held for the moment of login only: one plain copy is made for the SSH login and wiped after, and the
SSH library keeps its own while it logs in. What the device sends is held while it is read, filtered
and handed on; the device's hello is kept for the session as the device sent it, and filtered each
time it is read; the text of its SSH error stream is kept, up to a fixed bound, until it is handed
over; and the device's own text of a diff awaiting approval, and of the record of a confirmed
commit, is kept for netconf's own comparisons and leaves only through the policy's filter.

The terms used below:

- The **ordinary policy** is rules under a floor of top-level trees that cannot be deleted whole;
  the **read-only policy** reads, runs show and changes nothing; the **open policy** turns the
  filter off at an access level the caller chooses.
- The **raw request** is a request the caller writes itself, about which no policy is asked.
- The **pin** is the fingerprint of the device's host key, given by the caller before connecting.
- The **candidate** is the configuration that changes are loaded into before a commit; it is
  shared by everyone working on the device.
- The **change flow** locks, loads and shows the diff, and then commits only what was shown.

## 2. What is protected

| Ref | Asset | Examples |
|---|---|---|
| A1 | The device's configuration and running state, against changes the policy does not allow | a top-level tree deleted whole; a protocol removed; a restart, a cleared session or a file written on the device by a command |
| A2 | The device's secrets, as they pass through netconf on the way to the caller | hashed and obfuscated passwords, keys of routing protocols and tunnels, secrets shared with login servers, private keys, public SSH keys |
| A3 | The login password | the password of the user netconf logs in as |
| A4 | The certainty about which device is answering | the host key the device shows in the handshake, held against the pin |
| A5 | The truth of what the caller is told | a refusal that sent nothing; a device that said no; a commit that is live while a later step failed; an outcome that is unknown |

**Not protected, and not treated as secret.** A certificate passes the read filter: it is made to
be shown. No rule hides an SNMP community or a BGP community for being one: they are useful
information, and anyone who can read the configuration on the device can read them there. The NTP
authentication key is of the same kind and is not regarded as sensitive either; the filter hides it
all the same where it is written as a key, with the keys that are secrets (SPEC-filter). The rest
of the configuration comes back as the device wrote it, since netconf hides the device's secrets,
not its configuration; reading the trees that carry the device's authentication secrets and key
material takes a grant of its own. A diff comes whole, whatever the read grants, with the secrets
taken out as everywhere else, because a diff with a part held back would be approved unseen. The
host key is no secret either: the device shows it to anyone who opens a connection.

## 3. Who is on the other side

| Ref | Actor | Can do |
|---|---|---|
| T1 | The caller's own program, or the layers above its policy, being wrong or taken over | ask for any read, command or change: a payload built wrong, an empty variable, the wrong device, input that got further than it should |
| T2 | Someone on the network path between the caller and the device | read, alter, drop or inject traffic, and answer in the device's place |
| T3 | A device that is faulty, misconfigured or hostile | send any bytes at any pace, or none: a message that never ends, an answer to something else, data no request asked for, text aimed at a log |
| T4 | Other people and programs working on the same device at the same time | load into the shared candidate, lock it, discard it, commit it, and commit after a confirmed commit |
| T5 | Someone who reads the caller's logs and error reports | read everything netconf put into an event or an error |
| T6 | Someone who records the traffic in order to decrypt it later | keep the encrypted session and break its key exchange later, with a quantum computer |

**Outside the model, because nothing netconf does could hold against them:**

- Whoever can change the caller's source or runs code in its process: the policy is set in that
  source, and the password and every answer pass through that memory.
- The people who administer the device: they reach the equipment without netconf, and the device's
  own access control is what governs them.
- Whoever holds the device's private host key: to netconf they are the device.
- The SSH library, the XML reader and the secret types netconf builds on, and the cryptography
  beneath them: they are relied on.

## 4. What netconf promises

Each promise is given with the condition it holds under, and the document that explains how.

### 4.1 Against the caller's own program (T1)

- **Nothing is permitted until the caller binds a policy:** a session without one refuses every
  read, command and change made through its operations (SPEC-filter).
- **A change, a read or a command the bound policy does not allow is not sent,** provided the
  caller uses the operations and not the raw request, and binds the policy its source meant:
  netconf enforces the policy it holds, and binding another replaces it. The refusal comes before
  anything is sent, and says what was refused and why (SPEC-filter, SPEC-answers).
- **What the filter judges is exactly what is sent:** a payload with a line the filter cannot read
  is refused whole, comments are taken out before sending, and a read filter is sent as it was read
  (SPEC-filter).
- **A protected top-level tree cannot be deleted whole,** nor a logical system or tenant, one or
  all of them at once, under any policy but the open one, whatever the rules grant; a word the
  device may read as a protected tree's name is read as that tree. The trees are the built-in list
  unless the caller gave one of its own, the logical systems and tenants are protected whatever the
  list holds, and inside a tree the rules decide (SPEC-filter).
- **What the filter cannot read is refused** unless the caller chose the open policy at full
  access: a line that deletes or replaces by pattern, a configuration in text or XML, a load of an
  earlier configuration (SPEC-filter).
- **The form of what is sent holds under every policy, the open one included:** a command is one
  line of printable ASCII and tabs, with its quotes closed and no single quote or hash outside a
  quoted string in the command itself, a commit comment is one line, a set payload parses, a read
  filter is well formed, and a raw request is one request. A line break in a command is a second
  command to the device, whoever sent it (SPEC-filter, SPEC-session).

### 4.2 Against someone on the network path (T2)

- **Nothing secret is sent before the device has shown the pinned key:** the key is checked in the
  handshake, before the login (SPEC-transport).
- **There is no login without a pin, and the pin is compared exactly.** A host certificate is
  refused even when it carries the pinned key, and so is a key of a type the policy does not allow.
  Observing a device's key sends no credential and pins nothing (SPEC-transport).
- **Only the algorithms of the policy chosen for the device are offered,** and no policy, the
  caller's own lists included, offers a connection without encryption or without an integrity
  check. Every policy asks for strict key exchange, which has an effect only with a device that
  supports it (SPEC-transport).
- **The use of old algorithms is visible:** they are offered only under a policy that names them,
  chosen per device and never for all, and after the modern ones in the legacy set; a connection
  under such a policy is warned in the log the first time per device and marked after that. The mark
  follows the policy, not the algorithm negotiated, which netconf does not learn (SPEC-transport).
- **A request cut off by the network is reported as unanswered,** never as a success or a refusal:
  the caller is told which request got no answer, and the session sends nothing more
  (SPEC-session, SPEC-answers).

### 4.3 Against a faulty or hostile device (T3)

- **A device cannot make netconf hold an unbounded amount of data or wait without limit:** a
  message, the number of chunks it comes in, what the errors and the commit history of one reply
  hold, what its hello holds, the length of a line the read filter reads, the number of elements
  open at once the read filter keeps track of, the filtered text the read filter gives out, the
  error-stream text,
  the login banner and data after the close each have a fixed upper bound, every single wait has
  its limit, and nothing is sent or read past the session's deadline. Time is kept by netconf's
  own SSH transport (SPEC-answers, SPEC-transport).
- **Nothing a device sends makes netconf fail abruptly, and nothing missing is read as an
  answer:** what cannot be read is an error that says so, with what the device sent beside it, and
  where netconf reads something out of a reply, such as the diff or the commit history, a reply
  without it is an error, not an empty result (SPEC-answers).
- **A request is never matched with the answer to an earlier one that went unanswered:** requests
  go one at a time, and after one without an answer the session sends nothing more. A message
  identifier that is present must match; a missing one is accepted, because the equipment leaves it
  out on some replies. Data no request asked for stops the session as far as it has arrived when the
  next request is about to go out; data that comes after that look is read as that request's
  answer, and the close takes the device's next message as its answer (SPEC-session).
- **The framing is what both sides announced:** a device cannot move netconf to chunked framing
  alone (SPEC-session).
- **A failure says which kind it is:** the network failed, the two sides spoke wrongly, or the
  device said no, told apart without reading text; and around a commit, whether nothing was sent,
  the change is live and a later step failed, or the outcome is unknown (SPEC-answers).
- **Device text is filtered first and made printable after,** so making it printable cannot move a
  secret out of the filter's reach, and in an error or a log line it stays on its own line
  (SPEC-answers).
- **netconf does not act on its own judgement of the device:** it does not retry, reconnect or
  clean up after a request that got no answer (SPEC-session).

### 4.4 Against others working on the same device (T4)

- **What is committed through the change flow is what was shown, or nothing:** the flow takes its
  own lock, and before the commit it compares what the device showed with what it shows now, on the
  device's own text for a change the session prepared, so a change inside a hidden value counts too;
  a change rebuilt from a stored diff is compared after the filter, and the caller takes the lock
  first. On a difference nothing is committed, and the candidate is discarded and unlocked. A bare
  commit takes the whole shared candidate, with what others left in it, and is not refused
  (SPEC-session).
- **netconf's own cleanup discards only under its own lock:** after a failure it discards and
  unlocks only when the session took the lock through its operations (SPEC-session).
- **A policy that can change nothing cannot lock, unlock, discard or check a commit either:** a
  lock shuts others out of the candidate, a discard throws away what they had in it, and a commit
  check confirms a pending confirmed commit (SPEC-filter, SPEC-session).
- **A confirmed commit is confirmed through the session's operations only into the state it was
  made in:** before confirming, the session checks that the device's last commit is still its own
  and that the candidate holds nothing else; otherwise it withholds the commit and says what
  changed, and the device rolls the confirmed commit back by itself when its time runs out. While
  it keeps the record of its own confirmed commit, the session refuses a commit check, which would
  confirm it unchecked. The guard is the session's: a confirming commit on another session is not
  checked, and a session that cannot tell which commit is its own says so and records nothing
  (SPEC-session).

### 4.5 Against readers of logs and error reports (T5)

- **No log event carries a secret netconf can recognise, configuration or diff content, or the
  device's error-stream text.** Events go through a facade to wherever the caller sends them, and
  netconf writes nothing itself (SPEC-answers). Between them, the events of a connection name its
  host, its port and its user.
- **The login password is taken only as a dedicated secret type:** that it enters only in that
  form is held by the types, and the options that carry it can be neither printed nor copied. The
  one copy made for the login is wiped afterwards (SPEC-transport).
- **The secrets the filter recognises are taken out of the replies, the diffs, the hello, the errors
  and what the device said over SSH,** unless the caller's policy lets them through; the device's
  capabilities are made printable and not filtered. The value is replaced by a marker that says a
  value was hidden and how a policy shows it, and the structure is kept wherever the filter can tell
  the two apart; in doubt it takes more. A refusal that quotes a configuration line quotes it so too
  (SPEC-filter, SPEC-answers).
- **The secrets the filter recognises in the device's error-stream text are hidden under every
  policy, the open one included;** the text itself reaches the caller. It is kept apart from the
  answers, bounded and never logged, and the text the transport keeps is wiped when the transport
  is dropped (SPEC-answers).

### 4.6 Against recording traffic to decrypt it later (T6)

- **The post-quantum hybrid key exchanges are offered first,** under the modern policy and so under
  the legacy one, which only adds to it, to keep the session keys, and with them what crossed the
  connection, from someone who records the traffic in order to decrypt it later, with a quantum
  computer. It holds when the device has one of them, since a device without them negotiates a
  classical one as before, and when the caller's own lists keep them; netconf does not learn which
  key exchange was negotiated (SPEC-transport).

## 5. What is the caller's

netconf gives the mechanism and reports; these are left to the caller on purpose.

- **Choosing the policy.** A library that decided the policy would be useless to anyone with a
  slightly different need, and a policy that could be changed from outside would not be a boundary.
- **Choosing a way out, and owning what it gives up.** The raw request, a floor of its own, the
  open policy, letting the device's secrets through and a bare commit are each a choice made in the
  caller's own source. The raw request exists for what netconf has no operation for, and the open
  policy for a caller that must read, write and delete everything; netconf does what it is told and
  says plainly what each gives up.
- **Deciding that an observed host key is the right one.** netconf can show a device's key without
  a password, but cannot know whose key it is; turning an observed key into a pin is meant for a
  person, since without a pin nobody knows who answers at the address.
- **Keeping to one piece of work at a time towards a device, across sessions.** The lock, the
  comparison of the change flow and the guard over a confirmed commit belong to one session, and
  netconf sees no other; pooling and scheduling belong in the layer above.
- **Protecting its own memory, its logs, and the password before it is handed over.** netconf wipes
  its own copy of the password but cannot reach the caller's process, and what the caller stores of
  an answer under a policy that lets secrets through holds those secrets.
- **Deciding what to do with an outcome.** netconf reports what happened and gives tools for what
  comes after, such as a step-by-step check of a device and the device's commit history. It sends
  only the requests a call needs, the call's own, the reads its guards need and the clean-up after a
  failure in the change flow, and nothing by itself between calls: the caller holds the whole logic,
  and decides well only when told the truth.

## 6. Assumptions

- The caller sets the policy in its own source, and binds it to the session before use.
- The pinned key really is the device's: it was observed and approved before it was pinned.
- The cryptography, the SSH library, the XML reader and the secret types do what they say.
- The device's own access control is in place for what a command may do: an ordinary show runs
  under the login class of the user on the device, which netconf does not try to reproduce.

## 7. Known limits

- The caller's own algorithm lists choose among the names netconf offers; they cannot add one.
- A place in the connection options for naming the device's platform is reserved, and has no effect.
- There is no keepalive: a session lives under its own deadline.
- The filter reads changes in set form only: a configuration loaded as text or XML, also through
  the change flow, needs the open policy at full access.
- The SSH library has no hmac-md5, so a device that offers only that cannot be reached.
- The device's error-stream text is free text, and the filter hides the secrets whose shape it
  knows; a secret written there in another form reaches the caller the text is handed to. That is
  why the text is kept out of the log and bounded, and why what the transport keeps of it is wiped.
- A name the caller gives in its configuration that is also a statement whose value is a secret
  wherever it stands, such as secret or token, is not supported: in set form, and in text on one
  line, it is read as that statement, and the rest of the line is hidden. A community's name is the
  exception.
- A secret XML element is read as holding text alone: one that holds another element on the same
  line is hidden up to the first closing tag on that line, and the text after that tag is not.
- Inside a device's error, a comment or a processing instruction inside a secret element is read as
  text, and the element it stands in does not hide it.
- A password in a URL is not hidden when it holds an `@` together with a `;`, a `,` or a `'`, or a
  character that cannot stand unencoded in that part of a URL (a space, an ASCII control character,
  `/`, `?`, `#`, `"`, `<`, `>`, `{`, `}`).
- The SSH layer needs the password as plain text for the login: netconf makes one copy and wipes it
  after use, and the SSH library keeps its own copy while it logs in, outside netconf's control.

## 8. References

Inside netconf:

- SPEC-netconf — purpose and structure.
- SPEC-filter — the policy and the read filter.
- SPEC-session — the hello, requests, the change flow and the confirmed commit.
- SPEC-transport — SSH, the host key, login, algorithms and time.
- SPEC-answers — failures, bounds and logging.

Outside netconf:

- RFC 6241 — Network Configuration Protocol (NETCONF).
- RFC 6242 — Using the NETCONF Protocol over Secure Shell (SSH).

## 9. Revision history

| Spec version | Date | What changed |
|---|---|---|
| 0.1 | 2026-12-06 | First version |
| 0.1 | 2026-12-14 | Corrected: what the events name of a connection |
| 0.1 | 2026-12-14 | Added: the bounds on the commit history, on the hello and on the length of a line the read filter reads |
| 0.1 | 2026-12-15 | Added: the most open elements the read filter keeps |
| 0.1 | 2026-12-15 | Narrowed a known limit: a password in a URL holding ; , or ' is hidden |
| 0.1 | 2026-12-15 | A secret element inside a device's error is hidden |
| 0.1 | 2026-12-15 | Added: the most filtered text the read filter gives out |
