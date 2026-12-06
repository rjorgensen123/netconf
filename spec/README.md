# The specification of netconf

These documents say what netconf is for, how it is built, which choices were made and why. They
give the direction, the important lines and the structure, with the reasons; whoever writes the
code chooses within that frame. The documents hold no code, and stand on netconf alone: each points
only to the others here and to public sources. This index also says how they relate to the other
documents of the repository.

A reader should be able to read them without the code, judge the design from them, and then find
the code easier to read.

## Where to start

Read **SPEC-netconf** first: it says what netconf is for, the principles the design follows
everywhere, and the parts it is built from. **THREAT-MODEL** then says who is on the other side,
what netconf promises against each, and what it leaves to the caller. The other documents each
take one part.

## The documents

| Document | What it specifies |
|---|---|
| [SPEC-netconf](SPEC-netconf.md) | the purpose, the principles, the structure and the shared vocabulary |
| [THREAT-MODEL](THREAT-MODEL.md) | what is protected, against whom, what is promised, what is the caller's, the assumptions and the known limits |
| [SPEC-filter](SPEC-filter.md) | the policy for changes, reads and commands, and the read filter for the device's secrets |
| [SPEC-session](SPEC-session.md) | the hello, the framing, requests and answers, a request without an answer, the change in two phases, the confirmed commit, closing |
| [SPEC-transport](SPEC-transport.md) | the transport boundary, SSH, the host key, the login, the algorithm policy and time |
| [SPEC-answers](SPEC-answers.md) | the kinds of failure, the outcomes at the device, the device's content, bounds and logging |

The documents are still being worked through.

## How the documents fit together

SPEC-netconf is the top: every other document works out one of its principles for one part.
SPEC-transport is the ground the session stands on, and SPEC-session is what the filter is bound
to. SPEC-filter is the reason the rest exists. SPEC-answers runs across all of them: it says how
each part tells the caller what happened. THREAT-MODEL gathers the promises of the others and
names the document that explains each.

## How they relate to the other documents of the repository

The specification says why and in which direction. What each operation accepts, refuses and
answers is in the API reference, `docs/API.md`, which is the contract. The filter's rules in full
are in `docs/Filter.md`, the guide is `docs/Usage.md`, and the rules a change to the code follows
are in `DEVELOPMENT.md`. Where a specification document and the API reference seem to differ on
what the code does, the API reference describes the code and the specification gives the reason.

## Conventions

- **Versions.** A document's *spec version* is its own and changes with the design. It is not the
  version of netconf. **Applies from** names the first version of netconf a document describes.
- **The caller** is the program that uses netconf; **the device** is the equipment a session talks
  to. The other shared terms are defined in SPEC-netconf.
- A document names nothing from the code but the texts a caller reads, such as the marker the read
  filter leaves; it speaks of the session, the transport, the policy and the read filter in plain
  words. The names are in the API reference.
- A rule is stated as one sentence in bold, with its reason in the same paragraph.

## References

Inside netconf: the documents in the table above. Outside netconf: each document lists its own.
