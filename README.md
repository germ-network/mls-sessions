# Post Quantum Sessions using Messaging Layer Security

Given a domain of identities, and a sequence of identity keys for each
identity over time, we want to establish end to end encrypted sessions
between those identities, terminating at the most current identity key.

This repository outlines the use of MLS to do so. In particular, using Post
Quantum (PQ) suites and easing some of the operational challenges of the
resulting key and ciphertext sizes.

We depend on the [Slim MLS](https://datatracker.ietf.org/doc/draft-robert-mls-slim/)
draft to reduce some duplication and allow us to transmit large object out of
band.

We have a general scheme for sending messages among a closed roster using 
MLS groups exclusively for each member. This is a development of the 
[Distributed MLS draft](https://datatracker.ietf.org/doc/draft-xue-distributed-mls/)
and will inform changes to it.

In the one to one case, we can actually collapse it into a single MLS
group where the members take turns. This affords us some opportunities
for other optimizations, which warrant an independent draft.

## Design documents

- Sessions (in progress)
- [One-to-one sessions](docs/02-one-to-one.md)
- [Sending groups](docs/03-sending-groups.md)
  - [Closed roster](docs/03a-closed-roster.md)
  - [Incorporating updates](docs/03b-incorporating-updates.md)
- [Envelope: header encryption and chunked objects](docs/04-envelope.md)
- Changes to MLS and SlimMLS (in progress)

## Specifications

TBD

## Status

In draft.

## Out of scope

Credentials, session management, and transport.
Refer to [Comm Protocol](https://github.com/germ-network/comm-protocol-pq)
for an example of a full stack built around these sessions.


## Authorship
README's and prose such as docs are directly authored by humans. 
LLM's may be used for formatting and generating pseudocode/schema. 

Code and specs may be llm-generated.
