# Sending groups

We want an asynchronous conversation between 
multiple participants, backed by post-quantum 
end-to-end encryption with continuous re-keying
without introducing centralized state.

We do this with MLS by assigning each member a sending group.
This idea is similar to the sender keys construction; we use
MLS as the framework for each sender to advance their state
epochally, updating their view of other parties, and
updating the secret they use to send messages to other parties.

## Design goals

- Any member can send at any time, without waiting for messages from another user.
- Members can distribute new encryption and signing keys, and incorporate new keys they observe about other users.

## Concept

The core premise of RFC 9420 is that given consensus
on state (commit order), MLS gives you consensus on a shared
secret.

We choose not to pursue consensus on state, but instead localize
state so that each member has local state 
(in the form of an MLS sending group).

We lash these sending groups together in a framework where
- each member broadcasts a sequence of new keys over time, forming a distributed set of N sequences.
- As members observe more of these sequences, they advance their slice of the set monotonically forward.
- Users can achieve post-compromise security by
  - Distributing freshly generated keys and secrets
  - Incorporating new keys and secrets they receive from others.

## Sending Group Session
A sending group session is established among a **roster** of **members**. It comprises a **bundle** of MLS groups, one for
each member.
Each member occupies a numbered **seat** in the roster,
and owns the group for that seat.
These MLS groups operate as a sending group. The sender (creator)
at leaf index 0 is the only member who can commit or send
messages in the group; all other members only receive messages in it.

These sending groups are bound together in two ways:

**LeafNode copying** A member Alice introduces new leafNodes (public keys)
for themselves by making a path-updating commit in their own sending group.
Rather than independently update Alice's leafNode in Bob's sending group, Bob copies Alice's leafNode from Alice's own sending group.
These sending groups are not fully independent MLS groups, they
represent slices of the same bundle of N identity sequences.
LeafNode copying allows us to represent these slices as MLS groups.

**PSK injection** A member Alice introduces a new secret in her
sending group by making a path-updating commit. Other members
can derive security from that newly generated and distributed secret
by exporting a value from that epoch in Alice's sending group, and
importing it into their own sending group as a pre-shared-key (PSK).

### Credential Evolution
Using the terminology of RFC 9420 §5.3.1, each seat must have a fixed
reference identifier, and the roster may not have more than one seat
with the same reference identifier.

The sending groups construction is designed to facilitate updating the presented credential
for each seat through an ordered sequence of changes as the
reference identifier remains the same.

This sequence is the series of leafNodes (including credential) for the sender in their own sending group, in each epoch. 

We assume the existence of a keypackage oracle for every
reference identifier. If a member's sending group has not yet been
observed, the keyPackage oracle serves as a fallback.

To ensure consistency across the sending groups, we introduce
a notion of leafnode copying, allowing senders to update 
leafNodes in their sending group using the leafNode that others
commit in their sending groups.

### Sending Group Construction

The owner creates the group, and occupies leaf 0. Within this group,
other members only receive messages from the owner. They use their own
sending group to answer.

Groups can be created lazily. A member Alice can process leafNode updates from 
other members in their sending groups before creating
Alice's sending group when needed.

Alice should construct her group with the latest leafNode for each
seat, falling back to a keyPackage if they don't have a leafNode
they can copy. Alice adds everyone in her first commit. Per RFC 9420,
updating her path is optional, it would increase the size of the welcome.

Epoch 1 counts as Alice's first broadcast. Her leafnode in epoch 1, whether or
not it was updated here, counts as the first leafNode that others can copy,
taking precedence over fetching a keyPackage from the oracle.

#### Joining

To verify the tree, a joiner needs the signature, signature key, and credential
of every leafNode. SlimMLS packages these as references, and they mostly 
don't need to transit the wire with the Welcome:

* copied leafNodes can be copied from that member's own group. 
* keyPackage leafNodes can be copied from the keyPackage oracle, which should
  serve a look-back window of published keyPackages.
* If the owner's first commit updated their path, that leafNode does need to be
  transmitted with the Welcome

To keep the welcome size down, when creating a group, Alice should use a leafNode
for herself from a published keyPackage of her own, so that others can fetch it
from the oracle rather than transmit it over the wire.

The application can choose whether or not to replace this leafNode in the first commit.

#### Sending Group Extension
An MLS group declares it is a sending group in a bundle
for a particular roster with a GroupContext extension:

```
struct {
    opaque bundle_id<V>;       /* the same in every group of the bundle */
    uint32 owner_seat;         /* differs per group */
    optional<ExtensionType> roster_extension;  /* how membership is managed */
} BundleContext;
```
This object is immutable for the lifetime of the group.
The owner's sending group groupId is derived from this `BundleContext` and the group's cipher suite:

```
struct {
    CipherSuite cipher_suite;
    BundleContext bundle_context;
} SendingGroupIDInput;

group_id = RefHash("draft-mls-sending-group", SendingGroupIDInput)
```

Where the bundle ID comes from is up to the roster extension. See
[Closed roster](03a-closed-roster.md).

We leave room for other kinds of roster rules, but initially we define a closed roster.
