# Closed roster

The first kind of roster we define is the **closed roster**. The roster is defined at creation. It cannot grow, but members can remove inactive members and protect an active core's ability to
attain post-compromise security. 

## Roster extension

### Extension type and content

The `ClosedRoster` GroupContext extension contains the whole, fixed
roster of participants' reference identifiers. The roster
is sorted by the bytes of the reference identifiers.

The application must provide a mapping from credentials
to reference identifiers; that mapping must be immutable.

```
struct {
    opaque reference_identifier<V>;
} RosterEntry;

struct {
    RosterEntry seats<V>;      /* a seat's number is its index here */
    opaque salt<V>;            /* KDF.Nh fresh random bytes */
} ClosedRoster;
```

### Bundle ID

The bundleID is the hash of the roster extension object,
committing to the roster.
```
bundle_id = RefHash("draft-mls-closed-roster", ClosedRoster)
```

The salt allows the same members to have more than one session.

### Invariants

When joining a group, a member should check
* the bundle ID is the hash of the roster extension
* the roster is sorted, with no repeats
* the leaves are in sort order

as well as the following invariants, which also hold on each commit:
* the roster extension and bundle extension remain unchanged
* the credential at leaf 0 matches the owner's seat
* the set of reference ID's of every leaf maps injectively onto the roster

Only the owner's leaf position is fixed at leaf 0,
the rest are mapped to seat by credential.

When creating a group, the remaining members must be added in sort order.
Members are only added in the owner's first commit, so a Welcome can only be
to epoch 1.

### Contraction

Users can remain in the session if they receive all commits from all users
eventually.

This construction operates efficiently if all parties are online and frequently
incorporate new keys and secrets, allowing everyone to drop older epochs.
A long-offline member, however, can constrain the security properties of the
chat by requiring other members to continue to encrypt new secrets to a
key that hasn't rotated. It also builds up a backlog of commits between
active members, that they have to ensure the offline member receives.

We can allow for the application to independently heal by dropping inactive
members according to some policy. We take a simple, bounded commutativity policy:

* Any member Alice can remove any other member, e.g. Bob, in Alice's sending group.
* When other members observe Alice's removal, they follow suit and remove Bob.
* Those members should continue to process Bob's commits until every remaining member
  has acknowledged Bob's removal with a removal of their own.
  * Afterwards, they can stop processing handshake messages from Bob
* After seeing Alice remove Bob, members must no longer follow Bob's removals, if they observe one.
  * E.g. if Bob removes Alice, and Charlie observes this after observing Alice remove Bob,
    Charlie keeps Alice in their group.
  * If Dawn observed the removals in the opposite order, and removed Alice instead of Bob,
    Charlie follows Dawn's removal of Alice when Charlie observes it, and must before
    importing from Dawn.

Because importing introduces a causal dependency across groups,
a member must follow the removals made in that group up to that epoch or earlier
before importing a secret from that epoch.

Members normally converge on an agreed upon set of contracted roster. In some
pathological cases with multiple concurrent removals, members may end up in disjoint sets. 

A removal is effected either as a commit of a removal, or can be implicit in
the first epoch by skipping that member when adding. Other members should treat
this as a removal.

When Bob sees that a member he hasn't removed has removed him, he should stop
committing and sending application messages. We don't rely on Bob continuing
to send his already constructed commits, which other users may need to depend on.

E.g. If Charlie imported a secret from Bob's group and Dawn never receives that
commit from Bob, Dawn is locked out.
To prevent this, when Charlie removes Bob, Charlie catches Dawn up on the
secrets from Bob that Dawn needs to stay in Charlie's group.

Charlie does this by encrypting to Dawn's leaf key:

```
struct {
    opaque destination_group_id<V>;   /* Charlie's group */
    uint64 epoch;                     /* the epoch his commit leaves; 0 for a Welcome */
    ImportPskId id;                   /* which import from Bob this is */
    optional<ScopedSecret> scoped_secret;
    optional<SlimLeafNode> leaf_node; /* Bob's leafNode, if the commit copied it */
} CatchUpContent;
```

If Charlie's commit also copied Bob's leafNode, Charlie also needs to include the 
leafNode for Dawn to compute the tree hash.
We choose to encrypt to Dawn's leaf key rather than under the epoch secrets tree,
so that Charlie shares this only with Dawn and not everyone in the epoch.

This catch-up value only allows the holder of Dawn's leaf key, with the commit and access
to the prior epoch, to enter the next epoch. It removes the causal dependency
on a Bob commit which may no longer arrive.

Dawn never encrypts to this leaf_node, so it is safe to take Charlie's word for it.

Removing one's self is out of scope of this construction; it could e.g. be handled
at the application layer.
