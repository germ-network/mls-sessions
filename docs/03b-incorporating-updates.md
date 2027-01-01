# Incorporating updates

In MLS, a member can update their leafNode by constructing an Update proposal,
or by making a path-updating commit that updates their own leafNode.

A committer that makes a path-updating commit also encrypts a new secret
to participants and injects it into the group state.

Recipients adopt the new key and secret by applying a commit.

We mirror this in sending groups with two operations: **Broadcast** and **Incorporate**

## Broadcast

A member can broadcast a new encryption key for themselves by making a
path-updating commit in their sending group. This also incorporates a new secret
into their sending group, distributed in the commit.

SlimMLS allows us to transmit the Broadcast commit in pieces, referring to large PQ
keys and ciphertexts by reference. This helps considerably with sending groups:
- Removes a duplicate signature from the committer's leaf signing key.
- lets us send the new leafNode KEM key separately
- lets us selectively transmit the N-1 PQ ciphertexts in a commit for a group with N members
- lets us not transmit intermediate node keys, which are unused in this construction, since only 
  the group owner ever commits

## Incorporate 

On receipt of another member's Broadcast, a user can incorporate both the new key(s)
and the new secret.

Under SlimMLS, we can incorporate the new secret with as few as 2 PQ payloads:
the committer's signature, and the commit secret encrypted for this recipient.
We can do this by exporting a PSK from the broadcast sending group, and importing it
into the incorporating sending group. We can do this with a pathless commit,
paying just the cost of a PQ signature. 

Possibly later, when the incorporating user receives the Broadcast committer's
new leafNode KEM, the incorporating user can copy that new leafNode
into the incorporating user's sending group with a new operation.

Before sending an application message, a user must incorporate
the newest secrets and keys it has received from each other member.

## Combining

We've defined three steps:

* Incorporating a secret with a pathless commit covering a PSK
* Incorporating a new KEM with a pathless commit covering a copy
* Broadcast, a path-updating commit

These can be combined into a single commit.

### LeafReplacement

We define a new proposal, **LeafReplacement** that is only valid for groups with the
sending group extension. This copies a leafnode verbatim from a broadcast:
either the first epoch of a sending group, or an epoch begun by
a commit with a path update.

This leafNode remains signed over the broadcaster's groupId, and leaf index 0, so signature
checks have to be applied in that context.
Every member takes the leaf from its own view of that group.

```
struct {
    uint32 seat;            /* whose leaf is replaced */
    uint64 epoch;           /* the broadcast that introduced the new leaf */
} LeafReplacement;
```

This operation is valid if:
- the epoch is later than the broadcast that introduced the leaf it replaces
- the owner has imported from that seat at that epoch or later
- the leaf is valid for this group (matching extensions), no duplicate keys

It gets applied like an Update - inserting the new leaf in place, and blanking
the nodes in the path to the root.


### Exporting a secret

After processing a broadcast commit, each member should generate an exported
secret for each other sending group.

We do this by using the safe exporter of the MLS extensions draft
(draft-ietf-mls-extensions §4.4) to first generate a seed value. Then using
that to derive a secret for each other sending group. After which we can
delete the exported seed. This fan-out lets us delete each secret
as soon as a group consumes it.

```
exported      = SafeExportSecret(0xFD06)
scoped_secret = ExpandWithLabel(exported, "draft-mls-sending-group-import",
                                destination_group_id, KDF.Nh)
```

Group IDs are deterministically derived from the seat and bundle ID,
so we can do this even for groups that we haven't yet joined.

### Importing a secret

The recipient can then import the secret for their own sending group
with a PreSharedKey proposal, using the
application PSK type of the MLS extensions draft (§4.5) with component ID 0xFD06.
The PSK is named by:

```
struct {
    uint32 seat;                    /* whose sending group it came from */
    uint64 epoch;                   /* a broadcast in that group */
    opaque epoch_authenticator<V>;  /* of that epoch, RFC 9420 §8.7 */
} ImportPskId;
```

A receiver looks up the PSK by seat and epoch and epoch_authenticator.

A member may receive multiple broadcasts before incorporating. They only need
to incorporate the secret from the newest broadcast.

## Causal dependency

What the export/import gives us is the property of **causal dependency**:
you can only be in the epoch where a key was imported, if you were also in
the epoch where the key was exported from.

This means that commits have to be processed in this order too. 

We do allow for rescinding this dependency after the commit is created, e.g.
if we remove the user whose epoch it depends on, and we can't rely on them to
complete delivery of their commit.

### Data dependencies

With SlimMLS, we also have a dependency of commits on the ciphertext and any new
signature keys.

MLS metadata helps us resolve these dependencies - both the groupId and epoch of a message
and the PSK ID's in a commit or Welcome. As does the SlimMLS references to large objects.

## Ratcheting Distributed State
Receipt of this secret-incorporating commit ack's receipt of the source epoch.
It's each sender's responsibility to track which commits and welcomes of theirs haven't
yet been ack'd and to keep sending them until ack'd.

Since the KEM key is packaged separately from the commit, the sender can stop
sending it to a recipient when the recipient has returned a commit that has copied
that KEM key (or a newer one) with a LeafReplacement (or LeafAdd).


## Deleting keys

A member who is slow to ack holds back everyone else:

- Alice has to keep the private key of each of her leafNodes until every other
  member has copied a newer one in their sending group.
- To facilitate removal, Alice has to keep secrets she imported into her own group
  until she's sure that no one else needs a catch-up for removing the source of
  that secret

This motivates removing members who haven't incorporated broadcasts in a timely
manner.

## Creating a sending group from copied leaves

We need an additional operation for copying leaves when creating a group,
alongside Add. A LeafAdd:

```
struct {
    uint32 seat;            /* whose leaf is added */
    uint64 epoch;           /* the broadcast that introduced it */
} LeafAdd;
```

It is valid:
- in the owner's first commit, and the seat has no other LeafAdd or Add in this commit
- the specified epoch is the broadcast that introduced the leaf (as opposed to later epochs)
- the same commit imports a PSK, for that seat, at that epoch or later
- the leaf is valid for this group, as in LeafReplacement

LeafAdd is applied like an Add: the leaf is inserted into the next empty location,
in order with any Adds. For that user, the Welcome is encrypted to that leaf's KEM key
(in place of the init key in the keyPackage).
