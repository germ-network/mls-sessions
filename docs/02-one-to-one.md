# One-to-one sessions

We want to establish, between two parties,
* continuous post-quantum re-keying, including updating signing keys, 
* over an asynchronous lossy transport
* without centralized state

A 1:1 session can be implemented with a single MLS group, created by the
initiator. Members take turns committing to the group. 

## Design goals

- Post compromise security at a cadence driven by message exchange
- No explicit signaling, implicit and cryptographically backed ack from use
  of transmitted key material
- Header encryption so that wire formats are cryptographically indistinguishable
- Application flexibility about how much key material we can send with each message

## Concept
We want the security properties that users derive from a scheme like
Double Ratchet - opportunistic re-keying driven by message exchange.

Double Ratchet was cheap with EC keys. PQ3, SPQR (ML-KEM Braid),
and TwoMLSPQ added a slower third PQ ratchet, with some complexity. 

Dropping the EC ratchet reclaims some complexity, but now we have to make this
work with PQ object sizes.
Unmodified, using the `0x0021` suite with 192 bit security
produces a ~18kB welcome, 12 kB commits,
and 3 kB overhead on private application messages. 
Our goal is to drive down these costs in this double ratchet and speed up
the key exchange cadence between two users.

## One group of two

A 1:1 session is one MLS group, with SlimMLS framing, with exactly two members.
The initiator creates a group, adds the other party.

Afterwards, each party takes turns making a path-updating commit. 

No proposal messages are permitted to be committed after the one add. 
The two participants must take turns committing.

### Session creation

We assume the existence of an oracle for a keyPackage for every
credential.

Alice creates a session for Bob by:
- creating a new MLS group, using the same leafNode that she currently has posted
- adding Bob using Bob's posted keyPackage. This commit should not update her path,
  so that Bob can refer to Alice's published keyPackage.

Alice can then generate a Welcome for Bob.
- SlimMLS allows us to refer to the ratchet tree leaves (public keys) by reference.
  These leaves can be obtained from the oracle, saving us 12 kB on this first Welcome

This gets our welcome down to ~5 kB with our target ciphersuite.

Welcomes already contain an HPKE encrypted `GroupSecrets` inside of an MLS 
envelope. We want to enclose application data within
HPKE without incurring a second PQ CT, so we place the application data
alongside the `GroupSecrets` before we apply HPKE.
```
struct {
    CipherSuite cipher_suite;
    opaque seed<V>;
    SlimKeyPackageRef initiator;   /* Alice's published keyPackage */
    GroupSecrets group_secrets;
    GroupInfo group_info;          /* leaves by reference */
} WelcomeBody;

struct {
    WelcomeBody body;
    opaque application_data<V>;    /* opaque to MLS */
} WrappedWelcomeContent;

struct {
    opaque kem_output<V>;
    opaque ciphertext<V>;          /* HPKE seal of WrappedWelcomeContent */
} WrappedWelcome;
```

We bind the group to the members by transmitting a seed value, and deriving
the groupId from the seed and both participants:

```
struct {
    opaque seed<V>;                 /* KDF.Nh fresh random bytes */
    SlimKeyPackageRef initiator;
    SlimKeyPackageRef responder;
} GroupIdInput;

group_id = RefHash("MLS 1.0 one-to-one Group ID", GroupIdInput)
```

RefHash is as specified in RFC 9420 §5.2; SlimKeyPackageRef is the reference
SlimMLS defines for a SlimKeyPackage.

On opening a welcome in this format, Bob fetches the keyPackage that the initiator 
field refers to, and verifies its leaf matches Alice's leaf in this group.
Bob then derives the groupId from the seed, initiator,
and the reference to his own keyPackage that the welcome was encrypted to.
If it matches, he knows that the sender intends this group to operate in this 1:1 mode, between these two keyPackages.

### Committing new keys

Bob and Alice now take turns making an empty (path-updating) commit. This
is the mechanism by which we get PCS. A path-updating commit encrypts
a fresh secret to the other member, and introduces a new KEM key for the committer.
These commits are also signed by the committer.

In addition, both members' first commits after the welcome SHOULD 
also update the signing key of the committer's leaf from what was posted
in the keypackage.
(Germ's implementation requires this and rejects a first commit that doesn't
update the signing key.)

### Turn-taking

The resulting commit is on the order of kilobytes. It would be impractical
to staple it, as one would have with an EC key. 

SlimMLS, by referring to PQ objects by reference, allows us to decompose it over
the wire. We make use of the following decomposition:
* The commit **C**, with the signature inline. The size here is dominated by a
  PQ ciphertext of the path secret (1.1 kB) and a PQ signature (3.3 kB).
* The committer's leafNode keys:
  * a new KEM public key **K**
  * possibly a new leaf/agent signing key **S**

Decomposed, we can tighten our responsiveness to commits sent by the other party
so that we can interleave our transmission of the commit. The main gain is from
pre-transmitting **K** and **S** while waiting for their complete commit, which
allows us to take a turn and commit.

We apply a chunking algorithm to each part, labeling each chunk with its epoch,
type, and a key index.

1. Alice is waiting for all of Bob's commit in epoch *e* to arrive.
    * Alice will continue to send application messages in *e* until she receives
    all of **C** (and **S** if applicable). After which she can validate
    and apply the commit and start sending in *e+1*. This also signals receipt
    of **C** (and **S**), so that Bob can now send only his **K** for *e*
    * Attached to her application messages, Alice starts to generate her own **K**
      (and **S** if need be), and send them. Once Alice has sent **K** in full, Alice
      can generate a new **K'** (and **S'**) and send that instead,
      narrowing the compromise window
2. Once Alice receives all of Bob's commit and the **K** it references,
    she can generate her commit, **C**,
    for *e+1*, committing to some **K'** (optionally **S'**) among those she's sent in full or in part.
    She prioritizes putting a full copy of **C** on the wire, then iterates through
    sending **C**, **S**, and **K**.
   * On receiving any chunk of Alice's **C** for *e+1*, Bob knows that Alice
     has received all of his prior commit and **K**. Bob can now start transmitting his **K**
     ahead of his next commit.
   * On receiving **C**, Bob can match it to any **K**, **S** he's already received
   * Bob can commit with the next message, once he's received and verified **C**, and received **K** and **S**.


![Alice and Bob's turns: each commit crossing in chunks, the two arrivals that change epochs, and the epoch each member is in](images/one-to-one-turns.svg)

![When each KEM key is sent ahead, replaced, named by a commit, sent until the first chunk of the peer's next commit arrives, and deleted](images/one-to-one-keys.svg)


### Closing an epoch

Every envelope carries (inside of header encryption) the last generation the
sender used in the previous epoch.

### Application messages

Application messages are not signed. This lets us drop the ~3 kB PQ signature.
Only a member of an epoch can derive the secret tree, so with
only two members implicit auth is sufficient.

### Enclosing Chunks

The chunking and enclosing mechanism is described in Envelope (in progress).

### Header encryption

We want to hide the MLS message metadata, so we apply an outer AEAD to all our
messages, using a header key derived from the epoch of the message.

### Sizing

With cipher suite 0x0021 (ML-KEM-768, ML-DSA-65), for illustration. A
reference is 49 bytes; a signature 3,309; a signature public key 1,952; a KEM
public key 1,184.

| Message                                             | Size           | Chunked? | 
|-----------------------------------------------------|----------------|----------|
| Welcome                                             | 5.2 kB         | no       |
| Commit with a new signature key (e.g. first round)  | 8.3 kB         | yes      |
| Commit with the same key                            | 5.0 kB         | yes      |
| Application message                                 | ~150 B + text  | no       | 

We're able to reach these sizes by leaving out two KEM public keys.
The committer's new leaf key is sent separately, ideally ahead of the commit.
The parent node key isn't needed, so we don't send it.
So a commit with the same key is about 500 Bytes of SlimCommit, a 1.1 kB
path ciphertext, and a 3.3 kB signature. A commit with a new signature key
adds an additional signature under the old key. The new signature key is
also sent separately from the commit.

## Modifications from MLS and SlimMLS

Summarizing all the behavioral changes we introduce from spec behavior in
RFC 9420 or the SlimMLS draft:

| Departure                                   | Rule changed                                              |
|---------------------------------------------|-----------------------------------------------------------|
| Sending from the previous epoch after creating a commit    | RFC 9420 §15.2: a committer applies its commit before encrypting any new application message |
| Unsigned application messages               | SlimMLS §9.2: the signature is present whenever the content is an application message |
| Applying HPKE to `GroupSecrets` + application data  | MLS Message containing HPKE-encrypted `GroupSecrets`              |
| HPKE context of a single-signature commit   | Unresolved in SlimMLS §9.4 draft 1
