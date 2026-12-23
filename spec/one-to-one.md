# One-to-one sessions: Specification

Status: draft for review. Drafted by Claude Opus 5.6.

The design is [docs/02-one-to-one.md](../docs/02-one-to-one.md) ("the design"). This
document adds the formats and procedures the design leaves open. The choices that a reviewer
may want to change, and every departure from the design, are in numbered blocks that give the
reason and an alternative. Field widths and numeric limits are stated without one.

| Decision | Section |
|---|---|
| 1. The recipient commits first | 3.1 |
| 2. The first commit must change the signature key | 3.2 |
| 3. Every commit has a framing signature, for now | 3.2 |
| 4. The recipient may send before its first commit | 3.2 |
| 5. No recovery inside a session | 3.4 |
| 6. `WrappedWelcome` has no length headers, and has padding | 4.1 |
| 7. `application_data` has no signature | 4.3 |
| 8. One header key for each epoch and sender, and a random nonce | 5.1 |
| 9. Trial decryption, no hint | 5.2 |
| 10. Lengths come from a few classes | 5.5 |
| 11. The ML-KEM bias stays, for now | 5.5 |
| 12. Chunks are repeated byte ranges, no erasure code | 6.1 |
| 13. K is repeated until the peer's commit is applied | 6.4 |
| 14. Two generation counts | 7 |
| 15. Three past epochs | 7 |

## 1. Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as in BCP 14
([RFC2119], [RFC8174]) when they appear in all capitals.

Structures use the presentation language of [RFC9420] Section 2.1. `opaque x<V>` has the
variable-size length header of its Section 2.1.2. A vector written `opaque x[n]` has no
length header; where `n` isn't fixed, the vector takes the rest of the enclosing bytes.
`Nh`, `Nk` and `Nn` are the KDF output, AEAD key and AEAD nonce lengths of the session's
cipher suite, and `Nenc` is the length of its KEM's output ([RFC9180] Section 4). With
cipher suite `0x0021` (ML-KEM-768, AES-256-GCM, SHA-384 and ML-DSA-65, [MLSPQ]) they are 48,
32, 12 and 1,088.

- **Initiator, recipient**: the member that creates the group, at leaf 0, and the member
  it adds, at leaf 1.
- **Body**: the bytes handed to the transport for one delivery, a Welcome (Section 4) or a
  message body (Section 5).
- **Epoch n**: the MLS epoch. Epoch 0 has the initiator alone. The Add commit makes
  epoch 1, the first epoch of the session.
- **C_n**: the commit that leaves epoch n and makes epoch n+1. **K_n** and **S_n** are the
  KEM public key and, if it changes, the signature public key of the committer's new leaf.
- **Part**: one of C_n, K_n and S_n as it is cut into chunks (Section 6).
- **Delivery horizon, D**: the longest time after sending at which the transport can still
  deliver a body. The application sets it. [COMM] keeps undelivered bodies for 90 days.

**Transport.** Bodies can be lost, repeated and reordered. This document assumes that a
member that fetches gets everything that was waiting for it, in any order, before it goes
on. If a body comes later than that, its message can be lost, and nothing else happens
(Section 7).

## 2. The group

A session is one MLS group with SlimMLS framing ([SLIM]) and exactly two members.

1. The initiator creates the group with the leaf node of its own published KeyPackage
   ([RFC9420] Section 11) and the `group_id` below.
2. It adds the recipient with one commit that has one Add proposal, by value, with the
   recipient's published KeyPackage, and no `path`. [RFC9420] Section 12.4 allows this: the
   path "MAY be omitted if (a) it covers at least one proposal and (b) none of the
   proposals covered by the Commit are of 'path required' types", and `add` isn't. The
   commit is not sent, since no other member exists to receive it.
3. It sends the Welcome (Section 4).

Both KeyPackages are SlimKeyPackages of the same cipher suite, which is the group's. The
GroupContext has exactly these extensions, in this order:

| Extension | Content |
|---|---|
| `slim_mls` ([SLIM] Section 12) | empty `extension_data` |
| `required_capabilities` ([RFC9420] Section 11.1) | `extension_types` = [`slim_mls`]; `proposal_types` = []; `credential_types` = the credential types of the two leaves, ascending, each once |

After the Add, `proposals` is empty in every commit. A member MUST reject a commit with a
proposal, an external commit, and a proposal message. It MUST NOT publish a GroupInfo.

```
struct {
    opaque seed<V>;                 /* Nh fresh random bytes */
    SlimKeyPackageRef initiator;
    SlimKeyPackageRef responder;    /* the recipient's KeyPackage */
} GroupIdInput;

group_id = RefHash("MLS 1.0 one-to-one Group ID", GroupIdInput)
```

This is the design's definition. `RefHash` ([RFC9420] Section 5.2) uses the cipher suite's
hash, and takes the label exactly as written here.

**Version.** This label and those of Sections 4 and 5.1 are the version of this document.
A change that an implementation of this text can't process MUST change all three.

## 3. Turns

### 3.1. Who commits

The recipient commits in odd epochs and the initiator in even ones. Every such commit has
an UpdatePath.

> **Decision 1: The recipient commits first.** The first commit is C_1, by the recipient.
> The design's figure says so ("The initiator, Alice, commits in even epochs"), and the
> initiator can't usefully commit before the recipient has answered.
> *Alternative:* the initiator first. Its commit would have to ride in every message until
> the first answer.

A member makes at most one commit for an epoch and never replaces it. A commit made in an
epoch that belongs to the other member is invalid. Two valid commits for one epoch can
therefore not exist, which is the "established way to resolve conflicting Commit messages"
that [RFC9420] Section 14 asks for.

### 3.2. States

A member is in one of three states. `n` is its **current epoch**, the one it sends in.

| State | Meaning |
|---|---|
| **Waiting(n)** | The peer commits in n, and this member hasn't applied C_n |
| **Turn(n)** | This member commits in n, and hasn't made C_n |
| **Pending(n)** | This member has made C_n and doesn't know yet whether the peer applied it. It still sends in n. It can receive in n and in n+1 |

```
initiator starts in Waiting(1); recipient starts in Turn(1)

Turn(n)     -- makes C_n --------------------------------> Pending(n)
Pending(n)  -- accepts any body sealed under n+1 --------> Waiting(n+1)
Waiting(n)  -- C_n is complete and valid, applies it ----> Turn(n+1)
```

To accept a body is to open it and not discard it (Section 5.4).

A member MUST send only in its current epoch. In Pending(n) that is the epoch before its own
commit, because the peer can't read epoch n+1 before all of C_n has arrived. This departs
from [RFC9420] Section 15.2 (see Section 10).

**Making a commit.** In Turn(n) a member can commit once it holds the KEM key of the peer's
current leaf: K_{n-1}, or for C_1 the key in the initiator's KeyPackage. It SHOULD do so
with the first body it then sends. A commit never causes a send of its own. A member that
can't commit yet, or doesn't, goes on sending in n.

The commit is made as [RFC9420] Section 12.4.1 and [SLIM] Section 9.5 say, with these
rules:

- The leaf has a new KEM key: K_n, sent ahead or fresh (Section 6.3).
- A member's first commit MUST change the leaf's signature key. A later commit MAY. The new
  key MUST be one that the member has used nowhere else.
- The leaf MUST NOT have the `OuterKeyPackageHash` component of the KeyPackage leaf it
  replaces ([SLIM] Section 7.2 allows it only where "leaf_node_source is key_package").
- The commit is framed as a SlimPrivateMessage, with zero-length `authenticated_data` and
  no padding. It uses generation 0 of the handshake ratchet, being the only handshake
  message that the member sends in n. It always has a framing signature, made with the key
  of the leaf being replaced.
- The member keeps all it needs of epoch n+1 and stays in n.

> **Decision 2: The first commit must change the signature key.** The design says SHOULD.
> The KeyPackage's key is shared by every session made from it, and a receiver can enforce
> only a MUST.
> *Alternative:* SHOULD, as in the design, with the stricter rule left to applications.

> **Decision 3: Every commit has a framing signature, for now.** [SLIM] Section 9.2 leaves it
> out when the signature key is unchanged, by the single-signature construction of its
> Section 9.4. That construction can't be computed as drafted: the path ciphertext is made
> with the provisional GroupContext, whose tree hash covers the committer's leaf; the leaf
> holds `OuterUpdateHash`; and that covers the reference of the same ciphertext. Until
> [SLIM] resolves this, a commit that keeps the key has two signatures and no
> `OuterUpdateHash`, and costs 8.3 kB instead of 5.0 kB.
> *Alternative:* change the signature key in every commit. That needs no departure from
> [SLIM], but adds S_n (2.0 kB) to each turn.

**Applying a commit.** In Waiting(n), once the member has all of C_n, and S_n if C_n names a
new signature key (Section 6.2), it processes the commit as [RFC9420] Section 12.4.2 and
[SLIM] Section 9.5 say. It also checks the rules above. K_n isn't needed for this. The parent
node's KEM key is never sent: the member derives it from the path secret and checks it
against its reference ([SLIM] Section 9.1).

A commit that fails a check of this document, [RFC9420] or [SLIM] is invalid. The member
discards what it collected of C_n, collects it again, and is otherwise as before. It keeps
the handshake key of generation 0 until a valid commit is applied, so that a forged commit
(Section 9.4) can't use up the key that the real one needs.

A commit whose check can't be finished yet, for example because the issuer of a new
credential can't be fetched, isn't invalid. The member keeps the body that completed it and
processes that body again later (Section 5.4).

> **Decision 4: The recipient may send before its first commit.** Application messages have
> no signature, so its leaf's signature key plays no part in them. Its first body SHOULD
> also carry C_1 (Section 5.5), because what is sent in epoch 1 is protected only by the
> KeyPackage's keys (Section 9.2).
> *Alternative:* require C_1 before or with the first message. The recipient always holds
> the key it needs for C_1, so this would be possible, but it takes the choice of when to
> spend 8 kB from the application.

### 3.3. What arrives in each state

A body is recognised by the header key that opens it (Section 5.2). Parts are labelled with
the epoch that their commit leaves (Section 6.1). The three rows for chunks summarise
Section 6.2, which prevails.

| Arrives | Waiting(n) | Turn(n) | Pending(n) |
|---|---|---|---|
| Body sealed under n+1 | Can't happen | Can't happen | Enter Waiting(n+1) first; then process the body there |
| Body sealed under n | Process | Process | Process |
| Body sealed under n−1, n−2, n−3 | Process if that epoch is kept (Section 7) | The same | The same |
| Body no key opens | Section 5.2 | Section 5.2 | Section 5.2 |
| Chunk of C | C_n: collect. When complete with S_n: apply, enter Turn(n+1) | Skip | In a body under n+1: as Waiting(n+1), entered first. In any other body: skip |
| Chunk of S | S_n: collect | S_{n+1}: collect, if K_{n−1} is held | S_{n+1}: collect |
| Chunk of K | K_n: collect | K_{n−1} if it isn't held: collect; then the member can commit. Otherwise K_{n+1}: collect | K_{n+1}: collect |
| Any other chunk | Skip | Skip | Skip |
| Application message | Deliver. It doesn't change the state | The same | The same |
| Repeat of an application message | The body has no effect (Section 5.4) | The same | The same |
| Repeat of a Welcome | Discard, by its `group_id` (Section 4.3) | The same | The same |

"Can't happen" holds between honest members: the peer sends in n+1 only after it applied
this member's C_n, or after it opened a body that this member sent in n+1. This member has
no key for n+1, so it treats such a body as one that no key opens. An honest peer sends only
one kind of body that this member can't open yet: a message of epoch 1 that overtakes its
Welcome.

What a member sends in each state, all of it sealed under n:

| State | Chunks, in order of priority |
|---|---|
| Waiting(1) | S_2 and K_2, ahead |
| Waiting(n), n > 1, no chunk of C_n has arrived | K_{n−1}, again and again |
| Waiting(n), n > 1, a chunk of C_n has arrived | S_{n+1} and K_{n+1}, ahead, once in full; then K_{n−1}, again and again |
| Turn(n) | S_n and K_n, ahead |
| Pending(n) | C_n once in full; then the bytes of S_n and then of K_n that were never sent; then C_n, S_n and K_n, again and again |

"Again and again" goes on where the last body stopped. S parts exist only if the commit
changes the signature key. Sending keys ahead is optional (Section 6.3).

### 3.4. When a turn is lost

> **Decision 5: No recovery inside a session.** There are no timers, acknowledgements or
> requests to re-send. A member repeats the parts of its commit in the bodies it sends
> anyway, without a time limit, until the peer's own bodies show that they arrived. A loss
> in transit therefore delays a turn and never loses it. What remains is a member that lost
> its state and a peer that is silent, and the remedy for both is a new session.
> *Alternative:* a message that resets the group to an agreed epoch. It would need its own
> authentication and would reopen the question of who may commit.

- **How a member knows its turn.** By its state: it is in Turn(n) and holds the peer's KEM
  key. Nothing else signals it.
- **What it repeats, and until when.** What the last table in Section 3.3 says: all parts
  until it accepts a body under n+1, which shows that the peer applied C_n, and K_n until it
  applies C_{n+1} (Section 6.4).
- **When it gives up.** Never by itself. A member in Pending(n) keeps epoch n+1 ready and
  goes on until the session is dropped, so an answer that comes after months still works. A
  time limit would be a trap: chunks travel only with user messages, so the limit could
  pass before a part had been sent once.

A session that doesn't advance still delivers messages. It only stops healing
(Section 9.3). These are the signs that an application can act on by starting a new
session:

- the peer sends, and the current epoch hasn't changed for a time of the application's
  choosing;
- bodies that no key opens arrive where only this peer can deliver, and no Welcome explains
  them;
- the peer's commit was collected in full and was invalid more than once.

A member that lost its state, or restored an older copy of it, MUST NOT send in the session
again and MUST start a new one. An older copy would use message keys twice and could make a
second commit for an epoch. A member therefore MUST store its state before it hands a body
to the transport. An older copy may not know that the session existed: if its Welcome is
delivered again, the member joins again, and nothing in this document detects that. An
application that restores a member SHOULD replace its KeyPackage and delete the old private
keys.

## 4. The Welcome

### 4.1. Format

```
struct {
    CipherSuite cipher_suite;
    opaque seed<V>;
    SlimKeyPackageRef initiator;
    GroupSecrets group_secrets;     /* RFC 9420, Section 12.4.3.1 */
    SlimGroupInfo group_info;       /* SlimMLS, Section 5.3 */
} WelcomeBody;

struct {
    WelcomeBody body;
    opaque application_data<V>;
    opaque padding[length_of_padding];   /* zero bytes */
} WrappedWelcomeContent;

struct {
    opaque kem_output[Nenc];
    opaque ciphertext[length_of_ciphertext];
} WrappedWelcome;

kem_output, ciphertext =
    EncryptWithLabel(init_key, "one-to-one Welcome",
                     recipient_ref, WrappedWelcomeContent)
```

The body is the WrappedWelcome and nothing else: no `MLSMessage`, no wire format, no length
headers. `init_key` is the init key of the recipient's KeyPackage. `recipient_ref` is the
`HashReference` struct of that KeyPackage's SlimKeyPackageRef with its length header, 49
bytes with cipher suite `0x0021`; it isn't sent. `EncryptWithLabel` is that of [RFC9420]
Section 5.1.3, so that HPKE's `info` is

```
EncryptContext {
    label   = "MLS 1.0 one-to-one Welcome";
    context = recipient_ref;
}
```

and its `aad` is empty. The HPKE algorithms are those of the KeyPackage's cipher suite.

| Field | Value |
|---|---|
| `cipher_suite` | that of both KeyPackages |
| `seed` | the `Nh` bytes used in `group_id` |
| `initiator` | the SlimKeyPackageRef of the initiator's KeyPackage |
| `group_secrets.joiner_secret` | that of epoch 1 |
| `group_secrets.path_secret` | absent: the Add commit has no path |
| `group_secrets.psks` | empty |
| `group_info.group_context` | that of epoch 1 |
| `group_info.extensions` | `slim_ratchet_tree`, which has the three nodes initiator's leaf, blank, recipient's leaf. No `slim_external_pub`. Others MAY follow, and are ignored if unknown |
| `group_info.signer` | 0 |
| `group_info.signature` | the `signature` variant, inline, as [SLIM] Section 5 requires "When either signature is carried inside an encrypted envelope" |
| `application_data` | the application's, or empty |

There is one HPKE ciphertext. [RFC9420] Section 12.4.3.1 seals `GroupSecrets` to the init
key and encrypts the GroupInfo with a key derived from the joiner secret. Here both are
inside the one seal, unencrypted, and `welcome_key` and `welcome_nonce` aren't used.

> **Decision 6: `WrappedWelcome` has no length headers, and has padding.** The design writes
> both fields as `opaque<V>`. Every Welcome would then start with the bytes `44 40` under
> cipher suite `0x0021`, and a relay could pick them out. `Nenc` is fixed by the cipher
> suite, so the headers say nothing. The `padding` in WrappedWelcomeContent is new too, and
> serves Decision 10.
> *Alternative:* the design's structs, for the convenience of a standard decoder.

The initiator MAY send the same Welcome body again. It MUST NOT make a second Welcome for
the same group.

### 4.2. Inspecting

The recipient can do this step without fetching anything. It fails, and the body isn't a
Welcome for this member, if any check fails.

1. Open the body with the private init key of a KeyPackage it holds. If it holds several,
   it tries each, with that KeyPackage's reference as the context.
2. Decode WrappedWelcomeContent. All bytes after `application_data` are zero.
3. `cipher_suite` is that of the KeyPackage, and `seed` is `Nh` bytes long.
4. `path_secret` is absent and `psks` is empty.
5. In `group_info`: the cipher suite is the same, `epoch` is 1, `signer` is 0, and the
   signature is inline. The GroupContext extensions are those of Section 2, except that
   `credential_types` is checked in Section 4.3.
6. `group_id` equals the value computed from `seed`, `initiator` and the reference of the
   KeyPackage that opened the body.

This gives the application the `group_id`, the reference of the initiator's KeyPackage and
`application_data`. **None of it is authenticated yet.** Every input so far is public or
chosen by the sender, so anyone who has both KeyPackages can make a Welcome that passes.
The application MUST NOT take `application_data` as the initiator's before the next step
has succeeded.

### 4.3. Joining

1. The `group_id` is that of no session that the member has joined or turned down. The
   application keeps this record for as long as the member holds the KeyPackage's private
   keys. A Welcome that failed a check needn't be in it, since it would fail again.
2. Obtain the initiator's KeyPackage. Its SlimKeyPackageRef equals `initiator`, and it is
   valid by [SLIM] Section 7.3 and by the application's rules. If it can't be obtained yet,
   keep the Welcome and try again.
3. In the tree, leaf 0 equals the leaf node of the initiator's KeyPackage and leaf 1 that
   of the recipient's own, byte for byte. `credential_types` is as Section 2 says for these
   two leaves.
4. Process the GroupInfo and the joiner secret as [RFC9420] Section 12.4.3.1 says from
   "Verify the signature on the GroupInfo object" on, with the signature key of the
   initiator's KeyPackage.

The member is then in Turn(1), and holds the initiator's KEM key from the KeyPackage.

> **Decision 7: `application_data` has no signature.** To pair other data with a Welcome
> that passes Section 4.3, one needs the signed GroupInfo and the joiner secret. Only the
> initiator has them, and whoever holds the private keys of the recipient's KeyPackage. The
> latter can forge any message of epoch 1 anyway, so `application_data` is as strong as an
> application message. A signature would also turn the first message into proof for third
> parties, which no later message is.
> *Alternative:* put a hash of `application_data` in a GroupInfo extension, for about 50
> bytes. Someone with the recipient's KeyPackage keys, such as a removed device, could then
> not alter it.

## 5. Message bodies

### 5.1. Header encryption

```
struct {
    uint32 sender;       /* leaf index of the member that seals */
} HeaderKeyContext;

header_key[n][sender] =
    MLS-Exporter("one-to-one header", HeaderKeyContext, Nk)      in epoch n

struct {
    opaque nonce[Nn];                         /* fresh random bytes */
    opaque ciphertext[length_of_ciphertext];
} MessageBody;

ciphertext = AEAD.Seal(header_key[n][sender], nonce, "", BodyContent)
```

`MLS-Exporter` is that of [RFC9420] Section 8.5, and `AEAD` is the cipher suite's. The
associated data is empty. The body is the MessageBody and nothing else.

A member derives both header keys of an epoch when it obtains the epoch's secrets, which for
the committer is when it makes the commit. It SHOULD then delete the `exporter_secret`,
unless the application exports other secrets from the epoch. A member MUST NOT seal more
than 2^32 bodies under one key.

> **Decision 8: One header key for each epoch and sender, and a random nonce.** Two keys keep a
> member from opening its own body when it is sent back, and keep the two members' random
> nonces apart. A random nonce needs no state that could be rolled back.
> *Alternative:* derive the nonce from the ciphertext, as [RFC9420] Section 6.3.2 does for
> sender data. It saves 12 bytes, but a body with only chunks has no inner ciphertext to
> sample.

### 5.2. Finding the epoch

Nothing outside the encryption names the session, the epoch or the kind of body. A receiver
tries the header keys of the peer that it holds, newest epoch first: n+1 if it is in Pending(n),
then n, then the kept past epochs. That is at most five keys for each session that the body
could belong to. The application narrows down the sessions, for example by the mailbox. If
none opens it, the receiver tries the body as a Welcome (Section 4.2).

A body that nothing opens is a message whose Welcome hasn't come, a message of an epoch no
longer kept, or not for this member. The receiver can't tell these apart. If a Welcome can
arrive in the same mailbox, it SHOULD keep the body, for no longer than D, and try it again
when one does. Otherwise it discards it. Since anyone who can deliver to the mailbox can send
such bodies, the application MUST limit how many bytes of them it keeps. The same goes for
Welcomes that wait for a KeyPackage and bodies that wait for a commit's check (Section 3.2).

> **Decision 9: Trial decryption, no hint.** The candidates are few and an AEAD failure is
> cheap.
> *Alternative:* a short keyed tag in front of the body. It saves the trials, but is one
> more thing to derive, and tags could repeat within an epoch.

### 5.3. Content

```
struct {
    uint32 generations_previous;    /* used in epoch n-1 */
    uint32 generations_before;      /* used in epoch n-2 */
    Chunk chunks<V>;                /* Section 6 */
    optional<MLSMessage> message;
    opaque padding[length_of_padding];   /* zero bytes */
} BodyContent;
```

- `generations_previous` and `generations_before` are explained in Section 7.
- `message`, if present, is an `mls_slim_private_message` with content type `application`,
  zero-length `authenticated_data`, no padding of its own, and **no signature**: the
  `signature` of its SlimFramedContentAuthData is the absent optional, as the design says.
- A body with no chunks, no message or neither is valid.

A commit is never sent as `message`, only in chunks.

### 5.4. Processing a body

A receiver processes a body in this order, and as one step: if the body is discarded, none
of it has an effect.

1. Open it (Section 5.2). Let `e` be the epoch of the key that opened it.
2. Decode BodyContent. Discard the body if it is malformed, if a padding byte isn't zero,
   if `message` has another wire format or content type or has `authenticated_data`, or if its
   `group_id` or `epoch` isn't the session's `group_id` and `e`.
3. In Pending(n), if `e` is n+1: enter Waiting(n+1).
4. Take the generation counts (Section 7).
5. Process the chunks in order (Section 6.2). Apply a commit that they complete. An invalid
   commit doesn't discard the body: what was collected of it is dropped (Section 3.2), and
   step 6 follows.
6. Decrypt `message` in epoch `e`. Its sender MUST be the peer's leaf, and it has no
   signature and no padding. If a check or the decryption fails, for example because its
   generation was opened before, discard the body.

A repeated body with a message is thus discarded whole. One with only chunks can't be
recognised, and needn't be: at worst a part is collected again, and the counts are the same
in every body of an epoch.

If the application has to check something about a commit, such as the new leaf's credential,
it does so before it keeps the new state or reads the message. If it can't decide yet, it
keeps the body, and processes it again later from the state before step 1.

### 5.5. Length

The sender chooses the length of each body, by a policy that the application sets for the
session. It fills what the counts and the message leave free with chunks, if it has any to
send, and the rest with padding.

> **Decision 10: Lengths come from a few classes.** Every body, Welcomes included, SHOULD be
> padded so that its whole length is 1, 2, 4, 8, 16, 32 or 64 KiB, or a multiple of 64 KiB
> above that. A Welcome of about 5.4 kB then has the length of any other 8 KiB body. A
> receiver doesn't check the length.
> *Alternative:* one length for every body, which hides the most and costs the most; or no
> padding, which lets a relay recognise Welcomes by length.

The first body that carries a commit SHOULD be long enough for all of C_n, which is the
design's "full copy of **C** on the wire". With cipher suite `0x0021` that is a 16 KiB body,
which also has room for S_n and K_n, so that one body can hold a whole turn. An application
whose transport has a lower limit, or that doesn't want to show when it commits, spreads
C_n over more bodies.

One difference between a Welcome and a message remains in the bytes. `kem_output` isn't
uniformly random: ML-KEM-768 maps the 3,329 values of a coefficient to 1,024 values of
10 bits, so that 257 of these are hit by four of the 3,329 and 767 by three. Someone who
tests the first 960 bytes of a body for this bias tells a Welcome from a message with an
error rate of a few percent.

> **Decision 11: The ML-KEM bias stays, for now.** An encoding that removes it exists as a
> draft ([KEMELEON]). It makes the `kem_output` 1,536 bytes instead of 1,088, and is needed
> only against a relay that looks for new sessions.
> *Alternative:* use it now. Only Section 4.1 changes.

## 6. Chunks

### 6.1. Parts and format

```
enum {
    reserved(0),
    commit(1),
    leaf_key(2),
    signature_key(3),
    (255)
} PartType;

struct {
    PartType part_type;
    uint64 epoch;           /* the epoch that the commit leaves */
    uint16 key_index;       /* which candidate; 0 for a commit */
    uint16 part_length;     /* length of the whole part */
    uint16 offset;          /* of data in the part */
    opaque data<V>;
} Chunk;

struct {
    MLSMessage commit;              /* mls_slim_private_message */
    LargeObjectCarrier objects;     /* SlimMLS, Section 6.1 */
} CommitPart;
```

| Part | Bytes | Length with `0x0021` |
|---|---|---|
| C_n | a CommitPart | about 8.3 kB |
| K_n | the KEM public key, without a length header | 1,184 |
| S_n | the signature public key, without a length header | 1,952 |

In a CommitPart, `objects` has exactly

- one entry in `hpke_ciphertexts`, the path secret for the peer;
- one entry in `signatures`, that of the new leaf node;
- one entry in `credentials` if the commit changes the credential, and none otherwise;
- none in `hpke_public_keys` and `signature_public_keys`.

The framing signature is inside `commit`. K_n and S_n are named there by their references,
which are computed over the key with its length header ([SLIM] Section 4: "Inputs are
TLS-encoded"). A CommitPart MUST NOT be longer than 65,535 bytes.

> **Decision 12: Chunks are repeated byte ranges, no erasure code.** A chunk is any range of a
> part, so it fits whatever room a body has. Parts are 1 to 9 kB and fit in a few bodies,
> and a store-and-forward relay loses few, so a code would seldom save a body.
> *Alternative:* a systematic Reed-Solomon code. Any chunk could then replace any lost one,
> but chunks would need a fixed size and both sides a decoder.

### 6.2. Receiving

A receiver collects the parts of one commit at a time, the **open commit**: the earliest
commit of the peer, C_m, that it hasn't applied or whose K_m it doesn't hold. By state, `m`
is n in Waiting(n), n+1 in Pending(n), and in Turn(n) it is n−1 while K_{n−1} is missing and
n+1 after that.

It skips a chunk, and goes on with the rest of the body, unless all of these hold:

1. `part_type` is known. (`data` can be skipped whatever the type.)
2. `epoch` is `m`.
3. The body was sealed under epoch `m` for a commit; under m−1, m or m+1 for a key.
4. The part is still needed: a commit until it is applied, a signature key until the commit
   is applied, a leaf key until K_m is held.
5. `data` isn't empty, and `offset` plus its length is at most `part_length`.
6. For a commit, `key_index` is 0. For a key, `part_length` is the length of that kind of
   key in the cipher suite.

It then adds the range to the part. If the chunk disagrees with what is already held, in
`part_length` or in a byte, the receiver discards what it holds of that part and starts
again with this chunk.

**Key candidates.** The receiver keeps at most two candidates of each key type, told apart
by `key_index`. A chunk of a third replaces the one whose last chunk is the older. A late
chunk can thus push out a good candidate, which the repeats bring back. Preferring the
higher index instead would let one forged chunk with a high index lock out the real keys.

**The commit.** When C_m is complete, the receiver decrypts and decodes it, and checks the
framing signature. If the commit names a new signature key, the receiver looks for a
complete candidate with that reference, and waits for one if there is none. It then
processes the commit as in Section 3.2. Until a commit is applied, no candidate is
discarded for not matching.

K_m is held once C_m is applied and a complete candidate matches the reference in it. From
then on, complete candidates that don't match are discarded.

**Limits.** A receiver holds at most one commit part and two candidates for each of the two
keys: with cipher suite `0x0021`, less than 72 kB for each session, whatever the peer
sends.

**Discarding.** When C_m is applied, its chunks and the signature key candidates are
discarded. When K_m is held, so are the leaf key candidates.

### 6.3. Sending keys ahead

A member can send the keys of its next commit before it makes it, from the time the peer has
shown that it holds the previous K (Section 3.3).

- Each candidate has a `key_index`, counted from 0 for each key type and commit.
- Once a candidate has been sent in full, the member MAY start on a fresh one, so that a
  device that is compromised briefly exposes only recent keys. When that one has been sent
  in full, it deletes the older private key. It thus holds at most two of each type. In
  Waiting(n) with n > 1, only the first candidate goes ahead of K_{n−1}; later ones wait until
  K_{n−1} has been sent in full again.
- The commit names one of the candidates it still holds. It SHOULD name the newest that was
  sent in full, or if there is none, the one in progress. If it holds none, it makes a fresh
  key with the next `key_index`.
- From then on the member sends only the named candidates, and deletes the private keys of
  the others. If the commit keeps the signature key, it deletes all signature candidates.

An initiator MAY send no keys ahead until the recipient has answered. They would be wasted
if the recipient never accepts.

### 6.4. Until when K is repeated

> **Decision 13: K is repeated until the peer's commit is applied.** The first chunk of C_n
> shows that the peer holds K_{n−1}, and the design's figure stops K_{n−1} there. But anyone
> with the epoch's secrets can forge such a chunk, and if K_{n−1} then never came again, the
> peer could never commit. So it only moves behind the keys sent ahead, where it takes room
> that would be padding, and stops when C_n is applied.
> *Alternative:* stop at the first chunk, as in the figure.

## 7. Closing an epoch

Bodies of an epoch can arrive after the receiver has left it. The sender therefore says in
every body how many messages it sent in the two epochs before.

`generations_previous` is the number of generations of its application ratchet
([RFC9420] Section 9.1) that the sender used in epoch n−1, for a body sealed under n:
the last generation plus one, or 0 if it used none. `generations_before` is the same for
epoch n−2. Both are 0 for an epoch before epoch 1. They are final, because a member never
sends in an epoch it has left.

> **Decision 14: Two generation counts.** The design says "the last generation the sender
> used in the previous epoch". A count is the same number plus one, and also expresses
> "none". One epoch isn't enough: a peer that waits can send nothing in an epoch, and the
> count of the epoch before would never arrive. It can't skip two in a row, because it
> commits in every second one.
> *Alternative:* one count, as in the design. Such an epoch then stays open until it is
> dropped.

**Receiver.** The lowest count that a receiver has got for a past epoch is that epoch's
**ceiling**. Honest counts for an epoch are all the same. The receiver MUST refuse a message
whose generation is at or above the ceiling. Once it has opened every generation below, it
MUST delete the peer's ratchet for the epoch.

A member changes epochs only on a body from the peer, whose counts cover the epochs before,
so only the most recent past epoch can be without a ceiling.

**How long past epochs are kept.** A receiver keeps the peer's ratchet and header key and
the `sender_data_secret` of the three epochs before its current one. It drops an epoch when
it becomes the fourth, or when D has passed since the epoch got its ceiling. It never drops
one without a ceiling for its age, because the peer may still be sending in it. A message
still missing from an epoch that is dropped is lost.

> **Decision 15: Three past epochs.** A member that was away in Pending(n) can find bodies
> of n−1, n and n+1 waiting, in any order. Those of n+1 can hold all of C_{n+1}, which takes
> it to n+2 before it has seen the others. By the assumption in Section 1, nothing older can
> still arrive.
> *Alternative:* one past epoch, which is simpler and loses messages in this case.

**Generation limits.** Within an epoch, a receiver MUST accept a message whose generation is
up to 1,000 above the next it expects, and SHOULD refuse one further ahead ([RFC9420]
Section 15.3). It MUST be able to keep 1,000 unused message keys for each epoch, and SHOULD
delete those with the lowest generations when there are more.

## 8. Secrets and when they are deleted

This adds to [RFC9420] Section 9.2.

| Secret | Deleted |
|---|---|
| Private key of an own leaf's KEM key | After the peer's next commit is applied, the only one encrypted to it. For the initiator's KeyPackage that is C_1, and only this session's copy is deleted. The recipient's KeyPackage leaf key is never used |
| Private key of the parent node | At once. No commit is encrypted to it |
| Private keys of candidates | Section 6.3 |
| Own signature key that a commit replaces | When the commit is made. For the KeyPackage's key, this session's copy |
| `init_secret` of epoch n | When C_n is made or applied |
| Own ratchets and own header key of epoch n | When the member leaves n |
| Peer's application ratchet, header key and `sender_data_secret` of epoch n | Section 7 |
| Peer's handshake ratchet of epoch n | When C_n is applied, or at once if the peer doesn't commit in n |
| `exporter_secret` of every epoch | When both header keys are derived (Section 5.1) |
| `external_secret` and `resumption_psk` of every epoch | At once. They aren't used |
| Joiner secret and all plaintext of a Welcome | By the initiator when the Welcome is sealed, by the recipient when it has joined or turned it down |

In Pending(n) a member holds the secrets of epoch n+1 as well, under the same rules.

## 9. Security considerations

### 9.1. Unsigned messages

Whoever holds the secrets of an epoch can send in it as either member: messages, counts and
chunks. A receiver can't tell, and neither member can prove to others what the other wrote.
What such a forger can't do is make a commit, which needs the member's signature key.

After the session has healed, someone with the secrets of an old epoch can still send in that
epoch for as long as the receiver keeps it. The ceiling of Section 7 limits this. Once it is
known, a forger can only take the place of a message that is really missing. But a forger
who has just a header key can also lower the ceilings of the two epochs before, down to 0. The
receiver then refuses the real messages of those epochs that it hasn't opened, and they are
lost.

### 9.2. The first epochs

Epoch 1 is protected by the init key of the recipient's KeyPackage, and so is the Welcome.
C_1 is encrypted to the leaf key of the initiator's KeyPackage. Both keys can be long-lived
and shared by many sessions. Whoever obtains both later, and recorded the traffic, can read
epochs 1 and 2. From C_2 on, commits are encrypted to keys made in the session.

Someone who holds the private keys of the recipient's KeyPackage when the Welcome arrives can
do more than read: they can join in the recipient's place and make C_1 with a signature key of
their own. The session is then theirs. Only the application can notice, for example by a
credential.

### 9.3. Healing

A member that was compromised heals with the first commit that it makes afterwards, once the
peer has applied it and the member has seen that: until then it still sends in the old
epoch. This assumes that the attacker only reads. One with all of the member's state who
commits first, in the member's turn, takes over its leaf for good. Healing takes one message
from each side at least. A peer that stays silent blocks it,
and the remedy is a new session. Keys sent ahead were made earlier than the commit that names
them; if such a KEM key was exposed, the commit still heals, since the epoch also depends on a
fresh path secret and on the previous epoch.

A signature key that was exposed stays usable until a commit replaces it. A member that
suspects a compromise SHOULD change it with its next commit, to a fresh key and not to one
sent ahead.

### 9.4. Forged and withheld chunks

A chunk is accepted only from someone who holds the header key, and a key or commit only if
its hash or signatures match. A forged chunk can therefore do no more than spoil a part,
which is then collected again from the repeats.

Someone who can deliver bodies and holds the peer's header key of an epoch from which the
receiver takes the part (Section 6.2) can do this again and again, and hold up the session for
as long as they go on.

Someone who has the secrets of epoch n+1 while a member is in Pending(n), which takes the
state of one of the two, can send a body under n+1. The member then enters n+1 and stops
sending C_n. If the peer didn't have all of C_n yet, it can no longer read the member. The
signs are those in Section 3.4, and the remedy is a new session.

### 9.5. Header encryption

The header keys live as long as their epoch is kept. Whoever obtains one can read, in the
recorded bodies of its sender in that epoch, the counts, the public keys, the leaf signature
and any new credential of a commit, the message lengths and the framing of MLS messages,
`group_id` included. They can also make bodies with chunks and counts. The content of messages
and commits is under keys that are deleted on use, or for a commit once it is applied.

The AEAD needn't be key-committing. Only the peer could make a body that opens under two of
the keys that a receiver tries, and the check of `epoch` in Section 5.4 refuses its message
in all but one.

### 9.6. What a relay sees

The length, the time and the mailbox of each body. A large body suggests a commit or a
Welcome, and with the padding of Decision 10 a body of less than 8 KiB isn't a Welcome. A
relay that tests for the bias described in Section 5.5 can tell the two apart, and a
Welcome that is sent twice is recognised as such, since no other body repeats byte for
byte.

## 10. Departures from RFC 9420 and SlimMLS

| Rule | Text | Here |
|---|---|---|
| [RFC9420] 15.2 | "this change MUST be applied before encrypting any new application message" | A committer sends in the old epoch until the peer is seen in the new one (Section 3.2) |
| [SLIM] 9.2 | "The optional signature field in SlimFramedContentAuthData MUST be present whenever content_type is application or proposal" | Absent in application messages (Section 5.3) |
| [SLIM] 9.2 | "For content_type = commit, signature MUST be absent if and only if the single-signature construction of Section 9.4 applies" | Always present, until the construction is resolved (Decision 3) |
| [SLIM] 8, 11; [RFC9420] 12.4.3.1 | SlimWelcome, sent as `mls_slim_welcome`; `encrypted_group_secrets = EncryptWithLabel(init_key, "Welcome", encrypted_group_info, group_secrets)` | WrappedWelcome: one seal over the group secrets, the GroupInfo and application data, with its own label and context (Section 4) |
| [RFC9420] 9.2 | "As soon as a group member consumes a value, they MUST immediately delete (all representations of) that value" | The key of the peer's commit is kept until a valid commit is applied (Section 3.2) |

One more rule only narrows a choice: by [RFC9420] Section 12.4 a member "MAY send a Commit
that references no proposals at all", and here every commit after the Add is one.

A LargeObjectCarrier that lacks the public keys isn't a departure: by [SLIM] Section 6.1 it
"contains a subset of the large objects". Nor is the unsent parent key ([SLIM] Section 9.5:
"a recipient needs enough ciphertext material to derive the epoch secrets and verify the
Commit, but does not necessarily need every HPKE public key referenced by the path").

## 11. Labels

| Label | Used with | Registry |
|---|---|---|
| `MLS 1.0 one-to-one Group ID` | `RefHash` | none |
| `one-to-one Welcome` | `EncryptWithLabel` | MLS Public Key Encryption Labels ([RFC9420] Section 17.7) |
| `one-to-one header` | `MLS-Exporter` | MLS Exporter Labels ([RFC9420] Section 17.8) |

None is registered yet.

## 12. Sizes

With cipher suite `0x0021`, before padding. The first four are estimates, since leaves
differ in their capabilities and extensions.

| | Bytes |
|---|---|
| Welcome without `application_data` | about 5,400 |
| C_n | about 8,300 |
| A turn: C_n, K_n | about 9,500 |
| A turn: C_n, K_n, S_n | about 11,500 |
| Overhead of a message body without chunks | 151 for a message of at least 64 bytes |
| Overhead of a chunk | 17 with 64 to 16,383 bytes of data |

The design gives 5.2 kB for the Welcome. Each leaf in it also has a Merkle proof, which adds
49 bytes for every level of the batch that its KeyPackage was signed in ([SLIM] Section 7.1).

## 13. Open

- [Open: the component identifier of `OuterKeyPackageHash` is TBD in [SLIM] Section 7.2.
  KeyPackages can't be exchanged until it is fixed.]
- [Open: this document uses the values that [SLIM] Section 16 suggests for its extension types
  and wire formats, and the slim encodings that its Section 5 describes but doesn't yet write
  out. Both can change.]
- [Open: the single-signature construction (Decision 3).]
- [Open: `0x0021` is a requested codepoint in [MLSPQ].]

## 14. References

### 14.1. Normative

- [RFC2119], [RFC8174]: BCP 14, *Key words for use in RFCs to Indicate Requirement Levels*.
- [RFC9180]: *Hybrid Public Key Encryption*.
- [RFC9420]: *The Messaging Layer Security (MLS) Protocol*.
- [SLIM]: *SlimMLS*, draft-robert-mls-slim-01.
- [MLSPQ]: *ML-KEM and Hybrid Cipher Suites for Messaging Layer Security*,
  draft-ietf-mls-pq-ciphersuites-09.

### 14.2. Informative

- [COMM]: [Comm Protocol](https://github.com/germ-network/comm-protocol-pq), an application
  of these sessions.
- [KEMELEON]: *Kemeleon Encodings*, draft-irtf-cfrg-kemeleon-02.
