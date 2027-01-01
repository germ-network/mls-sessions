# Envelope: header encryption and chunked objects

Germ's implementation defines an envelope format that wraps each message
in symmetric encryption, and leaves room to attach chunks of large objects
like PQ keys and ciphertexts. 

## Header encryption

The outer envelope is an AEAD ciphertext. We use the AEAD of the corresponding MLS suite.

```
    struct {
        opaque nonce[AEAD.Nn];    /* random */
        opaque ciphertext<V>;     /* AEAD seal of EnvelopeContent */
    } Envelope;
```

We use the forward-secure exporter from the MLS extensions
draft (draft-ietf-mls-extensions §4.4, SafeExportSecret):

```
header_secret      = SafeExportSecret(0xFD0A) /* from the private range */
header_key(sender) = ExpandWithLabel(header_secret, "header key",
                                     sender_leaf_index, AEAD.Nk)
```

In a 1:1 group, the envelope is encrypted under a header key
exported from the MLS epoch the sender is sending in. 
Use of a header key from an epoch is the first confirmation that the sender
has entered that epoch. 

In a sending group, the owner encrypts the envelope under a header key of the
newest epoch the recipient has acknowledged (by importing from that epoch).
This lets the recipient more easily distinguish between malformed wire
objects, and ciphertexts encrypted to headers that it hasn't entered yet.


### The Welcome envelope

Welcomes already contain an HPKE encrypted `GroupSecrets` inside of an MLS 
envelope. We want to enclose application data within
HPKE without incurring a second PQ CT, so the whole Welcome goes under one
HPKE encryption.

We can pass application data in the GroupInfo's
app data dictionary, inside the HPKE encryption, and covered by the GroupInfo
signature.

```
    struct {
        CipherSuite cipher_suite;
        GroupSecrets group_secrets;
        opaque encrypted_group_info<V>;  /* as in RFC 9420; holds any
                                            application data */
    } WrappedWelcomeContent;

    struct {
        opaque kem_output<V>;
        opaque ciphertext<V>;            /* HPKE seal of WrappedWelcomeContent */
    } WrappedWelcome;

    (kem_output, ciphertext) =
        EncryptWithLabel(recipient_key, "Wrapped Welcome", "",
                         WrappedWelcomeContent)
```

The recipient key is the recipient's init key or, for a LeafAdd, its leaf's KEM key.

## Content
The content envelope contains an array of chunks alongside an MLS Application message.
The MLS application message is optional, so that an envelope may contain only chunks.

The application sets a target message size, so we can pad up to meet the target
size.

```
    struct {
        ChunkRun runs<V>;
        optional<MLSMessage> message; /* a SlimMLS message, or none */
        opaque padding<V>;
    } EnvelopeContent;
```

Each application message carries, as its `authenticated_data`, how many application
messages its sender sent in the epoch it left most recently. This helps the recipient
close and delete keys from the prior epoch.

## Chunked objects

We allow the application to determine how much budget we have to send
additional data for key exchange. To make best use of that budget,
we break up large objects such as commits or KEM keys as erasure-coded chunks.

We use the Reed-Solomon code of [RFC 5510](https://datatracker.ietf.org/doc/rfc5510/)
over GF(2^16). Each pair of bytes is read as a big-endian uint16, where bit i stands for xⁱ. 
The RFC's polynomial (1 + x + x³ + x¹² + x¹⁶) is 0x1100B. Our chunk size is 32 bytes.

We package our chunks as runs from a particular object, and label each run
with the type of object it's from.

```
    enum {
        commit(1),           /* with its signature */
        kem_key(2),
        signature_key(3),
        ciphertext(4),       /* sending groups only */
        catch_up(5),         /* sending groups only */
        (255)
    } ChunkedObject;

    struct {
        uint64 epoch;            /* the epoch the commit leaves */
        ChunkedObject object;
        uint32 index;            /* ciphertext: the recipient's leaf index
                                    key: counts replacements
                                    commit: 0,
                                    catch_up: the removed seat
                                   */
        uint32 object_length;
        uint32 first_index;      /* 0 to 65534 */
        opaque chunks<V>;        /* a whole number of 32-byte chunks */
    } ChunkRun;
```

A catch-up for a Welcome is sent whole, like the wrapped Welcome, inside an outer 
HPKE encryption.
