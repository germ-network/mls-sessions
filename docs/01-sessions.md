# Sessions

A session is an isolated primitive for attaining continuous group key exchange
among a set of participants. These sessions are peer to peer, without any
centralized or shared state among them.

It helps if we model the sessions as pure transformations based on input
data (messages) and not mutable state like a key directory. Whether a session
can represent the users in a key directory is a separate application concern.
This also helps us ensure that changes are uniformly applied across distributed
users - preventing e.g. that a commit that user A can apply, fails to apply for
user B because of wall-clock differences.

## Cipher suite

Pure post-quantum cipher suites only are in scope.

Our initial target is `0x0021`, `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`
from the [pq-ciphersuites draft](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/).

Every MLS group in a session uses the same suite, and the session cannot
change suite in place. Users can start a new session to change
suites.

## SlimMLS

SlimMLS is essential to paring down our wire sizes. It reduces one
duplicate signature. More importantly, it lets us refer to all PQ objects
(signatures, public keys, and ciphertexts) by reference, giving us control
over how we transmit them. This lets us make a few optimizations:

* When creating a group, we use a leafNode for ourselves that we already 
  posted as a keyPackage.
* We can defer transmission of the KEM key, allowing the recipient to process
  a commit and use the secrets encrypted in it without having fully received the
  KEM key yet.

In a departure from double ratchet, we can't staple a key that we've already used.
We have to transmit commit objects in chunks.
In a 1:1 session, we only enter that epoch to send
once we've confirmed that the other party has received enough of the commit
to apply it (the PQ ciphertext, the signature, and any new signature key).

## Distributed Consistency

Members process the same commit at different times and must agree on whether
or not it's valid. So we have to separate dynamic outcomes and inputs like
wall-clock from the adjudication of commits. 

Those inputs get applied in assessing if a session remains validly connected
to the credentials of each leaf.
