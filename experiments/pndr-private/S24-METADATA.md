# Current private-delivery metadata

Current NAM delivery and recovery envelopes use the sole
`EnvelopePolicy::Current` 2,048-byte class through the shared
[`pndr_nd1`](../../crates/cec-crypto/src/pndr_nd1.rs) codec and the isolated
open/seal workers. The exact NAM context, owned opening and ordered output index
remain bound. Unsupported predecessor envelopes and worker requests refuse;
there is no alternate format, downgrade or conversion.

The single class includes the 1142-byte HPKE header, 890-byte encrypted inner
record and 16-byte authentication tag. The inner record contains a four-byte
big-endian logical length, the original exact plaintext, and a canonical zero
suffix. Length, content and suffix are encrypted and authenticated. The version,
algorithm suite, encapsulation and ciphertext-size fields are authenticated as
HPKE associated data. The selected NAM context is authenticated. Decoders reject unknown
versions, noncanonical class/lengths, overflow, truncation and trailing data before
HPKE where possible, and validate inner fields only after authentication.

Stored ciphertext really grows. Existing signed object, byte, funding and
completion limits apply to the entire 2048-byte envelope, without modification.
Enrollment/admission must have room before dispatch. Old retained objects remain
unchanged. Persist the returned ciphertext and exact operation; retries must not
reseal, change an operation ID, or create another financial effect. This policy
does not migrate existing wallets or activate a public profile.

Recovery archives, catalog records and control messages are explicit exceptions:
their existing bounded encodings and limits remain unchanged. The note class does not pad arbitrary lifetime archives.
The provider still observes handles, credentials, ciphertext equality, classes,
counts, access timing, replica associations and ordering. Even equal-sized note
and reference objects can be inferred from their surrounding workflow. This is
payload-length reduction, not record-selection hiding or constant-rate traffic.

Mailbox preauthorization failures return one 47-byte generic Denied reply with
zero operation and query. Capability/registry checks precede object lookup and
body allocation. After authorization, existing typed errors and query bindings
remain intact. Busy admission, framing/connection closure, exhausted deadlines
and processing time remain distinguishable; no constant-time or equal
success/failure claim is made. No payloads or identifiers are newly logged.

A generic reply deliberately fails the private gateway's exact response
association check after dispatch, yielding `DeliveryUncertain`. It must never
be interpreted as authenticated absence, definitive not-sent, or permission to
unlock/refund/retry a mutation. Local predispatch configuration/authentication
errors and authenticated owner diagnostics retain their existing types.

Transport carrier frames, routing, SOCKS, remote resolution, deadlines and poll
scheduling are unchanged. Existing bounded automatic discovery/retry behavior
is retained; no cover traffic, notification dependency or batching delay is
introduced. Component service evidence does not renew historical financial or Tor qualification.
