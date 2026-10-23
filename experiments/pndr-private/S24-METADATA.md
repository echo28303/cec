# S24 bounded metadata policy

ND1 senders may explicitly select `EnvelopePolicy::PaddedV2` through
`pndr_seal::seal_with_policy`. The matching seal worker accepts version 2 of its
public-key-only IPC request. The native caller requires the requested envelope
version in its bound response; there is no downgrade or retry fallback. Legacy
`seal` and IPC requests continue to emit byte-compatible version 1 envelopes.
Updated open workers and the shared native parser accept both versions.

| Envelope | Legacy bytes | PaddedV2 bytes |
| --- | ---: | ---: |
| ND1 note | 1875 | 2048 |
| ND1 final reference | 1238 | 2048 |

The single class includes the 1142-byte HPKE header, 890-byte encrypted inner
record and 16-byte authentication tag. The inner record contains a four-byte
big-endian logical length, the original exact plaintext, and a canonical zero
suffix. Length, content and suffix are encrypted and authenticated. The version,
algorithm suite, encapsulation and ciphertext-size fields are authenticated as
HPKE associated data. The existing context is unchanged. Decoders reject unknown
versions, noncanonical class/lengths, overflow, truncation and trailing data before
HPKE where possible, and validate inner fields only after authentication.

Stored ciphertext really grows. Existing signed object, byte, funding and
completion limits apply to the entire 2048-byte envelope, without modification.
Enrollment/admission must have room before dispatch. Old retained objects remain
unchanged. Persist the returned ciphertext and exact operation; retries must not
reseal, change an operation ID, or create another financial effect. This policy
does not migrate existing wallets or activate a public profile.

Recovery archives, catalog records and control messages are explicit exceptions:
their existing bounded encodings and limits remain unchanged. S24 measures one
larger encrypted owner-data object; it does not pad arbitrary lifetime archives.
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
introduced. S24's Unix service composition is nonfinancial and does not renew
historical S23 financial or Tor qualification.
