# W03 development derivation v1

S01 implements this contract in [`cec-wallet-keys`](../../crates/cec-wallet-keys/src/lib.rs).
This is a development byte contract, not a permanent mainnet namespace, enrollment
policy, audited wallet standard or qualified root-protection scheme. Committed v1
bytes must never be silently reinterpreted; an incompatible construction requires
a new reviewed version. Existing wallet seeds are not W03 roots.

## Inputs and exact bytes

The trusted in-process caller supplies a new **32-byte high-entropy secret root**.
`RootSecret::from_bytes` accepts exactly `[u8; 32]`; it cannot evaluate entropy.
All published inputs below and in the tests are synthetic, unsuitable for funds
or enrollment. S01 has no random generator, raw-seed CLI, import/export format or
password hashing. Later creation must use fallible secure entropy without fallback.

`DerivationPath` has only these nonsecret, explicit fields:

| Field | Rust type / admitted values | KDF encoding |
| --- | --- | --- |
| `version` | `DerivationVersion::DevV1` only | unsigned u16 big-endian, `00 01` |
| `network_namespace` | opaque `[u8; 32]` from trusted caller | exactly those 32 bytes, in array order |
| `account_index` | `u32`, inclusive 0 through 4,294,967,295 | four bytes, unsigned big-endian |
| `purpose` | `Purpose::FinancialSeed` only | unsigned u16 big-endian, `00 01` |

No high-bit reservation, BIP32 path convention, normalization, optional field,
native-endian encoding, truncation or fallback interpretation exists. All network
byte patterns are valid. S01 assigns no real mainnet/testnet namespace. The
namespace remains stable key identity, selected independently of untrusted RPCs.

Concatenation is byte concatenation. ASCII strings exclude quotes; `00` is one
literal zero byte. Each stage runs **HKDF-SHA-256 Extract then Expand**, as in
[RFC 5869 sections 2.2–2.3](https://www.rfc-editor.org/rfc/rfc5869#section-2.2),
with output length **32 bytes**, not a scalar and not Expand-only:

```text
SALT = ASCII("CEC-W03-DEV-HKDF-SHA256") || 00 || version_u16be
     = 4345432d5730332d4445562d484b44462d534841323536000001 (26 bytes)

network_info = 6e6574776f726b00 || network_namespace_32 (40 bytes)
account_info = 6163636f756e7400 || account_u32be         (12 bytes)
purpose_info = 707572706f736500 || purpose_u16be         (10 bytes)

network_secret = HKDF(salt=SALT, IKM=root_32,           info=network_info, L=32)
account_secret = HKDF(salt=SALT, IKM=network_secret_32, info=account_info, L=32)
financial_seed = HKDF(salt=SALT, IKM=account_secret_32, info=purpose_info, L=32)
```

The labels decode to `network`, `account` and `purpose`. Every IKM and output is
32 bytes. Each parent already binds preceding fields. Fixed widths and labels
make concatenation unambiguous. The public salt supplies version/protocol domain
separation, not entropy or password strengthening. No other inputs are present.

Runtime genesis/config/profile bindings, mutable network metadata, height, labels,
archive status, provider arrangement and delivery generations do not affect the
financial seed. The later runtime must still authenticate its current operating
contexts independently. Another valid namespace intentionally derives another
valid seed; this pure library has no independently expected scope to contradict
and therefore no invented "wrong network" error.

## Authority and API

`RootSecret::derive_nam_account_seed(DerivationPath) -> NamAccountSeed` requires
root authority and returns the typed terminal leaf. It is infallible after typed
input validation: only a supported version/purpose and exact fixed widths can
reach it, and a 32-byte Expand is within the primitive's fixed limit. The
`TryFrom<u16>` implementation for `DerivationVersion` rejects every value other
than 1 with `UnsupportedVersion`; its Debug/Display/error text carries no secret.
No wider integer conversion, text/path/purpose parser or package codec is exposed.
An oversized integer, malformed array length or unknown purpose is consequently
excluded at the type boundary, not silently converted. Future decoders must use
checked conversions and reject unsupported versions before deriving.

Root and leaf fields are private. They have no Debug, Display, Clone, Copy,
Serde, Deref, AsRef, general byte export or ancestor conversion. Network/account
secrets are private ephemeral locals, not public handles. Only the leaf exposes
`NamAccountSeed::borrow_for_nam(&self) -> &[u8; 32]`, an explicit borrow bounded by
the leaf's lifetime for a future trusted NAM consumer. The caller can copy bytes
it is authorized to borrow; these wrappers are not process isolation. Constructing
an unrelated root from copied leaf bytes cannot recover its original ancestors
or siblings. No root fingerprint or cross-network wallet identifier is emitted.

The financial output is the input, through the S03 adapter, to existing
[`nam_spending_secret`](../../crates/cec-wallet/src/lib.rs), whose rejection
sampling and NAM owner/nullifier relation are unchanged. This crate neither calls
nor duplicates that mapping. S03 owns the actual setup bridge; ordinary account
actors receive only their leaf, while root custody stays in the
creation/recovery boundary. Retained seeds and the current 224-byte setup identity
are unchanged. Delivery/contact/recovery/provider/audit/validator credentials
remain independent, as recorded in the [authority inventory](README.md).

"Hardened" means each derivation requires its secret parent and is designed to
hide that parent and other branches under the HKDF/HMAC-SHA-256 assumptions and
high-entropy root requirement. It implies neither a BIP32 bit nor hardware/factor
protection. Root compromise exposes all descendants; network-secret compromise
exposes that network's descendants; account-secret compromise exposes that
account's purposes. Leaf compromise exposes that financial account, not a designed
route to ancestors or siblings. Root compromise requires an independent new root.
Tests demonstrate reproducibility/separation, not a proof of these assumptions.

Only financial purpose tag 1 is production API. Unit tests also pass tag 65535
(`ff ff`) to the same private purpose step under `cfg(test)` to demonstrate a
second domain. This test-only tag has no operational/viewer/recovery/export
meaning and is unrepresentable by the public `Purpose` type. It does not create
DeliveryGrants, provider capabilities, viewing completeness or spent-state proof.

## Dependencies and secret lifetime

Production dependencies are RustCrypto `hkdf =0.12.4` (no optional features),
workspace `sha2 =0.10.9` (default `std`), and `zeroize =1.9.0` with default
features disabled (arrays need no allocation/derive/Serde feature). HKDF uses
locked `hmac 0.12.1`; it matches this SHA-2/digest family. No workspace upgrade or
HKDF 0.13/digest-family mixture is selected. Test-only `serde` checks the absence
of secret serialization; it does not become a production dependency.

Root, leaf and all owned intermediate/output arrays use private
`zeroize::Zeroizing<[u8; 32]>` fields/locals. The network secret drops when the
account step returns; the account secret drops when the leaf returns. Each stage
uses `Hkdf::extract`, explicitly zeroizes its returned PRK after the expansion
context is initialized, and writes Expand directly into a zeroizing output.
Normal drops/unwinding erase these owned buffers using maintained facilities.

Inspection of pinned `hkdf` `src/lib.rs` and `hmac` `src/optim.rs` shows cloned
keyed digest state and temporary PRK/Expand output copies without zeroizing Drop
implementations. Wiping our buffers and returned PRK does **not** erase those
library temporaries. Neither [HKDF](https://docs.rs/hkdf/0.12.4/hkdf/) nor these
wrappers guarantee erasure of all moves, caller copies, registers, compiler/stack
copies, abort paths or a compromised host. See the
[zeroize limits](https://docs.rs/zeroize/1.9.0/zeroize/#stackheap-zeroing-notes).
S01 adds no unsafe wiping, dependency patch or promise about root storage.

## Independent evidence and next interfaces

[`reference.py`](../../crates/cec-wallet-keys/tests/reference.py) is a test-only
Python standard-library HMAC/SHA-256 calculation written from this specification,
without importing the Rust encoder/constants or running Rust for expected bytes.
It checks published RFC 5869 SHA-256 answers and verifies the committed synthetic
[`vectors.txt`](../../crates/cec-wallet-keys/tests/vectors.txt). Each row includes
all inputs and expected network/account/leaf outputs. Rust unit tests consume
these fixed expected values through the actual stages and public financial API.
The fixture covers two roots, two namespaces, indices 0, 1, `0x01020304` and
`u32::MAX`, plus financial and test-only alternate domains. Compile-fail doctests
exercise real API exclusions; no imaginary codec or wrong-network refusal exists.

[S02 Catalog](CATALOG.md) consumes these paths for durable allocation/nonreuse and
metadata coverage; [S03 setup](ACCOUNTS.md) supplies the leaf to the existing NAM
owner. [S04/S05 viewing](OBSERVATION.md) and [S06/S07 recovery](RESTORE.md) are
separate implemented consumers with their own authority and coverage boundaries.
An older capture cannot discover later accounts merely by deriving more leaves.

The [current decision/readiness map](GUI-HANDOFF.md#decision-evidence-and-deferred-qualification)
keeps development-v1/vector stability separate from an enrollment freeze.
Permanent namespaces, external cryptographic review, consumer protection/unlock
(including W04.01), mnemonic/hardware policy and enrollment remain unresolved.
This pure library supplies none of those policies and performs no runtime cutover.

## Imported origins

Catalog derived rows still require their genuine Allocate receipt and derive
only from their own wallet root. S06 imported spending and viewing use the
original owner and full native network/configuration/profile/genesis tuple.
An import cannot consume a derived index, fabricate ancestry or overwrite a
local account. The imported terminal leaf stays in wallet-private custody;
`NamAccountSeed` does not gain a public raw constructor. See
[selected sharing](SELECTED-ACCOUNT-SHARING.md).


## Pre-genesis description boundary

The [S12 development receiving draft](PREGENESIS-RECEIVING.md) binds a synthetic
intended domain/derivation-contract association and exact public destination as
static DATA. It changes none of the DevV1 bytes, namespaces, leaf APIs or vectors
above. No permanent namespace or alternate public derivation is assigned. The
intended domain precedes the destination; independently authenticated final launch
later binds the accepted description to the actual nonzero full runtime tuple.
Deriving a destination from the genesis that embeds it is circular; a zero/fake
genesis cannot stand in for missing launch identity. G1 requires reviewed permanent
derivation/discovery and incompatible-transition policy before durable public
enrollment. Description consistency is neither destination control nor launch
authentication; S12 creates no root, account, proof or enrollment capability.
