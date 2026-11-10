# S04 development passkey ceremony

This small browser package is part of the trusted authentication boundary alongside
Chrome, its controlled profile and Google Password Manager. It briefly sees WebAuthn
PRF output and sends only an RFC 9180 encrypted 32-byte output to native Rust. Vault
KEK/DEK, financial custody, session authority and exact action checks remain native.
The ordinary wallet renderer does not load these assets or receive their bootstrap.

The development RP is `localhost`; the exact origin is a native-retained
`http://localhost:<port>`. This shared RP is not application-exclusive production
phishing resistance. Real GPM readiness/provider selection and separate-process
financial decryption require independent native qualification; Node fixtures do not
establish them. No account/profile secrets or actual credential bytes are fixtures.

## Packaged build

Native embeds `dist/index.html` and `dist/broker.js` directly; no build or dependency
fetch occurs during a ceremony. `dist/manifest.json` binds their byte counts and
SHA-256 hashes. Node 24.1.0/npm 11.17.0 were used for the initial package:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm test
npm run verify
```

`npm run verify` rebuilds in memory and compares exact committed asset bytes and
manifest. esbuild is only a build dependency. Runtime WebCrypto is required; the
upstream Node fallback is replaced with a throwing branch in this browser target,
so the packaged module contains no dynamic imports or remote dependencies.

Exact lockfile releases:

| Package | Version | Registry tarball SHA-256 |
| --- | --- | --- |
| `@hpke/core` | 1.10.1 | bc290a6265bd5b0480a1b39067d397f2954cfbab09c9f6eef61c4e7e0820ebba |
| `@hpke/common` | 1.13.0 | 831f5fd5f16fa7708e68a32432caea10e7c6ebe6232fadb4880ef4b2b7644d3c |
| `esbuild` (build only) | 0.28.2 | Locked SRI in `package-lock.json` |

The registry SHA-512 SRI for core is
`sha512-VZOk0rHC4vPsbW/fIRz7Q2IviSl0+9dRhP9yi/PmkKVKjj4vZDs1ufkN47twBFLZmiw37YFtTqBrxKAI7dlOrg==`.
The complete dependency tree and integrity values are pinned in `package-lock.json`.
MIT notices for packaged hpke-core/common and build-only esbuild are in `licenses/`.
This packaging makes no independent cryptographic-audit claim.

## Closed channel

The private native bootstrap fragment is unpadded base64url UTF-8 JSON containing
exactly `{version:1, capability, receiver_public_key, origin}`. Capability is 32
random bytes; receiver key is the uncompressed 65-byte P-256 SEC1 public key. The
page consumes and removes the fragment with `replaceState` before asynchronous work,
then `POST /bootstrap` with body `{}` and `X-CEC-Capability`. Native acknowledges by
returning its retained public request and unlinks the private bootstrap.

The request has exactly these keys: `phase`, `attempt`, `vault`, `slot`, `operation`,
`generation`, `configuration`, `challenge`, `expires_unix_ms`, `origin`, `rp_id`,
`purpose`, `credential_id`, `prf_input`, `user_handle`. `operation` identifies the
original parent mutation/action, not a renewed ceremony. `generation` and deadline
are nonnegative safe JSON integers. Routing/context strings are bounded ASCII;
byte strings use canonical unpadded base64url. Compact JSON must roundtrip byte-for-byte
through JSON.stringify after parsing, refusing duplicate fields, trailing data and
noncanonical representations. `purpose` is one of `register`,
`derive`, `readback`, `open`, `action`. Registration has empty credential/input and
purpose `register`; assertions have the exact enrolled credential and raw versioned
PRF input. WebAuthn transforms that input exactly once. Registration requests
`extensions:{prf:{}}` without `eval`, resident credential and UV required, ES256,
attestation none. Native independently validates public WebAuthn evidence.

`POST /complete` has one closed variant:

- Registration: `{kind:"registration", credential_id, client_data_json,
  attestation_object, user_handle, transports, attachment, prf_enabled, revoked}`. No PRF or unlock authority.
  `attachment` is only `null`, `"platform"`, or `"cross-platform"`; unavailable or
  unrecognized observations become null. Attachment and transports are public
  observations, excluded from immutable descriptor/KDF identity, and do not prove
  named-provider identity. Transport observations are a bounded unique set of
  known values; unknown, malformed or oversized observations become an empty list
  while preserving the public credential receipt.
- Assertion: `{kind:"assertion", credential_id, client_data_json,
  authenticator_data, signature, user_handle, enc, ciphertext}`.
- Failure: `{kind:"failure", code}`. Codes are `unavailable`, `unsupported`,
  `denied_or_cancelled`, `deadline`, `malformed`, `unknown`. Browser exception text is
  never returned. NotAllowedError remains ambiguous denial/cancellation.

Cancel/deadline aborts WebAuthn and immediately `POST /cancel` `{}` under the same
capability. Native revokes secret/publication authority before acknowledging. A
raced registration receipt includes `revoked:true`; native applies revocation
atomically before processing it, even when the cancel acknowledgement is lost.
It may arrive only as a public receipt during native's bounded drain. Assertion secret cannot publish
after cancellation. Native owns original lifetimes, receipt durability and process
cleanup; page cancellation never creates a fresh native action or deadline.

HPKE Base uses fixed suite IDs `(0x0010,0x0001,0x0001)`:
DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. `info` is exact UTF-8
`CEC/S04/passkey/return/v1`. AAD is UTF-8 `JSON.stringify` of this ordered array,
without whitespace or trailing newline:

```text
["CEC/S04/passkey/return/v1","assertion",attempt,vault,slot,operation,
 generation,configuration,challenge,expires_unix_ms,origin,"localhost",
 purpose,credential_id,prf_input,assertion_hash]
```

All entries except generation/deadline are strings. `assertion_hash` is unpadded
base64url SHA-256 of four fields in order: decoded `client_data_json`,
`authenticator_data`, `signature`, `user_handle`; each field is preceded by its
four-byte unsigned big-endian byte length. Native reconstructs AAD from retained
context and the exact received evidence. Base HPKE does not authenticate the sender;
capability/origin/phase checks, controlled code/profile and native signed assertion
validation plus actual unwrap remain required. Signed assertions do not certify
client-extension PRF output.

No console output, WebStorage, IndexedDB, service workers, frames, remote scripts,
redirects or wallet UI exist here. Native must serve no-store/no-referrer headers
and a CSP limiting script to packaged self, connect to exact retained origin,
frame-ancestors none, base-uri none, object-src none, form-action none; all other
sources denied. Body limits are 64 KiB native and 16 KiB bootstrap response browser;
fields have narrower bounds before cryptographic/native decoding. Mutable PRF
buffers are cleared best-effort; Chrome/JavaScript memory erasure is not guaranteed.

## Test material and scope

`test/rfc9180-p256-base.json` contains the matching Base vector, restricted to its
first three sequential encryptions, from
<https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb/test-vectors.json>.
The downloaded complete source SHA-256 was
`61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`.
The fixture's private key is published RFC test material. Tests check exact
encapsulation/ciphertext and recipient opening with the pinned implementation.

`test/interop.json` is a JS-created synthetic 32-byte envelope using that public test
keypair and the exact S04 AAD. Rust consumes the same fixture and reconstructs its
AAD/hash before decrypting, establishing JS-to-Rust interoperability when that Rust
test passes. `node test/make-interop.mjs` explicitly regenerates this randomized
fixture; it is not part of normal builds. Browser logic tests simulate only
WebAuthn return and cancellation races; they never create credentials or assert
actual provider identity. Ordinary development removed separate runtime HPKE asset
fetching and any framework: native serves two immutable assets only.
