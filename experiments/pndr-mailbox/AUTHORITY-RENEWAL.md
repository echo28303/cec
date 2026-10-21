# Same-root S23 authority renewal

This is transport administration, separate from writer authority, funding, contact
policy and payment execution. It preserves the original issuer, enrollment,
network/context, endpoints, keys, operations and all roster descriptors/terms.
Routes use their existing consecutive sequence/predecessor verifier. Rosters use
the existing independent generation/conflict verifier. The terminal records have
the same fresh window, at most 24 hours; neither format maximum changed.

`pndr-authority-renewal` takes an unchanged original `original-payload`, a retained
original issuer file, an owner-private floor and an owner-private staged filename.
It never prints their contents. All containing directories must be owner-only
0700; input files must be owner-only 0400/0600. Example **for the later separately
authorized administrative launch**, with paths supplied by the operator:

```text
pndr-authority-renewal issue ORIGINAL_PAYLOAD ORIGINAL_ISSUER AUTHORITY_FLOOR STAGED_UPDATE now 86400
pndr-authority-renewal install ORIGINAL_PAYLOAD AUTHORITY_FLOOR STAGED_UPDATE
```

The first action uses the retained original issuer file's owner-private home
as its administrative boundary. It derives a journal scope from the exact
original signed manifest digest, which includes the original enrollment and
context. Under `authority-DIGEST-issuance-lock`, it creates one canonical
`authority-DIGEST-issued-SEQUENCE` record in that issuer home, then copies the
exact bytes into the requested staged filename. The canonical journal does not
depend on consumer floor directories or output filenames. Alternate floor/stage
paths and changed requested lifetimes reuse the same canonical record; no signer
is loaded again for that sequence. Retry after interruption resumes the exact
canonical staged bytes or refuses. The signatures and original issue window are
never regenerated. An expired staged successor refuses and must remain preserved;
selecting another issuance requires determining its distribution/accepted floors.
Moving or copying issuer keys outside that retained administrative home is outside
this guarantee; this mechanism does not claim copied-key revocation.
The second action verifies the actual retained floor under an owner-local lock,
then stages, syncs, selects and reads back the exact bundle. It can be repeated
after interruption. An incomplete or conflicting stage fails closed. The bundle
retains the complete original route prefix (maximum 64 records) and current signed
roster. Each route retains unchanged endpoint/operation content; every roster
retains every descriptor including all finite capacity and retention terms.

The later original-context administrative action is: stop consumers and gateways;
issue one fresh successor using the retained original operator issuer close to
launch; install its exact staged bytes as `p/authority-floor`; then restart the
public signed-metadata backend, the four provider gateways, and coordinator using
their unchanged original configs. Check all four configs with
`pndr-private-gateway --inspect-effective-route-window CONFIG0 CONFIG1 CONFIG2 CONFIG3`.
The legacy `--inspect-route-window` continues to inspect original bytes only.
Do not replace original payloads, gateway manifests/digests, contact kits or the
historical archive verifier pin. The shared floor is a local atomic file, **not**
a cross-process transaction: keep the cohort unavailable until every restarted
consumer has accepted the same bundle. This preparation does not execute those
original-context actions or authorize the financial launch.

The public backend exposes one additional exact unauthenticated GET,
`/pndr/authority-renewal`, loaded from the same `authority-floor` as its effective
roster at startup. It supplies signed DATA, never an approval flag. Original-only
cold consumers first authenticate their unchanged original kit, use its exact
retained directory onion/service address solely for this metadata GET through
Unix Tor SOCKS, authenticate the rooted bundle, and persist their own checked
floor before using an application route. No payment, wallet state or HTTP bearer
credential is sent during this bootstrap. A fetched bundle cannot change its own
trust anchor. An authentic older floor cannot establish absence of hidden newer
metadata.

Ordinary wallet configuration opts into this distinct checked path with:

```json
"renewal": {
  "original_directory_b64": "BASE64_OF_ORIGINAL_SIGNED_ROSTER",
  "retained_floor": "/owner/private/wallet/authority-floor"
}
```

This field belongs inside the existing `private_network`/`PrivateTorV1` selection.
The original manifest and original digest remain mandatory and immutable. Legacy
`Selection::check` still requires a fresh sequence1 original. Normal admission uses
`check_retained`; without `renewal` it retains that strict behavior. S23 normal,
recipient and original-only cold `open_original` consumers attach an owner-private
floor alongside their independently opened original payload. Historical DATA-only
parsers do not create floors or fetch updates. Long-running admitted application
handles recheck their selected terminal expiry and fail when it expires; restart
through the checked loader to accept a subsequent renewal.

Transport bookkeeping adds bounded local bundle/stage/lock files and at most
64 canonical public-metadata issuance records and one public
metadata GET. It creates no financial recovery snapshot, provider object,
reservation, ciphertext, catalog event, grant or funding charge. Existing provider
fencing, release protection and financial checks remain independent.

The guarded S23 successor checks transport authority through the public-metadata
inspection role31: exact original provider root plus its unchanged reserve. It
authenticates original signatures, the selected renewal floor and original finite
funding without an issuer path or secret. The runtime reports
`original_signatures_verified=true` and `issuer_key_access=false`; it does not
claim to have reopened the signer. Role14 remains the separate historical
operator inspection. Neither public inspection nor a gateway window check grants
renewal, wallet, publication or payment authority.
