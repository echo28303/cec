# Operational Linux installed wallet

The installed-wallet route uses a named isolated post-genesis DposS06Local
profile with authenticated 12-second blocks and five-block epochs. It selects
one password-protected Derived CEC wallet and Direct transport. The first
wallet term and one same-owner successor are the supported enrollment
lineage. The provider storage ceiling, receiving contact deadlines, action
term and validity of a signed chain observation are independent. Public
enrollment, production custody and the DPoS X01 caller use separate
contracts.

## Process owners and placement

The Linux installer independently selects an owned instance, the ordinary
application, exact worker images, bootstrap permit, descriptor and issuer
anchor. Each fresh instance uses a different physical backing and signed
chain selection. Appointment of another worker or a crossed descriptor
requires new authenticated authority. The signed application context selects
the closed `/run/cec-wallet-installed` logical layout inside that instance's
isolated namespace.

| Owner | Durable backing | Recreated runtime |
| --- | --- | --- |
| Wallet | Password-protected native Vault/account, encrypted original setup and recovery, `runtime-client/` original commands and receipts, chain guard and wallet records | Native actor and desktop lifecycle sockets, protected handoff, and private work on tmpfs |
| Issuer | Owner-only signing key, exact initial enrollment bundle and one successor lineage | A fresh process reloads the same anchored identity and can publish the same committed enrollment |
| Provider | Independent p/q/r storage, grants, journals, signing material and initial provider plan | Same logical endpoints and fresh socket inodes, with only allowed authenticated projections exposed to the wallet |
| Validator and observer | Original consensus custody, signer history, exported signed history and authenticated profile/configuration | Guarded process and endpoint recreation with fresh coherent public/private acquisition |

The installer exposes the wallet's own durable mount and through read-only
projections the signed admission, bootstrap and live signed history, selected
workers, public node configuration and reduced provider evidence. The issuer
key, provider journals and broader role stores stay with their owners. The
provider plan names pinned worker and handoff paths. It contains no raw
handoff bytes. The selected reader verifies the signed provider funding grants.
The issuer commits the normalized funding facts and seals the narrowed recovery
evidence to the selected native age recipient. Raw provider configs and
writer credentials stay with the provider. The authenticated wallet opens
only its scoped evidence in zeroizing memory and passes required data through
anonymous descriptors to the exact workers. Wallet-owned temporary setup and
worker staging use private tmpfs. After a joined restart, the owning native
password path authenticates the same stopped wallet and reprojects the same
original into new tmpfs; it supplies no payment approval. Ordinary unlock is
inert and the app requires a separately confirmed Health Start.

## Isolated operations

Use `scripts/wallet-installed-network.py` with an independently reviewed
selection that pins the selected CEC tree and exact immutable role images and
explicitly selects the allowed amounts and time bounds. Keep the disposable
peer password in a private terminal or pass it through the command's stdin
from an owned operator channel. The provisioning commands and native peer
approvals are separate from ordinary wallet authorization.

```sh
python3 -B scripts/wallet-installed-network.py start \
  --base "$BASE" --instance "$INSTANCE" --generation "$GENERATION" \
  --selection "$SELECTION" --selection-sha256 "$SELECTION_SHA256"
```

The network command records signed first-block, first-epoch, and second-epoch
progress before protected provider setup. The independently run issuer checks
the selected issuer key, owner, original, signed context and completed
receiver/runtime evidence. Its final admission signature commits the complete
bundle. Exact retry retains that admission; a different account, original,
selection, or partial evidence refuses. Enrolling and provisioning create no
financial approval, reservation or dispatch. See the adjacent wallet checkout
for the ordinary trusted launcher and native Create, Protect, recovery save,
Receive, Start and exact payment controls.

### Independent initial funding

Select `funding_authorized: true` only for the funded synthetic instance.
After signed admission, protect the independent payer and verify the current
package copied from the installed wallet's ordinary Receive page. Use the
digest of the exact copied bytes in both native payer phases.

```sh
python3 -B scripts/wallet-installed-network.py peer \
  --base "$BASE" --instance "$INSTANCE" --generation "$GENERATION" \
  --phase installed-stage-fund "$SHARE_SHA256"
# Wait for the successful stage and funding-mandate-signed.json.
python3 -B scripts/wallet-installed-network.py peer \
  --base "$BASE" --instance "$INSTANCE" --generation "$GENERATION" \
  --phase installed-fund "$SHARE_SHA256"
```

The first phase stages one exact unapproved original through native custody.
The independently appointed issuer signs the exact scope, package, original,
principal, fee and initial workflow term. The payer's protected service kit
and its longer receiving term stay intact. The second phase opens the staged
original's exact native Review and waits for separate consent. Check the
actual review, signed mandate, required workflow cutoff and quote before
supplying the composite digest.

```sh
python3 -B scripts/wallet-installed-network.py approve-funding \
  --base "$BASE" --instance "$INSTANCE" --generation "$GENERATION" \
  --approval-sha256 "$APPROVAL_SHA256"
```

Retain the exact original and its reservation if a guard stops the approved
work. Check that original through native custody and independently signed
history before making another decision. The unfunded instance selects
`funding_authorized: false`. Its exact enrollment replay and crossed-instance
refusal use the separate `replay-enrollment` operation.

### Stop and reopen

```sh
python3 -B scripts/wallet-installed-network.py stop \
  --base "$BASE" --instance "$INSTANCE" --generation "$GENERATION"
python3 -B scripts/wallet-installed-network.py retire \
  --base "$BASE" --instance "$INSTANCE" --generation "$GENERATION"
```

Stop only after the ordinary wallet joins and any exact peer operation has
reconciled. Retire commits a durable removal intent from the exact stopped and
runtime receipts before removing its owned ephemeral backing. An interrupted
retirement can safely finalize against the same evidence. To recover, use the
original selected bytes and instance with `start --resume` and a fresh
generation. Wait for `peer-restaged.json`, then run the explicit stopped-owner
`reproject-owner` command to reproject the protected wallet's original.
Reopen and authenticate in the ordinary wallet. Confirm Health Start under
the same still-valid authorization, acquire fresh current facts and query the
exact retained original. An unavailable or expired authorization leaves
payments stopped. Preserve the durable originals and signing histories after
any interruption.
