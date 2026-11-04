# Owner-local completion of an expired admitted reservation

Ordinary first PUT keeps the original ticket expiry check. An admitted but
unmaterialized reservation can instead be completed through the explicitly
owner-authorized `Control::complete_late_reservation` operation. This authority
is local to the existing provider and is absent from its remote request protocol.

The operation authenticates the exact original ticket, current matching PUT
permission and enabled grant. The reservation must remain unmaterialized and
unreleased. Its fresh prospective completion window is at most 600 seconds and
ends within the unchanged funded horizon. The original policy's ordinary ticket
TTL, admission time, expiry, identities and reserved capacity remain unchanged.
Explicit EXPIRE cannot be undone by completion.

One existing Store batch writes the ordinary materialization, receipt, catalog,
accounting and a terminal `PNDRS10K` version1 certificate under the original
stage/request key. The provider's existing signer binds the original raw ticket,
authorization window, actual materialization time and exact receipt. The new
record shares existing completion-record and catalog-metadata allowances. Missing,
corrupt, orphaned or conflicting certificates make late materialization fail
audit. Current stores need no conversion or reset; older readers refuse the new
record. Exact completed replay returns the same receipt and certificate without
another authorization, charge or materialization.

The current component API is `Node::control` followed by
`Control::complete_late_reservation`; it has no remote request opcode or
standalone plan launcher. A caller must retain the original signed permission,
ticket, sealed ciphertext and the exact authorized completion window. Completion
returns the original receipt/certificate on retry. The current S28/I5 policy,
provider enrollment, writer fencing and independent financial authority still
apply; this capability does not authorize reopening a retained financial run.

Sender retry may authenticate a retained ticket response historically to recover
an exact already-materialized receipt from a fresh authenticated catalog. A
missing receipt with an expired ticket refuses before RESERVE or PUT. This is
separate from authorizing late first materialization. Financial dispatch,
private signing history and native settlement retain their own guards.
