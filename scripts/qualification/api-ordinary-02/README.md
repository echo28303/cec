# Historical ordinary API02 sources

These four files preserve the exact public source bytes used for ordinary API02
planning and bootstrap work. `PROVENANCE.json` records each original path, Git
destination, byte count and SHA-256, plus the reviewed preservation proposal.
The original files and all historical evidence/manifest pins remain unchanged.

This is archival source preservation, not a portable runner for the current
checkout. The historical plan-builder contract uses the retained 500-file graph;
the preservation patch is based on a later 505-file checkout. Neither count is
silently substituted for the other, and this copy does not qualify a new run.

Keep `create_api_plan.py` beside `test_create_api_plan.py`, and
`bootstrap-lifecycle-02.py` beside `test-bootstrap-lifecycle-02.py`, as stored here.
The plan-builder test additionally imports a fixed absolute historical harness,
loads the canonical API-matrix module, and reads the original public 500-file
graph. Its dependency paths and harness hash are in `PROVENANCE.json`.

The bootstrap test's final preservation assertion also requires two historical
siblings, `bootstrap-lifecycle.py` and `test-bootstrap-lifecycle.py`, with fixed
hashes. Those files are outside this four-source copy; their identities are
recorded in `PROVENANCE.json`. The copied suite therefore is not standalone.

The bootstrap controller itself remains bound to the original workstation,
`ironwood-n4-api-ordinary-02` run path, frozen driver hash, and bootstrap interval.
Do not execute it to reuse that historical run. Any future portable runner or
new-run adaptation is a separate reviewed source change and qualification task.
No existing run manifests, plans, source maps, executable pins, or acceptance
claims are updated by adding this directory.

Preservation checks compare exact hashes and parse all four Python files with
`ast.parse`, without importing or executing them. Behavioral suites and native
execution were not run for this archival relocation. These checks establish byte
preservation and syntax only, not full-suite or native acceptance.
