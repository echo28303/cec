# Historical collector source fixtures

These inert `.txt` files preserve the exact 18 public source files accepted by the historical v4 collector-loss privacy verifier. `manifest.json` records their paths, sizes, SHA-256 hashes and original local Git commit. They are never imported or executed.

The source-partition regression uses these historical bytes because the current Ironwood runtime can change independently. The verifier's accepted hashes and admission/held-file checks remain unchanged. A successful fixture test does not qualify a current build or native run.
