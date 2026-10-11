# Fixed v1 compatibility fixtures

These BTC and Base-USDC signed agreements, canonical bytes, and plaintext recovery
payloads were captured against CEC `cfb1a6dda1d9d8e516bbc2e64dd702be1102d7ef`
before adding native ETH. They use the existing public unit-test keys and synthetic
branch artifacts, with fixed epoch `1900000000`; they contain no operational
wallet data. Archive JSON is the plaintext payload inside the unchanged age journal
and portable recovery envelope. Tests parse and verify the retained signatures and
require exact canonical and archive byte equality. These fixtures demonstrate
format compatibility, not native execution or payment acceptance.
