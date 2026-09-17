# Retained property counterexamples

Each integration-test target uses an explicit regression file in this directory.
Proptest replays retained failing seeds before generating its configured cases.
Keep genuine counterexamples and their written resolutions; do not clear this
corpus or lower case/schedule bounds to turn a failure into a pass.

The initial Ironwood dedicated run passed, but Proptest's default source-parallel
path could not locate this integration-test crate's library. The explicit paths
fix persistence without changing assertions, generators, case counts or seeds.
An absent target `.txt` file means no counterexample has yet been saved there;
it is not an empty test execution or a pre-populated regression claim.
