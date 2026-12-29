# Independent canonical G0 output

These frozen ASCII JSON files come from the independent planning oracle in
`../g0/G0-EXPECTED.json`, not from bytecheck or its serializer. The oracle was
prepared before product implementation. Each file is the case's `expectedReport`
serialized with two-space indentation, ASCII escaping, and one final LF.

Source oracle SHA-256: `bff24ca2b08a67e81907d99110793aba5aba26f63a5115d18fc278b6b2d4bf67`.

The expected input label is the exact relative path from the oracle. Exit codes
are 0, 1, and 1 for BC-G0-1, BC-G0-2, and BC-G0-3 respectively. The CLI regression
compares every stdout byte, requires empty stderr, and checks the process exit.
Do not regenerate these files from production output during builds or tests.
Review intentional contract changes against the independent oracle first.

Upstream input provenance and licenses remain in `../g0/`; these files contain
facts, IDs, counts and policy labels without input snippets. Historical
`actualBytecheckResult: null` fields in the original oracle remain unchanged.
