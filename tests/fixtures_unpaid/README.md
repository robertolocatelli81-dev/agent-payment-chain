# A signed payment never paid, and one that was, 2026-12-28

Two EIP-3009 authorizations between two accounts of the author on Base Sepolia, a test network, in test EURC, of no value.
`paid.json` was sent; `never_paid.json` was not, and its `validBefore` has passed. Each `*_proof.json` was written by
`apc_nonce_proof.py` from one node, and its block is final, under the same hash, for three. From the root of this repository, with its
two dependencies in place (README, "Running it"):

```
python3 apc_unpaid.py tests/fixtures_unpaid/never_paid.json --proof tests/fixtures_unpaid/never_paid_proof.json --final-block 0xb92b4e622360d4e9864ca037e9872ab736191a18a04e97d9c788e17e925a0701
python3 apc_unpaid.py tests/fixtures_unpaid/paid.json --proof tests/fixtures_unpaid/paid_proof.json --final-block 0xa6f33ae1c80021a79c12830ad0fe752bde08b96c129d4e93c46fc5008fd31efe
```

The first: `expired_unsettled`, exit 0. The second: `used_or_cancelled`, exit 1.

`nonce_slots_measured.json` is what `tools/measure_nonce_slot.py` wrote on 2026-12-28 for the 85 tokens of `apc_assets.py`, from public
nodes: the rows of `apc_nonce_slots.py`, and the four tokens that have none, each with its reason. A test compares the two.

What this does not show: that the two blocks are final, which is the word of the three nodes; that nothing else was paid for the same thing.
