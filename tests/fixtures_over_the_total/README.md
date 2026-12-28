# Three payments over the total of their mandate, 2026-12-28

Payments between two accounts of the author on Base Sepolia, a test network, in test EURC, of no value. One AP2 mandate, signed by a test
key of the user: at most 0.08 each and 0.10 in all, from one account. What the guard was expected to say was written before the first one.

| | amount | the guard | what happened then | spent in all |
|---|---|---|---|---|
| 0 | 0.08 | `pay` | paid | 0.08 |
| 1 | 0.05 | `budget_exceeded` | sent all the same, on purpose: the chain paid it | 0.13 |
| 2 | 0.02 | `pay` | paid | 0.15 |

The guard allowed the third payment when 0.13 had already left the account: it counts what it allowed (0.08 and 0.02), and payment 1 it had
stopped. Its "pay" does not show that a payment was within the total; the whole spend does.

`paid_0` to `paid_2` are the payments with their place on the chain, `decisions.jsonl` the guard's three signed records and `guard_key.txt` the key
that signs them (SPEC 32.31), `user.json` the user's public key. `node1` and `node2` are the movements of the paying account as two nodes
told them, read up to 60 seconds after the mandate's end; `node1_at_expiry` and `node2_at_expiry` up to its last second. From the root of this
repository, with its two dependencies in place (README, "Running it"):

```
cd tests/fixtures_over_the_total
python3 ../../apc_decisions.py $(cat guard_key.txt) decisions.jsonl
python3 ../../apc_spend.py --user-key user.json --budget-unit minor --asked base --asked publicnode --statement node1.json --statement node2.json paid_0.json paid_1.json paid_2.json
```

The records: `allowed`, `refused`, `allowed`, exit 0. The spend, the same with either pair of statements:

| payments given | shown | answer | exit |
|---|---|---|---|
| 0, 1, 2 | 0.15 | `mandate_exceeded`, total 15 (cents) | 1 |
| 0, 1 | 0.13 | `mandate_exceeded`, total 13, `also` `payments_not_shown` with the transaction of 2 | 1 |
| 0, 2 | 0.10 | `not_established`, `payments_not_shown` with the transaction of 1 | 2 |
| 1 | 0.05 | `not_established`, `payments_not_shown` with those of 0 and 2 | 2 |

`--budget-unit minor` is the reader's: AP2 does not say in the mandate whether its `max` of 10 is cents or euros (SPEC 31.3).

## What this does not show

- A disagreement between nodes: the two said the same. `tests/test_spend.py` takes a debit out of one of them by hand, and says so.
- That the guard was asked at those times: the times of its records are its own word, those of the payments are the chain's.
- What the payments were for, or that the account served nothing else outside the time read.
