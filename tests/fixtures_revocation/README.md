# A mandate revoked while it lasted, 2026-12-28

Payments between two accounts of the author on Base Sepolia, a test network, in test EURC, of no value. One AP2 mandate, signed by a
test key of the user: at most 0.10 each and 0.20 in all, from one account, and its status is entry 3 of a Token Status List. The list
is signed by another test key; no server published it (`status.example` is a name for examples). What each request was expected to give was
written before the first one.

| | the status shown to the guard | amount | the guard | what happened then |
|---|---|---|---|---|
| 0 | fresh, valid | 0.05 | `pay` | paid |
| 1 | fresh, revoked | 0.04 | `mandate_status_invalid` | not sent |
| 2 | a list with the time and the content of the one in request 0, "valid", more than 300 seconds old | 0.03 | `mandate_status_too_old` | not sent |
| 3 | fresh, revoked | 0.02 | `mandate_status_invalid` | sent all the same, on purpose: the chain paid it |

`asked_0` to `asked_3` are what the guard was asked, `decisions.jsonl` its four signed records and `guard_key.txt` the key that signs them
(SPEC 32.31), `paid_0` and `paid_3` the two payments with their place on the chain, `node1` and `node2` the movements of the paying account as
two nodes told them after the mandate had ended, `user.json` and `status_key.json` the two public keys. From the root of this repository,
with its two dependencies in place (README, "Running it"):

```
cd tests/fixtures_revocation
python3 ../../apc_decisions.py $(cat guard_key.txt) decisions.jsonl
python3 ../../apc_spend.py --user-key user.json --status-key status_key.json --budget-unit minor --asked base --asked publicnode --statement node1.json --statement node2.json paid_0.json paid_3.json
```

- The records: one `allowed`, three `refused`, exit 0. Without the second line of the file: exit 1, the third says a record is missing before it.
- The spend: `mandate_exceeded`, exit 1. The reason is `used_more_than_once`, for this mandate has no `payment.agent_recurrence`, and `also` has
  `mandate_status_invalid` with the transaction of payment 3: its block is 4 seconds after the list that says revoked, less than the 60 by which two clocks
  may differ. With `--clock-tolerance 3`, for who knows that these two do not, the payment is shown settled after the stop. Its agent wrote a time of signing
  within those 3 seconds of the list, so `also` has `settled_after_the_stop_and_not_shown_when_signed`; with `--stop-cancels-signed` too, for a mandate
  whose terms say so, the reason is `paid_after_the_revocation` (SPEC 32.54; up to 0.26.1 it was so without that option).
  Without `paid_3.json`: `payments_not_shown` with the same transaction, exit 2. Shown or left out, the payment made after the revocation does not pass.
- `python3 -m unittest tests.test_decisions.Revocation`, from the root, asks the guard again at the times its records say and gets the same four
  answers. `apc_guard.py` itself answers for the time it is run: every one is `stop` now, the first too.

## What this does not show

- That the four requests were made at those times: the times of the records are the guard's word, those of the two payments are the chain's.
- A chain that stops a payment because its mandate is revoked: the token's contract knows nothing of mandates. The guard binds only who asks it.
- A revocation after the `iat` of the last list shown and before the payment: it is not seen.
- The status of the mandate at its issuer today: what is checked is the list in the pack.
