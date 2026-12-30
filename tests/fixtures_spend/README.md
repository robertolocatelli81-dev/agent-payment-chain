# A round of payments under a mandate, 2026-12-27

This is an attempt to put the whole chain together: a mandate signed by the user, a check before the payment is sent, the
payment, its place on the chain, and then the whole spend of the account against two nodes. Most of the single pieces exist
elsewhere; here they run one after the other on the same payments. With these files you can check again the mandate, each payment
and its place on the chain (`apc_verify.py`), and the whole spend (`apc_spend.py`); that the guard was asked before each payment is the author's word.

Payments made by the author between two accounts of his own, to try `apc_guard.py` and `apc_spend.py` (SPEC 32.30): one AP2
mandate, signed by a test key of the user, which names one account to pay from, at most 0.20 in total. The network is Base
Sepolia, a test network, and the token is test EURC, of no value. The payments are 0.09, 0.08 and 0.03.

`base_sepolia_0`, `_2`, `_4` are the payments, `_user` the user's public key, `_node1` and `_node2` the movements of the paying
account as two nodes told them after the mandate had ended. To check them, from the root of this repository, with its two
dependencies in place (README, "Running it"):

```
cd tests/fixtures_spend
python3 ../../apc_spend.py --user-key base_sepolia_user.json --asked base --asked publicnode --statement base_sepolia_node1.json --statement base_sepolia_node2.json base_sepolia_0.json base_sepolia_2.json base_sepolia_4.json
```

- As written: `mandate_respected`, 3 payments, total 20 (cents), `final` true, exit 0.
- Without `base_sepolia_4.json`: `not_established`, `payments_not_shown` with the transaction left out, exit 2.
- With one node given twice, or without `--asked`: `not_established`, exit 2.
- With `base_sepolia_node1_at_expiry.json` and `base_sepolia_node2_at_expiry.json`: `mandate_respected` again, but `final` false. The same two
  nodes, asked on 2026-12-28 for the movements up to the mandate's last second (`exp`, 1798384234) and no further: `final` is true only when the statements end after it.

- With `base_sepolia_node1_format2.json` and `base_sepolia_node2_format2.json`: `mandate_respected`, the same total. The two nodes, asked again on
  2026-12-30 with the `apc_statement.py` of 0.27.0, which lists each Transfer event with its index (SPEC 32.55).

## What is real, what is a test, what is made up

| | where | money | what was tried | can you check it? |
|---|---|---|---|---|
| Real | Solana mainnet, 2026-12-27 | real USDC, 0.20 in all | three payments of 0.09, 0.08 and 0.03 paid; four stopped by the guard before sending: one over the single limit, one over the total, one past the number of uses, the same payment asked twice; one under another mandate, sent on purpose after that mandate had ended and without asking the guard: refused by Solana on its own clock (the Lighthouse program), no token moved; then the whole spend against two nodes, also with a payment left out and with one node only: the same three results as below | no: the files lead to a private account of the author, so they are not here. This row is his word |
| Test network | Base Sepolia, 2026-12-27 | test EURC, of no value | the same three payments and the whole spend; the guard's three limits | the payments and the spend, with the files here; the guard's stops are the author's word: a payment that was stopped was never sent |
| Made up | `solana_round` in `tests/test_spend.py` | none | the same three amounts, built and signed by test keys, and one of them with the chain's refusal written in by hand: no chain ever saw them. They keep the Solana code under test | yes, they run with the tests: they prove the code, not a payment |

Payer and payee are both the author's, on both networks.

## What this does not show

- one payment alone is `chain_incomplete`, exit 2: a payment cannot say what had already been spent;
- the statements are what the nodes answered: two nodes that lie together are believed. Ask the nodes yourself with
  `apc_statement.py`; how far back a public node answers varies;
- a payment that settles after the end of the statements is not seen; one after the mandate and before that end is `not_established`;
- the account must serve one mandate while it lasts, and the guard binds only a payer that asks it;
- one network and one token were paid here, not every row of the table of tokens.
