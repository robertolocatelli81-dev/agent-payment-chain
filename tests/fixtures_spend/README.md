# A round of payments under a mandate, 2026-12-27

Payments made by the author between two accounts of his own, to try `apc_guard.py` and `apc_spend.py` (SPEC 32.30): one AP2
mandate, signed by a test key of the user, which names one account to pay from, at most 0.20 in total. The network is Base
Sepolia, a test network, and the token is test EURC, of no value. The payments are 0.09, 0.08 and 0.03.

`base_sepolia_0`, `_2`, `_4` are the payments, `_user` the user's public key, `_node1` and `_node2` the movements of the paying
account as two nodes told them after the mandate had ended. To check them, from the root of this repository, with its two
dependencies in place (README, "Running it"):

```
cd tests/fixtures_spend
python3 ../../apc_spend.py --user-key base_sepolia_user.json --statement base_sepolia_node1.json --statement base_sepolia_node2.json base_sepolia_0.json base_sepolia_2.json base_sepolia_4.json
```

- As written: `mandate_respected`, 3 payments, total 20 (cents), `final` true, exit 0.
- Without `base_sepolia_4.json`: `not_established`, `payments_not_shown` with the transaction left out, exit 2.
- With one node given twice: `not_established`, exit 2.

## With real money, not published

On the same day the author paid the same round, with the same results, in real USDC on Solana mainnet; and a payment sent on
purpose after its mandate had ended was refused by Solana on its own clock (the Lighthouse program), no token moved. Those files
lead to a private account of the author, so they are not here: this paragraph is his word, not something you can check.

## What this does not show

- one payment alone is `chain_incomplete`, exit 2: a payment cannot say what had already been spent;
- the statements are what the nodes answered: two nodes that lie together are believed. Ask the nodes yourself with
  `apc_statement.py`; how far back a public node answers varies;
- a payment that settles after the end of the statements is not seen; one after the mandate and before that end is `not_established`;
- the account must serve one mandate while it lasts, and the guard binds only a payer that asks it;
- one network and one token were paid here, not every row of the table of tokens.
