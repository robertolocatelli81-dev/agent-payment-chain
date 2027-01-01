# An agent paid for a person. Did it keep to the permission?

An agent that pays has a signed permission, a mandate: how much, to whom, until when. Later somebody asks whether it kept to it: the person, the shop, a bank, an auditor. This page is a trial of that question with real transactions on test networks. The coins have no value; the people, the shop and the purchases are invented.

## Ten payments on Base Sepolia, 2027-01-01

Two permissions and ten payments of one cent of test EURC, sent through a public x402 facilitator (x402.org) and read back from two public nodes. The expected answers of the two tables below were written before the payments were sent, and every answer was the one expected.

They were written for a first run of the same trial, with 0.27.0, on 2026-12-31, and time-stamped before it; the stamp is not in this repository. In that run 45 of 48 comparisons were as written. In the other three the verdict and the reason were right, but our comparison did not know the index that the program writes beside a transaction. We corrected the comparison, not the answers.

**Before each payment the guard decides.** It was asked 13 times and stopped three:

| What the agent asked | Guard |
|---|---|
| eight payments inside the first permission | pay |
| one that would pass the total | stop: `budget_exceeded` |
| one after the permission was withdrawn | stop: `mandate_status_invalid` |
| two inside the second permission, which is short; one of them was then never sent | pay |
| one that could still be executed after the permission ends | stop: `payment_can_execute_after_the_mandate_expires` |

The totals are read in cents (`--budget-unit minor`, the reader's choice: AP2 does not give the unit). With no unit given the payment past the total is stopped too, as `budget_unit_ambiguous`; read in euros, it is inside the total.

We sent the last one all the same, after the end of the permission, to see whether the later check finds it. It does.

**After the payments anyone can check them**, against the account's movements:

| What the reader is given | Answer |
|---|---|
| the eight payments of the first permission, each with the status list of when it was signed | kept to it: `mandate_respected` |
| the same eight, the last with a newer status list: it was signed before the permission was withdrawn and settled after; the permission does not say what then | cannot be established |
| the same, and the reader's rule is that a withdrawal cancels what is already signed | `mandate_exceeded` |
| one payment is left out | cannot be established, and it says which transaction is missing |
| the movements start after the first payment | cannot be established |
| the movements come from one node only | cannot be established |
| the reader's own limit, three cents in one hour | passed: `over_the_reader_s_cap` |
| a payment signed and never sent | kept to it: the token's own record shows that it can no longer be executed |
| the payment after the end of the permission, given | cannot be established; that payment is `failed:paid_after_mandate_expiry` |
| the same payment, left out | cannot be established, and it says which transaction is missing |

36 changed copies of nine of these payments (another amount, another payee, the permission of another payment, the block of another payment) are all refused. The tenth is refused before any change.

The first two rows are the same eight payments. With the older list nothing shows the withdrawal, and the answer is `mandate_respected`: `status` in the answer gives the age of each list, and whoever needs to know asks for a newer one.

One payment alone is exit 2, not 0: it cannot show that the total was kept to.

The same ten payments were then read by five other programs of the same author, as published on PyPI that day: ap2-evidence-pack 1.17.0 (the signed mandate of each of the ten payments), cryptovalid-opencore 0.35.1 and pq-scitt 0.7.1 (a chained register of the ten), omega-sigillo-strati 0.2.1 (a post-quantum seal over the files) and omega-evidence 0.20.0 (long-term archive records). Each accepted the originals and refused the copy that we changed. These outputs are not in this repository.

## Do it again

Offline, with this repository, the two it needs beside it, `openssl` and the Python package `cryptography` (README, "Running it"):

```
python3 tests/test_trial.py --show
```

The files are in `tests/fixtures_trial/`: the payments with their blocks, the movements from two nodes, the guard's signed decisions and the expected answers. If you get another answer, or find a case that we got wrong, open an issue.

## Hedera testnet, the same day

**In test USDC, under signed permissions.** Two rounds through the same facilitator. The guard was asked 42 times and stopped 20: the same payment again, an amount over the limit, a total passed, a second use of a permission for one use, another payee, somebody else's permission, an expired one, an agent that was blocked, a status list that was too old. 24 payments were made: the 22 it allowed, and two that it had stopped and that we sent all the same.

- 23 of the 24 are in `tests/fixtures_trial/hedera/`. None fails: the two made under a permission for one use are `chain_verified`, exit 0; the other 21 are exit 2, because one payment alone cannot show the total, or, for one, because the agent was blocked. 92 changed copies of them are refused.
- **The other one is the case to know.** The facilitator had not answered after 60 seconds, and our program stopped waiting. The network had executed the payment. An agent that had signed a new payment for the same thing could have paid twice. We found it in the movements of the account, where the sum of all the movements is the balance. Its file was lost with the program that waited, so it is not here.
- Payments against the whole permission: one permission kept to, to the last cent, and one passed with a payment sent against the guard. We know one public mirror node for this network, and the program asks for two: with the real data its answer is "cannot be established". Given the same answer under a second name, which is made up and only tries the rule, it says `mandate_respected` for the first and `mandate_exceeded` for the second; with a payment left out it names the missing one.
- Two more permissions of the round of cents were tried the same way and are not in these files. The answer was "cannot be established", where for one we had written yes: we had asked for the movements from a moment after the permission was signed. In that round the payee sent every coin back; `total` counts what went out.

**In test HBAR, without a permission.** 43 attempts: 8 paid and verified, 22 refused by the two services, 3 taken by a service and not executed by the network, 10 left pending and not in the ledger when we looked. They are in `tests/fixtures_hedera/testnet_20270101.json`; the details are in SPEC 32.71.

## What this does not show

- Nothing about real money: no payment of this page was made on a main network.
- That the person is who the key says. The keys were made for the trial.
- What was bought or delivered.
- That the permission was not withdrawn after the status list that is shown: see the first two rows.
- A payment that both nodes leave out and that nobody hands over.
- Anything by another hand: the payer, the payee, the guard, the checks and the expected answers are ours. Only the facilitator, the nodes and the chain are not.
- That a payment cannot be made against the guard. The guard answers; it does not hold the money. We went past it ourselves.
- On Base Sepolia, that the blocks are on the chain: that is the word of the nodes you ask. On Hedera the record is the word of one mirror node.
