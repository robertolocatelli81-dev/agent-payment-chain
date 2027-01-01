# Changelog

The rules and the measurements behind each entry are in `SPEC.md`; each entry names its section.

## 0.28.0 (2027-01-02; SPEC 32.63 to 32.73)

- Security: a private key given on the command line by mistake, in the place of a file, of an option's value or of a command, is refused before anything is read or written: one line, exit 64, and the key is not repeated. Up to 0.27.0, 18 of the 21
  programs (all but `apc_block`, `apc_statement` and `apc_vi`) repeated it on the screen or in their answer, and so in the log of who ran them; `apc_registry init` and `apc_sample` also made a file or a folder of that name. A key already given that way is to be changed.
  Where a public key, a hash, an account or a node's name belongs, it is read as before, and can be repeated. A new file whose name has the form of a key is given with `./` before it. A long path that is not there, without an extension, can have that form too: exit 64, where some programs gave 3 (SPEC 32.70).
- Fixed, a verdict: a good AP2 mandate with a budget made by the AP2 SDK was `chain_failed`, exit 1, from `apc_verify.py`, and `not_established` from `apc_spend.py`. The SDK writes 300 as `300.0`, and ap2-evidence-pack reads that only when asked; it is asked now, and the report names what was read so, in `integral_literals_read`.
  A number that the pack does not read at all, such as `200.5`, is no longer `failed:ap2_pack_not_valid`: MP1 is `not_evaluated:number_not_read_by_ap2_evidence_pack` and the numbers are in `numbers_not_read`. The verdict is then never `chain_verified`. A wrong signature of a token, a changed claim or a malformed amount beside such a number still fails (SPEC 32.73).
- Changed: MP6 compares an `exp` or `nbf` with a fraction; it was `failed:malformed`. A fraction in `iat`, `exp`, `amount_range` or `max_occurrences` is not evaluated, where it failed; a payment past such a limit still fails (SPEC 32.73).
- Fixed: `apc_statement.py` on Solana ended with `a movement is missing before` when a stranger's transaction, one that uses no token program, named the owner's token account; anyone could stop the statement of an account for the price of a fee. Seen on mainnet with payments of our own.
  A transaction that names no token program moves no token and is left out; a movement that a node hides behind one is still an error (SPEC 32.65).
- Fixed, the same defect elsewhere: tokens sent in a `batch` instruction, or with an account given to the owner, stopped the statement on Solana, and 50 other tokens sent to an account that did not hold ASSET yet stopped it on Hedera.
- Fixed: `apc_statement.py` on Hedera made no statement of an account younger than the last balance snapshot before FROM, such as one made for one agent (SPEC 32.71). Found with the first payments on the network, on its testnet: 43 attempts, 8 paid and verified.
- Added: `apc-spend-statement/3`, written by `apc_statement.py` on EVM: beside each movement, the nonce of the authorization that made it. `apc_spend.py` names a payment by that nonce and no longer by the index that its bundle gives, so two equal payments that a contract settles in one transaction are both counted; with formats 1 and 2 they stay `payment_inside_another_call` (SPEC 32.68).
  `apc_statement.py` no longer writes format 2 on EVM, and apc 0.27.0 and earlier cannot read format 3: they end with exit 64. A statement of format 2 beside one of format 3, of one account, is read as format 2, by `apc_klobos.py` too.
- Fixed: an EIP-3009 signature whose last byte is 0 or 1 was `failed:v_not_27_or_28`, as if it were wrong. It is the payer's signature in another form: `not_evaluated:v_0_or_1_must_be_sent_as_27_or_28` alone, and `verified` when the transaction shown carries it with 27 or 28 (SPEC 32.69).
- Fixed: a time stamp that carries a malformed certificate, one that its check does not need, was verified; openssl refuses it, and so does this verifier now, with the reason (SPEC 32.67). It could not move the time or stand in for the authority's signature.
- Changed, a verdict: `apc_spend.py` says `mandate_exceeded`, exit 1, when the payments that can be used are past a limit, also with a file that cannot be used beside them (a wrong signature, a statement of another account, a payment given twice). That file is left out and named in `also`.
  Up to 0.27.0 the answer was `not_established`, exit 2, with the breach in `also` alone, so one more file took the verdict away. The same for `--period-cap`. A file that cannot be used makes no breach, and never ends in `mandate_respected` (SPEC 32.64).
- Fixed: a statement by transaction (format 1) that cannot be used no longer changes how the statements by event of the same network are read; it could leave every payment uncounted.
- Changed: `does_not_show` is in every answer of `apc_spend.py` that has figures, `not_established` too: a payment signed before a stop is so by the word of the agent alone, whatever the verdict. SPEC 32.54 (d) said it was, and it was not.
- Changed: `apc_klobos.py` leaves out and names a statement or a state of another account, token, mandate or payment, and a statement that does not balance; it was exit 64, also when the bundle alone was past a limit. New member `also` in each of its three answers. A cap already past in statements that start late is `fails`.
- Changed: `apc_witness.py` says `mandate_exceeded` when the blocks given show a breach, also with a block missing or a payment number used in a way that no payment explains; both are in `also`. It was `not_established`.
- Changed, a verdict: `apc_witness.py` says `payments_within_the_mandate`, exit 0, also when the blocks start after the mandate, if every copy that the mandate names is paid inside them: the token uses a number once, so an earlier block cannot hold another (said by 0xelligator). It was `not_established`, exit 2: so the public example of WITNESS, 2 with 0.27.0, is now 0 (SPEC 32.66). That the token does so is not checked, and `does_not_show` says it.
- New: `apc_closure.py` signs how the investigation of a decision was closed, by roles and never by names: who recorded the gap, which function must investigate it and which did, what the escalation authority decided,
  what stays uncertain, who accepted it or did not, why and after which documents, who closed and for what reason. `apc_decisions.py --closure FILE --closure-key KEY` reads it beside the decision. An entry of `evidence` that was unresolved stays as the guard wrote it: a closure that changes one or leaves one out is `contradicted`.
- New: `closure_authority`, a finding apart: `covered` only by an act signed with another key (`--closure-acts FILE --closure-acts-key KEY`) that names that role and its key, that outcome, that decision and that time; an act with an end needs a time stamp over the closure (`--closure-stamps`).
  `excluded` when the act says that this outcome is not to be accepted, with the clause quoted as written, the act and who issued it; `conflicting` when an act excludes it and the same or another accepts it: both are given and none is chosen. Silence is `not_established`, never `excluded` (asked for by veritaschain and VoiceScapee, FG-TIDA/use-cases 92).
  Each act names the `mandate` it rests on: document, version, SHA-256, and what was read of it, whole, in part (which sections) or not stated. A mandate not read whole is not taken as silent: the reason is `a_mandate_was_not_read_whole`, and `not_read_whole` stands beside the finding of any act that names who closed, `covered` too (asked for by veritaschain).
  `acts_not_used` says that an act given was left aside, and why: it cannot be read, is under another key, or names the key of who closes with another role. It may hold an exclusion.
- New members in every answer of `apc_decisions.py`: `evidence_gap`, `closure`, `closure_authority`. No verdict, no exit code and no other member changes.
- `js/apc_read.mjs` reads the same records, with the same lines and exit codes; time stamps in Python only.
- Changed: mandate packs are verified by ap2-evidence-pack v1.17.0, thirteen files by their hashes (SPEC 32.72).
- Changed: `nucleo/` is omega-nucleo-comune 0.11.2. No verdict changes for it; the refusals of the register that name rule 6 say that version (SPEC 32.70).
- New: `TRIAL.md` and `tests/fixtures_trial`: ten payments made on Base Sepolia on 2027-01-01 under two mandates, the guard's 13 signed decisions, the movements from two nodes, and what each program is expected to say; and 23 of 24 payments in test USDC made on Hedera testnet under mandates the same day (SPEC 32.71 (d)). `python3 tests/test_trial.py --show` does it again offline.
- New: `tests/fixtures_closure`, three invented cases: the same gap and the same closure, with an act that covers it, one that does not name it and one that excludes it, the texts of the mandates, a copy that is not whole, and the answer expected in each.

## 0.27.0 (2026-12-31; SPEC 32.50 to 32.62)

- New: `apc_bank.py`, bank transfers and card receipts against an AP2 mandate: a camt.053 or camt.054 statement, a signed payment response of Open Banking
  UK 4.0.1, a signed AP2 receipt. Each answer says who signed what it rests on. A statement carries no signature: it is never exit 0. A receipt has no
  amount: a card payment is not established by it.
- New: `js/apc_bank.mjs`, a second reader of the same documents in JavaScript, with the same line and exit code. In this repository, not in the PyPI package.
- Both bank readers decide nothing (exit 64) on a mandate with a member outside its AP2 type.
- The reference of a transfer has 31 characters, what UK Faster Payments can read. A UK sort code and account number is compared with a GB IBAN of the
  mandate: a breach only when the account numbers differ. `notices` names a mandate without an expiry and a `transaction_id` that a scheme can cut.
- New: `apc_vi.py`, the Verifiable Intent v0.1 chain of card mandates: what the user authorised and what the agent asked for. It never says that a card was charged, and
  without the Issuer's key given apart (`--issuer-key`) a chain that is right is `incomplete`, never `verified`: whoever writes the file writes the key in it.
- Changed: mandate packs are verified by ap2-evidence-pack v1.16.0, twelve files by their hashes. apc's own second check of a time-stamp token (`openssl ts -verify`) stays, so less changes for a
  mandate than in the pack: of the 226 tokens of the pack's tests 9 are no longer `tsa_verified` and none is newly so; one whose signer is named by its key identifier is still not `tsa_verified` here.
  A file of trust anchors over 64 MiB is a usage error, exit 64 (SPEC 32.62).
- Changed: `nucleo/` is omega-nucleo-comune 0.11.1. No verdict changes; the refusals of the register that name rule 6 say that version (SPEC 32.52).
- Fixed: a reply of a time-stamping authority cut before its end is said to be so. Digits that are not 0 to 9 in a JSON number are refused on every
  Python (SPEC 32.52).
- Fixed: an escape `\u` without four hexadecimal digits (`"\u+041"`) is refused on every Python; where json has no C module, up to Python 3.11, it was
  read as a letter, in 0.26.1 too (SPEC 32.52 (d)).
- New: the purchase, the payee and the amount are three findings, `against_the_mandate` in each row of `apc_spend.py` and `apc_bank.py` and
  `mandate.stated` in the report of `apc_verify.py`. What the mandate does not state is `not_stated`, never a match (SPEC 32.53).
- Changed, a verdict: a payment on the chain for more than the mandate allows for one payment, or to a payee it does not allow, is
  `mandate_exceeded`, exit 1, from `apc_spend.py`: `amount_over_the_mandate`, `another_payee`. It was `not_established`, exit 2 (SPEC 32.53).
- Changed, a verdict, look at your commands: a payment settled after a revocation is a breach only when its agent signed after it too, by the
  agent's own word. Signed before, or not shown when, it is `not_established`, exit 2, with its times in the row (`stop`). It was
  `mandate_exceeded`, exit 1. `--stop-cancels-signed`, for a mandate whose terms say so, gives that answer again (SPEC 32.54).
- New: `budget_unit` in the answers of `apc_spend.py` and of the two bank readers: the unit is the reader's word.
- New: `apc-spend-statement/2`, written by `apc_statement.py` on EVM: one movement for each Transfer event, with its log index and the other
  address. Two transfers in one transaction are two movements. `apc_spend.py` and `apc_klobos.py` read both formats; a file of before gives the
  answer of before. Two nodes must answer in one format: ask both again with this version (SPEC 32.55).
- Fixed, the reason only: two payments in one transaction were `a_payment_is_given_twice`. They are told apart by their index, or, with a statement
  of format 1, named `two_payments_in_one_transaction_and_no_index` (SPEC 32.55).
- New: `apc_witness.py` (`agent-payment-chain witness`). A mandate that names its purchases (WITNESS, `rwe-1`) gives each copy one payment number;
  the program computes the numbers, finds them in the blocks, and reports the payments of the mandate against its limits, apart from every
  other payment of the account, which stays open (SPEC 32.56).
- New: the guard's records are `apc-guard-decision/3`. They hold `evidence`, what whoever runs the guard says was available at the signature
  (`apc_guard.py --evidence FILE`: each record with its hash, source, method, verifier, outcome and time, `not_found` for one looked for and not there, `source_not_reached`, `incomplete_or_conflicting`; or `not_looked`), the SHA-256 of the signed
  payment, and the budget unit of the run. The two readers print them beside the verdict and never in it. Formats 1 and 2 are read as before;
  apc 0.26.1 and earlier cannot read format 3 (SPEC 32.57).
- New: `apc_spend.py` tells what came back from a payee that was paid (`returned_by_payees`, and `from_a_payee` in each entry of `received`). The
  total stays what was paid: nothing that came in is taken from it. Where the statement does not name the sender both are `not_stated` (SPEC 32.58 (a)).
- New: `apc_unpaid.py --cancelled` tells an authorization that its payer cancelled from one that was executed, by the token's own
  `AuthorizationCanceled` event under a block you know to be final: `cancelled`, exit 0. `apc_nonce_proof.py --cancelled` asks a node for the
  proof, and `apc_guard.py --release` accepts it (SPEC 32.58 (b) to (d)).
- New: `apc_spend.py --period-cap AMOUNT/SECONDS`, a limit of whoever checks, over any window that ends with a payment. Past it alone the answer is
  `over_the_reader_s_cap`, exit 1, and never `mandate_exceeded` (SPEC 32.59 (a)).
- New: `apc_unpaid.py --state-read` puts a node's own answer beside the proof: when the two cannot both be right the outcome is
  `could_not_be_checked`, `state_read_and_proof_disagree`. Each answer now has `holds_while`, the condition on the proxy's code (SPEC 32.59 (b), (c)).
- New: `apc_profile.py` (`agent-payment-chain profile`) reports a payment against the eleven checks of the candidate profile of arXiv 2612.03456v1: met,
  not met, not shown, or out of scope, each with its reason. It tells what the user signed from what only the agent wrote (SPEC 32.60).
- New: `apc_sample.py` (`agent-payment-chain sample`) writes an invented mandate and a signed payment to try the programs with, on a test network, with
  keys made for the run (SPEC 32.60 (c)).
- New: `apc_sca.py` (`agent-payment-chain sca`) compares the amount, the currency and the payee that a person confirmed with an EU Digital Identity Wallet
  (TS12 1.0.1 of the European Commission) with the bank's movement: three answers, `as_authorised` only on a payment signed by the bank. How the
  wallet says it recognised the user stands beside, and never changes the verdict (SPEC 32.61).

## 0.26.1 (2026-12-30; SPEC 32.49)

- Security, all versions before this one: a bundle could be `chain_verified` in the name of a payer who had signed nothing of it.
  `payer_wallet` names the owner of a Coinbase Smart Wallet, and the name was believed: a forger who named their own key signed for any address
  (an ECDSA key or a passkey). L2.sig is now `not_evaluated:payer_wallet_declared`, never `verified`.
- Security, all versions before this one, on Solana: a transfer out of an account that is not among the signers was S2 `verified`; and one real
  signature, over the call of a program or over a transfer through an address lookup table, was good for any amount, or any payee and token, that
  the bundle declared. S2 is now `not_evaluated` in the three cases: `transfer_authority_did_not_sign`,
  `transfer_inside_a_program_call_declared`, `transfer_accounts_in_a_declared_table`. An authority named through a lookup table is not a
  signer, whatever the bundle says is there.
- Security, 0.26.0 only, on Hedera: the key of the account was the bundle's word. H1 is now `not_evaluated:payer_key_declared` unless the reader
  gives the key: new option `--payer-keys FILE` in `apc_verify.py`, `apc_guard.py` and `apc_spend.py`. The keys hold for one run.
- Fixed: `apc_klobos.py` reads L2.sig too, not only K1 to K3.
- Fixed: `corpus/MANIFEST.json`, the digest of the checks of eight Solana entries, left behind by an earlier release; their verdicts are the same.
- What does not change: `failed` outcomes, a payment signed by the account's own key, and `finality_proven`, which such a bundle did not reach.
- What it costs: real payments from a Coinbase Smart Wallet are `chain_incomplete`, exit 2 (11 of the 1123 real bundles), and so is, on Solana, one
  inside a program's call or through a lookup table (none of the 1123).
- CI: macOS on Intel only (15 with Python 3.9, 26 with 3.14), for the suite and for the package. The Apple silicon runners were lost or not given
  too often; that processor is tried by the author on a Mac of his own before a release.

## 0.26.0 (2026-12-29; SPEC 32.34 to 32.48)

- Changed: `apc_spend.py` with nodes that disagree. Only the debits that every node reports alike are counted; when those alone are over the
  mandate the answer is `mandate_exceeded` (exit 1) with `also`: `the_nodes_disagree`. It was always `not_established`. When the total is over only
  with a debit in dispute it still is. The rule is the one TruceHQ gave (x402 issue 3500).
- Changed: the same for every other gap in the evidence. A token with the statements of one node only, a statement that starts too late, a
  payment shown that is not in the statements or has another amount there, a status too old, a mandate that does not name one account: none
  hides a breach that the other payments prove. Each is named in `also`. `not_counted` lists the payments shown that are left out of the total.
- Changed, the reason only: a payment made inside another contract's call is `payment_inside_another_call` (it was
  `payment_not_shown_executed_under_the_mandate`); one whose debit is in another token of the currency is
  `a_payment_is_not_in_the_statement_within_the_mandate` (it was `the_statement_moves_another_amount`); `one_transaction_pays_in_two_tokens` names the transaction.
- Fixed: `apc_statement.py` on Solana. A node that had lost the transactions of an associated account that is still there gave a statement with no
  account in it, exit 0; two such nodes agreed, and a payment not shown was not seen. It is an error now, as is an account that was there, empty,
  before the first transaction listed (in 0.23.0 to 0.25.0 `apc_spend.py` answered `mandate_respected` over such a statement), and a transaction
  that the node lists under the owner and not under the account it names. An account closed since, or given to another owner, of which the node
  lists nothing, is still not seen; nor, on any network, transactions left out of every list that together leave the balance as it was.
- Fixed: `apc_statement.py` on Solana refused an honest node where a page of its list ended on failed transactions before FROM, and an account
  whose owner had been changed, or whose address had been made again for another mint.
- Fixed: `apc_statement.py` on Solana reads transactions of version 1. A node refused them to it ("no answer to getTransaction"), so an account with one
  in its list, from the last before FROM on, had no statement. On 2026-12-29 they were 399 of the 688 of one mainnet block. The verifier still reads
  version 0 and legacy only: a payment made by a transaction of version 1 is refused (`message_version_not_0`), and `apc_spend.py` decides nothing
  over it (exit 64).
- New: `pay_does_not_show`, beside each "pay" that `apc_guard.py` prints without `--sign` and that `apc_decisions.py` reads: the guard counts only
  what it allowed. The signed records are the same (`apc-guard-decision/2`).
- New: `tests/fixtures_over_the_total`, three payments over the total of their mandate, on Base Sepolia, a test network; and the round of
  `tests/fixtures_spend` read up to the mandate's last second, beside the reading after it (asked by XFuel-Lab, x402 issue 3500).
- New: `tests/test_spend_rule.py` holds `apc_spend.py` to a second reading of the tables of SPEC 32.34 on generated cases.
- Changed: on Solana a transfer of more than the amount asked is `S2` `failed:the_transfer_is_more_than_the_amount`, unless a program that can be a
  smart wallet is called at the top level (x402 pull request 4903, merged on 2026-12-28). It was tolerated everywhere. No verdict on the real bundles changes.
- Changed, look at your commands: `apc_spend.py` needs `--asked NODE` for each node that was asked. Without it, or when one of them has no
  statement, the answer is never `mandate_respected`: the statement of a node that disagrees could be left out in silence. A breach is still said.
- New: `does_not_show` in the answer, what it cannot say; `nodes_asked`; `statements`, the SHA-256 of each statement the answer rests on.
- Changed, the reason only: a payment shown that no node reports is `no_node_reports_a_payment_shown`.
- New: `by_payment`, one row for each payment with its state, the limits it is past, the total so far, and the time it was signed beside the time it settled
  (the second one counts). A debit that nobody shows, or that the nodes tell differently, has its row too. Asked by XFuel-Lab and AcidJinx76.
- New: a mandate that names more than one account is read on all of them, as one total; the statements of each are needed. It was refused.
- New: `by_token`, what was paid, what came in and the net, for each account and token. The limits are compared with what was paid, never with the net.
- Changed, look at your readers: `also` in the answer of `apc_spend.py` is a list, always there, of every other reason (it was one string, or absent); the figures are given
  with `not_established` too; each entry of `received` names its network and account; `network` is null when a mandate's accounts are on more than one.
- New: `status` in each row, the age at the payment's block of the status list its bundle shows, and in `does_not_show` that a stop issued after that list is not seen, or that
  no list is named. With 0.25.0 a payment settled ten seconds after a stop, shown with the list from before it, is `mandate_respected` and nothing says so.
- Changed, the reason only: a payment shown that settled after the mandate is `a_payment_settled_after_the_mandate`; `two_accounts` is gone.
- New: `apc_risk.py` signs who accepted the risk a decision left, in a record apart from the decision: bearer, authority, decision, limits, review, and who bears a loss. `apc_decisions.py --risk FILE --risk-key KEY`
  prints it beside the decision it names, in `risk_acceptance` and `loss_allocation`, `not_established` without one. No verdict and no exit code changes with it.
  Asked by a participant in FG-TIDA/use-cases 92. `timing` says apart whether the acceptance came before or after the decision, or that it is not established, and what shows it; asked by veritaschain there.
  `--risk-stamps FILE --tsa-ca CA.pem` reads RFC 3161 time stamps over the risk records: evidence of another party that the acceptance was there before the decision, as gouda11-11 asked there.
- Fixed: a file of certificates (`--tsa-ca`) or a register that is a FIFO made `apc_decisions.py` and `apc_registry.py` wait for ever, and `/dev/zero` ended without an answer: now refused, not a regular file. In a `--risk` or `--risk-stamps` file
  the lines that cannot be read are said up to 100 and then counted, in Python and in JavaScript: 64 MiB of empty lines ended both readers without an answer.
- Fixed: `apc_guard.py` left its state file open when that file was not one of its own; it is closed now, and the refusal is the same.
- New: a second signature, ML-DSA-65 (FIPS 204), beside Ed25519 on the guard's decisions (`--sign-ml-dsa`) and on the risk records (`--ml-dsa`), optional; `apc_decisions.py --ml-dsa-key`
  asks for it, and `apc_report.py ml-dsa-key` prints the public key. Records with one signature are written and read as before.
- New: `apc_log.py`, one decision of the guard shown to belong to the whole list without showing the others: a signed head over the Merkle tree of the records, inclusion and
  consistency proofs (RFC 9162), and their check.
- New: `apc_klobos.py`, the mandate of Phi Klobos (x402-foundation/wg-identity issue 63, version 0.1): the payment tied to the signed mandate by the EIP-3009 nonce, its limits and its
  revocation, three answers. Checked on the four public payments of its author.
- Fixed, in every release that reads x402 version 1 (apc-0.13): `apc_report.py policy` compared the cap of `max_amount` with the amount asked, not with the amount paid, which version 1 lets be
  higher. A payment of 12.50 for something priced 0.01 met a policy with a cap of 0.01. The same for a Solana wallet program that pays more than the amount.
- x402 version 1 (apc-0.13): Solana, 11 more EVM networks, and the bundle is taken by `apc_guard.py` and `apc_spend.py` too.
- New: Hedera (x402 `exact`, method `cryptoTransfer`), bundle `apc-0.26`: the verifier, a mandate, the guard, the spend, and `apc_statement.py` on a mirror node. **No payment was made on Hedera with it**: it was
  tried on transactions made by the Hedera SDK with test keys, against the answers of the x402 reference facilitator, and on public records read only.
- New: `js/apc_read.mjs`, a second reader of the guard's records, of the risk records and of the proofs of `apc_log.py`, in JavaScript (Node 20 or later, no package): the same bytes and exit codes as the Python programs. In the repository, not in the PyPI package.
- New: free text (names, descriptions, conditions, notes) is written down as data that is not trusted and decides nothing, with a test that puts hostile texts in it. `does_not_show` in the answer of `apc_spend.py` also says that a
  payment does not show what was asked for and what was delivered. Both raised by chanathepb-netizen (x402 issue 3500).
- Changed: a payment whose block is later than a status list that says revoked, signed by `--status-key`, is a breach: `apc_spend.py` answers `mandate_exceeded`, exit 1, `paid_after_the_revocation`. It was
  `not_established`. The two clocks may differ by `--clock-tolerance` seconds, 60 unless given: within them, with a suspended mandate, with a list by another key, issued after the block or too old, it stays not established.
  Such a payment counts in the total and in the uses too: a mandate for one use, used again after its revocation, is `used_more_than_once`. A later list of the same mandate, by the same key, that says valid leaves the revocation unproven.
- Changed: `apc_spend.py` without `--statement` answers `not_established`, exit 2, `needs_the_statements_of_two_nodes`. It was a usage error, exit 64.
- Changed: two payments for one purchase, by the closed mandate's `transaction_id` and one payee, are named by `apc_spend.py`: gap `one_purchase_paid_twice`, `not_established`, exit 2, also within the total. It was `mandate_respected`. It is not
  a breach: a purchase can be paid in parts or again after a refund, AP2 lets an agent sign again after a rejection receipt, and no receipt is read. The same x402
  `payment-identifier` on two purchases is a gap too: nobody signs it. New: a payment signed and never sent can be given too; its amount is `held` until the statements show that it was not paid.
- Changed, look at your commands: `apc_guard.py` approves one payment for each purchase; another is `stop`, `this_purchase_has_an_earlier_attempt`, until `--release PROOF --final-block HASH` shows, with the proof of
  `apc_unpaid.py`, that the first one expired unpaid. That proof is for EIP-3009 tokens: on Solana, on Hedera and on other tokens an approval never sent holds its purchase, as it already held its amount, for good.
  A closed mandate with an empty `transaction_id` is `stop`, `mandate_names_no_purchase`. If your agent writes the same `transaction_id` in every mandate, its second payment is now stopped. State files of before are read (SPEC 32.48).
- Fixed: with `--drafts`, the profiles of the x402 pull requests 3682, 3220 and 3868 read a signature or a key with spare bits that are not zero, and the first one with spaces or other characters
  inside, as if it were the canonical one. Now `failed`. The bytes signed are the same: no signature could be forged, and the verdict of a bundle does not depend on these profiles (SPEC 24 (g)).
- CI: on macOS the suite runs with Python 3.9 and 3.14 on Arm and on Intel, no longer with the versions between them nor on macOS 15 on Arm; the author runs
  3.9 to 3.14 on a Mac before a release. Linux and Windows are unchanged.

## 0.25.0 (2026-12-28; SPEC 32.32, 32.33)

- New: `apc_unpaid.py` says of a signed x402 payment (`exact`, EIP-3009) whether it is `expired_unsettled` (never executed, and it no longer can
  be), `open` or `used_or_cancelled`, from a Merkle proof of the token's own state, offline; `apc_nonce_proof.py` asks a node for the proof.
- New: `tests/fixtures_unpaid`, an authorization signed on 2026-12-28 and never sent, and one paid, on Base Sepolia, a test network.
- Changed: `apc_statement.py` asks an EVM node for its log in wider ranges, as wide as the node takes (it was 200 blocks, 40 seconds of Base).
- Fixed: `apc_block.py` takes a block as Base returns it since its Denim upgrade, with `timestampMs` (refused as an unknown member until 0.24.0).
- Changed: `apc_decisions.py` gives `stale` to a "pay" whose status was older than the record's own bound (it was `unresolved`, the word of
  evidence that is missing); the reason, `status_too_old`, and the exit are the same.
- Changed: `apc_guard.py --sign` writes `apc-guard-decision/2`, with `gap_loss`: who bears the loss of a revocation after the status shown
  (`--gap-loss rule:NAME` or `no_rule_found`; `not_stated` without it). `apc_decisions.py` prints it beside the verdict and still reads the
  records of 0.24.0; the reader of 0.24.0 refuses the new ones (exit 64).
- New: `apc_decisions.py` prints, for each status a record names, its `age` and whether its snapshot is named, apart from the verdict.
- Fixed: `apc_spend.py` says `mandate_exceeded` (exit 1) when the payments shown are over the mandate by themselves, also with another payment
  not shown, named in `also`; until 0.24.0 the missing one hid the breach (`not_established`, exit 2). Pointed out by TruceHQ (x402 issue 3500).
- New: `apc_spend.py` gives the figures with `mandate_exceeded` too, and `received`, what came into the account: told, not subtracted.
- New: `apc_decisions.py` prints `record_sha256`, and `--head SHA256` fails a list that no longer holds a record known from elsewhere.

## 0.24.0 (2026-12-28; SPEC 32.31)

- New: `apc_guard.py --sign` prints each decision, "stop" too, as a signed record that holds the hash of the one before;
  `apc_decisions.py` checks the records and computes the age of the mandate's status again.
- Changed: the status of the mandate is asked before the user's key and the terms left open, so a "stop" can give another reason than
  in 0.23.0 (a revoked mandate: `mandate_status_invalid`, where 0.23.0 said `check_open:MP2=not_evaluated:mandate_status_invalid,...`).
  No decision changes side, but one: a payment that can no longer execute (its `executable_until` is past)
  is stopped, `payment_can_no_longer_execute`; 0.23.0 approved it and counted it as a use of the mandate.
- Changed: without `--sign` the line printed holds more members: `bundle_sha256`, `evaluated_at`, `status` and `status_max_age`, and
  with "stop" `mandate_sha256` too. A state file of 0.23.0 gets a table `decisions` the first time 0.24.0 opens it; 0.23.0 still reads it.
- Changed: `apc_spend.py` on a payment that is on the chain and whose own pack gives the mandate a status other than `valid` gives that
  as the reason, `mandate_status_<state>:<transaction>` (`mandate_status_invalid` for a revoked one, `mandate_status_suspended`, ...;
  with `--status-key`, `mandate_status_not_signed_by_the_status_key` when that key did not sign the token); 0.23.0 said
  `payment_not_shown_executed_under_the_mandate`. Still `not_established`, exit 2.
- New: `tests/fixtures_revocation`, a mandate revoked while it lasted, on Base Sepolia, a test network.
- Fixed: `apc_guard.py` and `apc_spend.py` without the signature library end with one line and exit 64 (a traceback and exit 1 in 0.23.0).
  A seed file that is not a regular file, or longer than 256 bytes, is refused (`apc_report.py sign` waited on a FIFO).

## 0.23.0 (2026-12-28; SPEC 32.30)

- Security (SPEC 32.30 (d)): a limit of an AP2 mandate that the presenter leaves undisclosed was not seen, and MP3 said `verified`
  of a payment beyond it. It is `not_evaluated:undisclosed_terms` now, never `chain_verified`.
- Security (SPEC 32.30 (e)): on Solana MP4 compared the mandate's amount with the amount the seller asked, not with what the
  transaction moves: a transfer of more, or another token instruction beside it, was `chain_verified`. The amount is the transfer's
  now, and it is verified only when the transfer is alone in the transaction.
- New (SPEC 32.30 (f)): `apc_spend.py`, all the payments of a mandate against the movements of the account that pays, as two
  nodes tell it: exit 0 when the total, the number of uses and their spacing are within the mandate and the statements show no
  other payment out. The mandate names the account, as a CAIP-10 `id` of its payment instrument; a payment from another one is
  now a failed MP4. Its limits are in the SPEC: the nodes are believed, and the reader asks them.
- New (SPEC 32.30 (c)): `apc_guard.py`, the same checks BEFORE a payment is sent, with the total already spent under the
  mandate, the number and frequency of its uses, the time now, and the user's key. When in doubt it says stop.
- New (SPEC 32.30 (c), (f)): a mandate that names a Token Status List can be revoked. `apc_guard.py` and `apc_spend.py` need the
  list's token in the pack, signed by the key in `--status-key` and at most 300 seconds old (`--status-max-age`).
- New (SPEC 32.30 (b)): on Solana MP6 is verified when the payment itself asserts the chain's clock inside the mandate's limits.
- Changed (SPEC 32.30 (g)): the mandate is verified by ap2-evidence-pack `v1.15.1` (was `v1.14.0`), eleven files pinned by SHA-256.
- The PyPI package has three commands more: `guard`, `spend` and `statement`. `apc_statement.py` calls a service every time it
  runs: it asks a node, named by the caller, for the movements of an account. Of the other programs of the package only
  `apc_registry.py` calls one, and only with `--tsa`; `apc_verify.py`, `apc_guard.py` and `apc_spend.py` call none.
- Changed (SPEC 32.30 (a)): on Solana C3 compares every declared token balance with the transfers, where it can.

## 0.22.1 (2026-12-26; SPEC 32.29)

- Security (SPEC 32.29 (a)): an Ed25519 signature under a key of small order is refused in signed reports, register seals,
  HTTP signatures, offers and receipts, and the drafts. Under such a key a signature made with no private key verifies:
  `apc_report.py verify` said `verified` of a report nobody signed, with that key given as PUBLIC_KEY too (run on every
  published tag, v0.21.7 to v0.22.0). It reaches who trusts such a key; under any other key nothing changes. Keys of mixed
  order and an R of small order are refused too. The rules of Solana, Stellar and the XRP Ledger do not change.
- Changed (SPEC 32.29 (b)): `apc_report.py verify SIGNED --signed-at TIME` was exit 0 and compared no time. An option of
  another command, unknown, given twice or without a value is exit 64 in `apc_report.py`; `sarif` and `merkle` without a
  file too. `apc_batch.py` and `apc_mcp.py` refuse options, having none. `tools/rebuild_corpus.py` takes no shortened
  option, no empty value and no option twice.
- Changed (SPEC 32.29 (c)): `apc_batch.py` with a bundle not read or refused is `set_incomplete`, exit 3, unless a check
  failed (exit 1); it was `set_consistent`, exit 0, even with no file read. `apc_ap2.py` on a file with no case is an
  error; it was exit 0. `apc_block.py` refuses NaN and Infinity.
- Compatibility (SPEC 32.29 (c)): `apc_batch.py` ends with exit 3 where 0.22.0 ended with exit 0 whenever a file it is
  given is listed under `refused`: a file that is not a bundle (a `MANIFEST.json` taken by `*.json`), a bundle that
  `apc_verify.py` refuses, and an ERC-7710 bundle, also a valid one (measured on the one tests/test_permit2.py builds: `chain_incomplete` on its
  own, 0 before, 3 now), since D1-D4 cannot key it. The verdict
  `set_incomplete` is new in the output. A caller that waits for exit 0 gives it the bundles D1-D4 can key, or reads
  `refused`. On the author's 21 folders of real bundles, one file at a time: 21 files move from 0 to 3 (10 bundles that
  `apc_verify.py` refuses and 11 files that are not bundles); no bundle that verifies moves.
- Changed (SPEC 32.29 (d)): `apc_registry.py show` adds the token's accuracy to genTime in `check_time_proven_not_after`,
  and prints the accuracy in the new `check_time_accuracy_seconds` (null when the token states none).
- Changed (SPEC 32.29 (e)): a register created on Windows is readable by its user alone (an access list; not run on Windows
  before the CI of this version); times are written in the digits 0 to 9 only.
- Added (SPEC 32.29 (g)): the measured table goes from 12 rows to 85, each a contract on a network (54 on 31 production
  networks, 31 on 23 test networks): dollar, euro, yen, Singapore dollar,
  Mexican peso, pound and Turkish lira. The amount of a mandate is compared with a payment in them, and their high-s
  signatures are refused. `tools/measure_assets.py` measures a token for free; four of the lists it starts
  from (x402's and Circle's three) are watched weekly, the pages of StraitsX and of Mento are not.
- Fixed (SPEC 32.29 (h)): a valid USDC payment on Arc was `chain_failed`, because the chain writes a log of its own (EIP-7708)
  between the token's two. That one log, with the payment's payer, payee and value, is now read; any other still fails.
- Fixed: the usage text of `apc_verify.py` is ASCII. On Windows a program that read it from a pipe as UTF-8 failed on its `…`.
  `apc_ap2.py` prints the id of a case escaped: one outside the console's code page ended the run in a traceback.
- Added: the PyPI package `agent-payment-chain`, one command `agent-payment-chain COMMAND` for the programs of the
  repository, with the pinned files of the two libraries inside and an example (`examples/base_sepolia_usdc.json`, a payment
  of our test wallet with its mandate). It carries one folder of
  `sources/`, the field table `apc_xrpl.py` reads. `tools/build_dist.py` makes it, `tools/check_dist.py` runs it installed
  (21 checks), `tests/test_dist.py` runs both without installing. After the tag, `pypi.yml` is started by hand.
- Added (SPEC 32.29 (i)): the hash, the chain and the sender of a legacy transaction are checked; such a payment was
  `chain_incomplete`. In auth-capture the chain and the sender of the transaction are now compared too. A transaction whose signature
  gives no address fails also when the reply carries no `from`.
- `nucleo/` moves from omega-nucleo-comune 0.9.0 to 0.10.0 (SPEC 32.29 (f)). The two dependencies stay at
  x402-signature-vectors `v1.7.0` and ap2-evidence-pack `v1.14.0`.
- CI: the macOS jobs of one run run at most five at a time; ruff 0.17.8 (was 0.15.12), now in SOURCES.json. The tools open text files as
  UTF-8 with LF line ends, and write through a new file at a random name.

## 0.22.0 (2026-12-24; SPEC 32.24 to 32.28)

- Exit 0 changes meaning. Up to 0.21.14 exit 0 (`chain_verified`) was also given to a bundle that carries only a signed
  payment payload; from 0.22.0 such a bundle gives exit 2 (`chain_incomplete`), because without `--require-level` the
  level required is `settlement_record`. `--require-level signature` gives the verdict and exit of 0.21.14. A script
  that reads exit 0 as "paid" reads it now with a record of the execution under it.
- Changed: a bundle whose evidence is only the payer's signature is no longer exit 0. A signature shows what the payer
  authorized, not that the payment was executed: x402 counts a payment as successful once it is "verified and
  settled" (x402-specification-v2 §4, at x402-foundation/x402 2637197, 2026-12-23), and `/verify` is "read-only"
  (§7.1). Exit 2 (`chain_incomplete`) is the third outcome of ETSI EN 319 102-1 V1.4.1 (2024-06), clause 5.1.1:
  INDETERMINATE, "the results of the performed checks do not allow to ascertain" either PASSED or FAILED. A missing
  record of settlement is not a failed payment, so it is not exit 1. `--require-level signature` accepts the
  signature alone, as a verifier's policy may (ETSI EN 319 102-1 V1.4.1, 5.1.1: the driving application decides);
  the report then says that the payment is not shown executed. Under ERC-3009 (Draft) the validity window is checked
  against the block's time (`now`, i.e. `block.timestamp`): without a block it cannot be judged, and apc does not
  judge it by the reader's clock (the day of the check is read only for the time-stamping keys of SPEC 32.25). AP2 (google-agentic-commerce/AP2 e1ea56d) names a Payment Receipt with `status` Success as the record of a
  payment; a mandate is an authorization.
- Added (SPEC 32.27): at exit 0 under `--require-level signature` the report carries the note "evidence_level
  signature: the payment is not shown executed …"; at exit 2 for a bundle at `evidence_level` `signature` a note says
  what stands in place of the record of the execution: "declared, not proven" (the facilitator's settlement reply and
  no `chain_tx`) or "absent". `apc_report.py sarif` gives these notes as `evidence_level` warnings. No verdict or exit
  changes.
- Changed (SPEC 32.24 (a)): without `--require-level` the level required is `settlement_record`. A bundle that carries
  a signed authorization and no record of its execution was `chain_verified`, exit 0; it is `chain_incomplete`, exit
  2, and `--require-level signature` gives the old verdict and exit. Every report that carries `evidence_level`
  now carries `evidence_required`. The same default holds in `apc_registry.py record --bundle`, `apc_report.py`,
  `apc_batch.py` (the verdict listed for each bundle) and the MCP tool `verify_bundle`, which takes a new optional argument
  `require_level`. No check changes; a `chain_verified` at `settlement_record` or above stays exit 0. Why: measured on
  0.21.14, a payload consistent with itself was exit 0 when it paid less than the server had asked, another asset or
  another payee (the bundle carrying no `payment_required`), and when its `validBefore` was already past; x402 verifies
  a payload against the chain (balance, window, simulation), which an offline reader cannot do.
- Added (SPEC 32.24 (b)): `--payment-required FILE`, the x402 PaymentRequired of the reader's own server; the payload's
  `accepted` must be one of its `accepts` and the resource URL its URL, else `chain_failed`. Report member
  `payment_required_given`. Check K4 still reads the copy in the bundle, which the maker of the bundle writes.
- Added (SPEC 32.24 (c)): `apc_registry.py verify --head HASH`: a register that no longer holds the entry with that
  hash is damaged (exit 1). `verify` prints `head_given`. Lines removed at the end still leave a valid shorter
  register for a reader who kept no head (SPEC 11.3).
- Changed (SPEC 32.24 (d)): the `jwk` member of the JWS header of an x402 offer or receipt, which x402 added to the
  offer-receipt extension on 2026-12-17 and 2026-12-23 (#3519, #4811; apc read the file as of 2026-10-24). Up to
  0.21.14 it was ignored with a note. Now: another key than that of `kid` is
  `failed:…_jws_header_jwk_not_the_key_of_kid` (the extension: MUST reject), a `jwk` that is not an object is
  `failed:…_jws_header_jwk_not_an_object`, a `jwk` with a private member is `refused`. The key that verifies is that
  of `kid`, as before. The file is pinned in SOURCES.json and copied in sources/x402_offer_receipt_20261223.
- Added (SPEC 32.26 (e)): the reader's PaymentRequired of (b) in the other tools that give a verdict on one bundle: the
  MCP tools `verify_bundle` and `apply_policy` (argument `payment_required_json`), `apc_report.py policy …
  --payment-required FILE` and `apc_registry.py record --bundle … --payment-required FILE` (the register records the
  file's sha256 in `proven.rerun.options.payment_required_sha256`, present only with the option). `apc_batch.py` takes
  none: a set of bundles is of many resources (README).
- Security (SPEC 32.25): `nucleo/` moves from omega-nucleo-comune 0.5.0 to 0.9.0 (commit ff5f0e4), and the register's
  time-stamping check (`--tsa`, the recheck of `verify`, the mandate's `time_anchor`) applies its rules 5 and 6 on the
  UTC day of the check. Measured on 0.21.14 with tokens and certificates made by openssl: a token signed over
  SHA-512/224 or SHA3-224, a root with an RSA-1024 key, and a forged Ed25519 root (key 01||0^31, under which the
  signature 01||0^63 verifies on every message) all verified; now they are refused ("admitted on no day", `weak_key`,
  `eddsa_point`). SHA-224 is admitted until 2028-12-31, RSA keys from 1900 bits too (from
  2029-01-01 RSA from 3000 bits): a register or a mandate rechecked from
  2029-01-01 on whose TSA uses them is damage at that line (register) or `tsa_invalid` (mandate). An RSA key failing
  NIST SP 800-89 5.3.3 is `rsa_key`. A CA file with a block the core does not read (`TRUSTED CERTIFICATE`, not base64)
  is read by openssl as given and never gives a verified token: a `TRUSTED CERTIFICATE` file that verified in 0.21.14
  is refused now. openssl runs at `-auth_level 1` on the certificates admitted (the core's `LOOSE`).
- Changed (SPEC 32.26, x402 read again at 2637197 of 2026-12-23; it was 4241d56 of 2026-10-24):
  - `extra.splits` (multi-payee, scheme_exact.md v1.3) non-empty is `unsupported`, exit 3; up to 0.21.14 it was exit
    0 when `payTo` got the whole amount. Not an array: `refused`. Empty: as absent.
  - `settlement.errorMessage` (a string) is read in every bundle version with an x402 v2 settlement reply (x402 v1
    defines none); up to 0.21.14 it
    made the bundle `refused` (unknown member).
  - the builder-code echo under `info` ({`info`, `schema`?}) is read and checked by BC1; up to 0.21.14 it was
    `refused`. The flat form stays; both at once is `refused`.
  - SVM (737fae0): `extra.transactionVersions` (else `refused`) and the new check S7 (a version 0 message not
    advertised: `failed:transaction_version_not_advertised`; a Lighthouse instruction that is not an assertion 2..17:
    `failed:lighthouse_instruction_not_an_assertion`); `extra.ataCreationRequired` (a boolean, else `refused`): the
    fee payer inside a CreateIdempotent of the ATA program is S3 `not_evaluated:fee_payer_funds_ata_creation` (exit 2)
    with the flag, `failed` as before without it; a `settlement.payer` equal to the fee payer is still accepted, with a
    note. In the frozen corpus 8 real SVM bundles now carry S7 `verified`; no verdict changes.
  - The fourteen x402 files the code reads are pinned in SOURCES.json and copied with their sha256 in
    sources/x402_specs_20261223; of the six not listed above, only scheme_auth_capture_evm.md moved (a8bd9a3,
    cf2ccc5), and no check of apc changes for it (SPEC 32.26).
- Security (SPEC 32.28 (b)): on 0.21.13 and 0.21.14 the pack of v1.12.0 imported `ap2_nist_beacon.py` by name from
  its folder, unhashed: a line appended to that one file ran in the verifier, and MP1 stayed `verified` (measured on
  2026-12-24). The pin of SPEC 32.11 (e), "the code run is the code hashed", did not hold for that file. Now every file
  of the tag that the pack's own code imports is hashed and run from those bytes.
- Dependencies (SPEC 32.28): x402-signature-vectors `v1.6.2` -> `v1.7.0` (commit 3c130ed) and ap2-evidence-pack
  `v1.12.0` -> `v1.14.0` (commit 6a86323); the hashes in `apc_siglib.py` and `apc_mandate.py`, the CI checkouts and
  SOURCES.json follow (the sources-drift check: 21 of 21 the same). What changes, measured on 2026-12-24:
  - the signature library: both files changed, for speed. apc runs them in pure Python: v1.7.0 takes coincurve, or
    the Keccak-256 of OpenSSL 3.2 or later or of pycryptodome, when importable, and apc_siglib turns that off for the
    load (a library that still names another backend is exit 64). Compared with v1.6.2 on 3000 Keccak-256, 1500
    recoveries at edge and random values, 1500 signatures, 1500 addresses and 1500 EIP-3009 digests: 0 differences.
  - the pack: from v1.13.0 it imports its copy of omega-nucleo-comune (`ap2_nucleo/`, 0.9.0, byte for byte apc's
    `nucleo/`). With the old loader and the new hashes it would not load at all (every MP check
    `not_evaluated:ap2_evidence_pack_unavailable`). apc now hashes and runs ten files of the tag (the report member
    `ap2_evidence_sha256` names the ten), and other files give `not_evaluated:ap2_evidence_pack_not_1.14.0` (was
    `..._not_1.12.0`). On 18 mandate bundles built for the measure, 16 read the same and 2 do not: a pack whose
    Ed25519 producer signature is under a key of mixed order, or has an R of small order, was MP1 `verified` and is
    `failed:ap2_pack_not_valid` (the pack's 1.13.0). The 13 time-stamping cases read the same. Three of them (a byte
    after the reply, an RSA-1024 root, a token over SHA-1) are refused by apc's own recheck (SPEC 32.21 (e), 32.25)
    under both tags; without the recheck they are verified with v1.12.0 and refused with v1.14.0. The other ten read
    the same under both packs without the recheck: SHA-1 and MD5 certificates refused, tokens over SHA3-224 and
    SHA-512/224 contradicted, tokens over SHA-224 and SHA-384, SHA-256 certificates and RSA-2048 and 3072 roots
    verified, a token without `--ap2-tsa-cert` not checked. The recheck stays. apc gives the pack no x5c anchor, so
    the x5c changes of v1.14.0 are not reached.
- README: the opening sentence no longer says that the verdict trusts neither the maker of the bundle nor any service;
  a new section says, level by level, what exit 0 rests on.

## 0.21.14 (2026-12-18; SPEC 32.23)

- Security (SPEC 32.23): the token of a time-stamping authority is refused unless every SignerInfo names a digest of
  SHA-2 or SHA-3. `-auth_level 1` checks the chain's certificates, not the token's own signature: on 0.21.13 a token
  signed over SHA-1 or MD5 under a SHA-256 chain verified in `--tsa`, in the recheck of `verify` and in the mandate's
  `time_anchor`, and so did a SHA-1 token whose digestAlgorithm is written as sha1WithRSAEncryption (OpenSSL 3.0.22,
  2026-12-17). The check is `weak_token_signature` of omega-nucleo-comune 0.5.0, whose copy in `nucleo/` moves from
  0.3.0 to 0.5.0 (`openssl.py`, and `isolation.py` of 0.4.0, which apc does not call).
  What changes for a register and a mandate written before: a register that holds such a token, checked with openssl
  (`verify --tsa-ca`, or a `system_store` token), is now damaged at that line (`register damaged`, exit 1); without
  the recheck the token stays in `not_rechecked`, as before. A mandate whose pack is anchored by such a token has
  `time_anchor` `not_evaluated` (`tsa_invalid`) and MP7 `not_evaluated:no_time_anchor`, where 0.21.13 decided MP7. A
  reply that is not read as DER (bytes after it, for one) is refused the same way. Of four public authorities asked once
  each on 2026-12-17, three sign over SHA-256, SHA-384 or SHA-512 and pass; one signs over SHA-1 and is refused.
- CI: the two unit-test steps run the suite with `-v` and a watchdog (`faulthandler.dump_traceback_later`, 40 minutes
  from the start of the step): a test that hangs ends the step red with the stack of every thread and the name of the
  test, where twice on 2026-12-16 a macos-26-intel runner was lost about 50 minutes into the step (a finished step
  took 13 to 19 minutes there, 31 once on a slow runner) and the job left no log. A step that is only slow is stopped
  at 40 minutes too.

## 0.21.13 (2026-12-16; SPEC 32.22)

- Dependencies: x402-signature-vectors `v1.4.0` -> `v1.6.2` (`lib/eip712.py` changed, `lib/secp256k1.py` the same bytes) and
  ap2-evidence-pack `v1.7.1` -> `v1.12.0` (both files changed); the hashes in `apc_siglib.py` and `apc_mandate.py`, the CI
  checkouts, `SOURCES.json`, the README and SPEC 32.22. Each is still run only from the bytes of its two files at the hashes
  of the tag.
- Verdicts, measured on 2026-12-14 old code with the old tags against new code with the new tags: the author's frozen
  regression corpus, 1123 bundles, 0 differences in any verdict or check (`tools/regress.py check`); the 11 mandate
  fixtures and the 3 fuzz cases of `tests/`, the same report. Every `signing_digest` call of the EIP-712 suites computed
  by both libraries (1392 calls, twelve test modules): the same digest. The suite, 1261 tests with the author's real
  corpus, OK on Python 3.9 and 3.14 with the new tags (the public tree, without the corpus, runs 585: the modules that
  need it skip and say why).
- Changed outcomes, outside the corpus: files of another version of the pack are
  `not_evaluated:ap2_evidence_pack_not_1.12.0` (was `..._not_1.7.1`); an `--ap2-tsa-cert` file without a PEM certificate,
  or not a regular file, is usage, exit 64 (v1.12.0 raises ValueError on it, which would have been verdict `error`; with
  v1.7.1 it was read by openssl only when the pack carried a token). The profile name `ap2-evidence-pack/1.7.1` of the
  bundle member is unchanged.
- What the pack admits changed with the tag, in both directions (SPEC 32.22 (b); 401 bundles made for the comparison on
  2026-12-15: 76 refused now, 5 read now, 8 not evaluated now by the rule below, 2 that differ only in the report's `time_anchor`). MP1 `failed:ap2_pack_not_valid` now, `verified` with 0.21.12: a hop whose signed header names an
  `alg` other than ES256 under a valid ES256 signature (`none`, `HS256` and twelve more), a header `jwk` that is not the
  hop's key, a header `x5c` that is no certificate, an issuer JWT with no `~` or with an empty component, a `tsr_b64`
  under `anchored: false`. Read now, MP1 `failed:ap2_pack_not_valid` with 0.21.12: a pack written by a later `build` with
  a binding `over: "issuer_jwt"` (a closed hop bound by `issuer_jwt_hash`), `mandate_type`, `chain_from` or
  `status_snapshots`.
- New rule, SPEC 32.22 (e): a hop of the chain that the pack reports as anything but `valid` on its sealed Status List
  Token (`invalid` for a revoked mandate, `suspended`, ...) is MP2 `not_evaluated:mandate_status_<state>`; with v1.12.0
  and no rule it was MP2 `verified` with no note. The same outcome for a hop whose `status` claim names no status list
  (`mechanism_not_supported`) or is malformed (`claim_malformed`): 0.21.12 said MP2 `verified` there. Tests:
  `tests/test_mandate.py`, `TestPackOf1120`.
- The recheck of a mandate's time-stamping authority (SPEC 32.21 (e)) stays: v1.12.0 refuses an MD5 or SHA-1 chain
  itself, and a new test shows the recheck refusing one on a pack made to accept it.
- Errata of 0.21.12: its entry says `tests/test_mandate_tsa_digest_20261212.py`: "3 of its 4 tests fail before this
  change". The file released holds 8 tests: on the code before the change (5300330) 6 do not pass, 3 on an assertion (two
  on the verdict, one on the recheck not being in apc's copy of the module) and 3 with an error because `_tsa_rechecked`
  did not exist yet; the 2 that pass are the controls (SHA-256, a genTime with a fraction). Measured again on 2026-12-15.
  Advisory: GHSA-wjqq-264g-jcmh.
- `sources/l1proof_20261024/SHA256SUMS.txt`: the line of `fetch_l1proof.py`, whose comment names the tag.
- CI: the two curl downloads of gitleaks retry (`--retry 5 --retry-delay 15`); the sha256 check after each is unchanged.
- CI: the test job may run 120 minutes (was 60): on 2026-12-16 the job on a Mac Intel runner was stopped at 60 minutes
  in its last step; its install, unit-test and dependency steps had taken 2.6, 1.8 and 1.3 times as long as in the run
  of the same commit the day before (35 minutes the whole job then).

## 0.21.12 (2026-12-12; SPEC 32.21 and 10.3)

Two parts: the chain of a time-stamping authority in the device register (SPEC 32.21; tests in
`tests/test_amend02112.py`, which fail on 0.21.11, but for one that keeps a certificate the CA file rejects rejected),
and the RFC 9421 signatures of check X7 (SPEC 10.3; `tests/test_http9421_sfbstr_20261211.py`). Verdicts change where
X7 is given keys, and MP7 where the time-stamping authority of a mandate's pack is signed with MD5 or SHA-1, and every MP check of a
mandate given `--ap2-tsa-cert` where openssl cannot make apc's check (below).

- Security, `apc_registry` (`--tsa`, and the recheck of `verify`): a time-stamping authority whose certificate, or an
  intermediate below the root, is signed with MD5 was accepted, because `openssl ts -verify` accepts it at the security
  level it uses by default. RFC 6151 section 2 (Informational, March 2011): MD5 "is no longer acceptable where collision
  resistance is required such as digital signatures". The check now runs with `-auth_level 1`, which refuses SHA-1
  signatures too: a register that holds a token under such a chain, checked with openssl, is now damaged at that line. The
  signature of a root of the CA file on itself is not read.
- `--tsa-ca` with two CAs of one name, and a TSA certificate without authorityKeyIdentifier: a valid token was refused
  depending on the order of the file; the same with two certificates of one CA, of which one leads to no root of the file (or,
  now that it is refused, is signed with SHA-1), or has a `pathlen` or a name constraint that refuses the path. A refused chain is now checked again on one path of certificates of the file, from the TSA
  certificate to a root, so the order of the file no longer decides (two certificates of one name inside the token still
  can); a chain that ends at no root of the file is refused as before. A refusal costs
  one or more runs of openssl for each certificate of the file (measured with the 148 of a system store: 1.3 s). A file
  with a PEM block of another kind, as `TRUSTED CERTIFICATE` (openssl's trust settings, `openssl x509 -addreject`), is checked once, as openssl
  reads it: a certificate it rejects stays rejected, and the order of such a file can still decide. A file openssl
  cannot load (a damaged block in it) is refused as before, and a certificate whose `-----BEGIN` line does not start its
  line is no anchor, as before: a file that holds one is checked once too.
- A certificate of the CA file that is not a self-signed root is a link like the others: an intermediate, or the TSA
  certificate itself, signed with MD5 or SHA-1 is refused also when the file holds it.
- OpenSSL 1.1.1 accepts a SHA-1 signature at `-auth_level 1` (measured with 1.1.1w), so the command also carries
  `-propquery ""`, which only OpenSSL 3.0 or later knows and which changes nothing there: with 1.1.1 the check is not made.
- OpenSSL as AlmaLinux and Fedora package it (Red Hat's crypto-policies) lets the system's policy allow SHA-1: after `update-crypto-policies --set LEGACY` on AlmaLinux
  9.9 (OpenSSL 3.5.9), and by default on Fedora 40 (3.2.4), a certificate signed with SHA-1 is still accepted; one signed
  with MD5 is refused there too (measured on 2026-12-11).
- `verify` of a register: when openssl cannot make the check (LibreSSL or OpenSSL 1.1.1, which do not know an option
  of it; a time limit; a crash; a library or a configuration file of openssl it cannot load; a CA file that cannot be
  read) the token is counted in `not_rechecked`. Until 0.21.11 a sound register was called damaged.
- `nucleo/` is omega-nucleo-comune 0.3.0 (commit c72c27d); it was 0.2.0. The check above is its `nucleo/openssl.py`.
- CI: also Linux and Windows on ARM64, macOS 15 and macOS on Intel; `ruff` for unused imports and names and syntax errors.
- X7 builds the field parameters `sf`, `bs` and `tr` of RFC 9421 (2.1.1, 2.1.3, 2.1.4); until 0.21.11 a label that
  covers one was `not_evaluated:component_not_supported`.
  - `sf`: for the 39 fields to which the IANA HTTP field name registry (2026-11-02) gives a structured type. For any
    other field the label stays `not_evaluated:component_not_supported:<identifier>`: the type is not guessed. A value
    that is not of its type is `failed:component_not_its_structured_type:<identifier>`.
  - `bs`: each field line is wrapped on its own, so two lines and one line that joins them are told apart.
  - `tr`: read from `trailers`, a new optional member of `exchange.request` and `exchange.response` (a list of
    `[name, value]`, as `fields`). Without it the label is `not_evaluated:trailers_not_recorded:<identifier>`; a header
    field of the same name never stands in. Verifiers up to 0.21.11 refuse a bundle with `trailers`.
  - `bs` with `sf` or with `key` is `failed:component_not_valid:<identifier>` (RFC 9421 2.5).
  - Signature and Signature-Input are read from the trailers too (RFC 9421 4.1, 4.2).
- Verdict changes, X7, five cases where it did not follow the RFCs (SPEC 10.3 e); no other label without `sf`, `bs` and
  `tr` changes its result:
  - a Decimal with leading zeros or a negative zero, in a member read with `key` or in the signature parameters, is
    written as RFC 9651 4.1.5 says ("00.5" is "0.5"): a signature over that value was `failed:signature_invalid` and is
    `verified`, one over the value as received the opposite;
  - two identifiers that differ only in the order of their parameters (`"x";key="a";req` and `"x";req;key="a"`) are one
    component (RFC 9421 2): a label that covers both could be `verified` and is `failed:signature_input_malformed`;
  - a component name written as a Display String (`%"@method"`) could be `verified` and is
    `failed:signature_input_malformed` (RFC 9421 2.5: a String);
  - `key` on a field that the registry gives as an Item or a List (`"accept-ch";key="a"`) could be `verified` and is
    `failed:component_not_a_dictionary:<identifier>` (RFC 9421 2.5);
  - a Byte Sequence with too much padding (`:AAAA=:`) was read on Python 3.11.2 and refused on the other versions tried
    (3.9, 3.10, 3.12, 3.13, 3.14); it is refused on each.
- X7 serializes a member read with `key` once per check (SPEC 29.2): 2 MB in one Inner List under 64 labels took 47 s of CPU.
- Tests: `tests/test_http9421_sfbstr_20261211.py`.
- Tests only: `test_pack_with_crlf_names_the_cause` failed, instead of skipping, when the whole suite ran beside a
  `../ap2-evidence-pack` at a tag other than v1.7.1 (`tests/test_mandate.py` sets `APC_AP2EV` to that folder at
  import). It now loads the real pack first and skips with the cause when that does not load.
- Security, the mandate (SPEC 31, `--tsa-cert`; SPEC 32.21 (e)): ap2-evidence-pack v1.7.1, which apc runs at its hashes,
  checks the time-stamping authority without `-auth_level`, so a TSA certificate signed with MD5 or SHA-1 under the
  supplied root made a verified `time_anchor`, and MP7 was decided on it (measured on 2026-12-12 with OpenSSL 3.0.22:
  `verified` with SHA-256, SHA-1 and MD5). Each token it accepts is now checked again by apc's own check of the
  register (32.21 (a) to (c)); refused there, it is no anchor and MP7 is `not_evaluated:no_time_anchor`; a check that
  cannot be made there is a check not run: every MP check is `not_evaluated:ap2_evidence_pack_check_not_run`, a
  chain signed with SHA-256 too, with an openssl without `-propquery` (OpenSSL 1.1.1, LibreSSL, the openssl of macOS). ap2-evidence-pack fixed the same check in 1.11.3; apc keeps v1.7.1.
  `tests/test_mandate_tsa_digest_20261212.py`: 3 of its 4 tests fail before this change.
- It updates itself (it proposes, it does not apply): Dependabot every week for the Actions; the CI also runs every
  Wednesday; `SOURCES.json` lists the sources this verifier has pinned (the x402-signature-vectors and ap2-evidence-pack
  tags it loads by their hashes, the drafts of X7, gitleaks) and `.github/workflows/sources-drift.yml` checks them every
  Wednesday with `fonti.py` of omega-nucleo-comune. On 2026-12-12 both libraries had newer releases (v1.6.1 and v1.11.2
  against the v1.4.0 and v1.7.1 loaded; ap2-evidence-pack also had the tag v1.11.3, without its release); moving a pinned hash is a reviewed change of its own (SPEC 32.12 (f), 31).

## 0.21.11 (2026-12-09; SPEC 32.20)

The frozen verdicts of the author's corpus (1123 bundles) are the same, only the verifier string is 0.21.11. Each
change below has a test in `tests/test_amend02111.py` that fails on 0.21.10.

- `apc_verify`, `apc_permit2` and `apc_mandate.check`: a block time past 9999-12-31T23:59:59Z (253402300799,
  `MAX_BLOCK_TIME`) is no block time, the bound VM5 has had since 0.21.10 (SPEC 32.20 (a)). With a header timestamp
  past the range of `time.gmtime` (on Linux x86-64: OSError from 67768036191676800, the year 2147485548; OverflowError from
  2^63) and a `payment.execution_date` window in the mandate, the verdict was `error`. Now MP3
  `not_evaluated:no_execution_date_no_block_time`, MP6 `not_evaluated:no_block_time`; X7 and the offer and receipt
  checks get no block time either (apc-0.3 and apc-0.10). Below that range, and without such a window, MP6 compared
  the integers until 0.21.10: past the bound a mandate with `exp` had `failed:paid_after_mandate_expiry` (verdict
  `chain_failed`, now `chain_incomplete`) and a mandate with only `nbf` had `verified` (now
  `not_evaluated:no_block_time`). B4 compares the header's timestamp with the authorization's window as integers, as
  before.
- x402 PR 3220 profile, AU5: the block time is the one B1 proves, within the bound, as for VM5 (32.20 (b)); it was the
  header's timestamp even when B1 had failed, compared as text, and past the range of `time.gmtime` it raised
  (OSError, OverflowError).
- Report: the `mandate` member carries `time` (`block_time`, `block_time_utc`, `exp`, `nbf`), the numbers MP6
  compares, written when MP6 is evaluated (SPEC 31.6, 32.20 (c)). `block_time_utc`, and the date MP3 takes from the
  block time, are computed by the calendar's arithmetic, as VM5's text is: `time.gmtime` has the platform's range (the
  Windows C runtime documents dates through 3000-12-31T23:59:59Z).

## 0.21.10 (2026-12-08; SPEC 32.19)

The frozen verdicts of the author's corpus (1123 bundles) are the same, only the verifier string is 0.21.10. One
rule changes, for bundles outside that corpus: the verify402 draft's VM5 needs B1 verified. Each of the three
closures below has a test in `tests/test_amend02110.py` that fails on 0.21.9.

- `tx_sender_eip1559`: only the key recovery is inside the `try` that gives `tx_signature_does_not_recover`; an error
  while computing the transaction's digest is the verifier's own and propagates (SPEC 32.19 (f)). The same in
  `apc_authcap`, `apc_permit2` and `apc_drafts2`, where the address was computed inside the `try`.
- B3: the comparison of the bundle's log with the receipt's reads it with the hex rules of the rest of the bundle and
  no longer turns an error into "not equal" (32.19 (g)). No outcome changes: the inclusion check already refused,
  before B3, a log whose address, topics or data are not 0x-hex of their size (exit 3).
- verify402 profile, VM5: the block time is the one B1 proves, as for X7 and MP6; it was the header's timestamp even
  when B1 had failed (32.19 (h)). A block time past the year 9999 is no block time (it gave `verified`, or an
  internal error).
- `apc_permit2`, C2: the list of outcomes is read with `is not True` (it holds only True and texts: no outcome changes).
- `tools/mutants03.py`: 8 mutants whose pattern no longer stood exactly once in its file (found 0 or 2 times, so
  reported STALE and never run) point at their line again: 3 after the change of B3's comparison, and N18, H25, R2-01,
  RQ13 and EL19, stale since 0.21.7 or earlier. Three of them were killed by tests that need the real corpus
  (`tests/test_regress.py`, `tests/test_review071.py`, `tests/test_review070.py`) and now also by one that runs
  without it: RQ13 (the regress sample takes every bundle that is not frozen) in `tests/test_corpus_manifest.py`;
  R2-01 (a line that is not UTF-8 is -32700) and N18 (a defect in a tool is -32603) in
  `tests/test_mcp_lines_20261121.py`. One pattern of the bench had an invalid escape (Python 3.13 printed a
  SyntaxWarning when it compiled the file); its value is unchanged.

- `tests/test_fixtures_mandate.py` (new): every case of `tests/fixtures_mandate/MANIFEST.json` gives, through
  `apc_verify.py`, the MP outcomes it lists, and each file has its pinned sha256; the CI's dependency step runs it.
  Until 0.21.9 only `base.json` was read by a public test.
- Two fixtures for MP4p: `payee_address_is_pay_to` (MP1-MP4 verified) and `payee_address_not_pay_to`
  (`failed:payee_address_not_the_authorization_to`). `tools/gen_mandate_fixtures.py` writes only the cases named
  after OUT_DIR and merges their entries into the MANIFEST, so the nine published fixtures keep their bytes; each
  entry carries its own `generated` time.
- `tests/test_mandate.py` no longer stops at import without the real corpus: only its Solana class reads it.
- `tools/synth_mandate_block.py` builds the block header from synthetic fields (zeros, a gas limit of 400 000 000, a base
  fee of 1, and the constants of the empty uncle list, withdrawals trie and requests list) instead of copying a real
  block of the corpus.
- Both tools write their files as UTF-8 with LF line ends: a fixture written on Windows had CRLF, so its bytes no
  longer had the sha256 the MANIFEST records. `MandateSuiteSkips` (`tests/test_amend0212.py`) runs without the real
  corpus, the precondition it waited for being gone.

## 0.21.9 (2026-12-08; SPEC 32.18)

No verdict changes: the frozen verdicts of the author's corpus (1123 bundles) are the same, only the verifier
string is 0.21.9.

- `nucleo/` is omega-nucleo-comune 0.2.0 (commit 1e6446b), copied by its `nucleo_sync.py`; it was 0.1.0 (83d3972).
  `which_absolute` and `private_tmpdir`, the two functions this tree calls, are unchanged between the two; 0.2.0 adds
  a strict JSON loader to `jsonio.py` and changes `json_loads_bounded` (its decoding error) and `run_program`: this
  tree calls none of the three. No verdict changes.
- Tests only: in `tests/test_amend0212.py` the control of `tools/synth_mandate_block` imported as a module expected
  the skip for the missing real corpus in every environment; with the corpus present the import stops at the next
  precondition of `tests/test_mandate.py` (the pack) and the test failed. The expected reason is now the first unmet
  precondition (corpus, pack, openssl), and with all of them met the import must succeed. No verdict changes.

## 0.21.8 (2026-11-27; SPEC 32.17)

One verdict changes: a did:jwk with a private member other than `d` is refused (it was read, the member ignored;
no bundle of the author's corpus carries a did:jwk, counted 2026-11-26). Otherwise what changes is what a refusal
says and what the register records. Each change has
a test in `tests/test_secrets.py` (new, permanent): 18 of its 19 tests fail on 0.21.7 (2fdf128); the one left is the
positive control of the search, which passes on both.

- `apc_registry.py record --tsa`: the URL is recorded in the register (`tsa_url`). One with user information
  (`user:password@`), a non-ASCII character, a space, a backslash, an IPv6 address with a zone
  (`[fe80::1%25eth0]`) or a port past 65535 is refused (exit 3) before the
  network and before any file is read, and the reason does not repeat it (RFC 3986 section 3.2.1). Until 0.21.7 such a
  URL was accepted, and when the authority could not be asked the refusal repeated it whole. A scheme not in lower case
  or more than 500 characters after the `//` are refused there too: the register's grammar of `tsa_url` does not hold
  them, and until 0.21.7 the authority was asked first and nothing was written after. The path and the query of the
  URL are recorded with it: they must not carry a credential.
- A time-stamping authority that could not be asked is named by the kinds of the errors and the errno (`--tsa: no
  reply: URLError: ConnectionRefusedError [Errno 111]`); an unforeseen error of the register by its type only.
- A name a reason repeats (a key id of `--http-keys` or `--signer-trust`, a member outside a closed object, a duplicate
  member, an ignored did:jwk member) is repeated up to 32 characters; a longer one is named by its length. Reasons made
  of shorter names are unchanged, byte for byte. The reader of `apc_mcp.py` follows the same rule for a repeated member
  (its reply repeated 80 characters). So do the other reasons and notes that name a member of the
  bundle itself (until 0.21.7 40 or 64 characters, or whole) and `unknown member` of the register (SPEC 32.17 (c)).
- A did:jwk with any private member of RFC 7518 section 6 or RFC 8037 section 2 (`d`, `p`, `q`, `dp`, `dq`, `qi`,
  `oth`, `k`) is refused (until 0.21.7 `d` only). The seed files of `--key` and `apc_report.py sign` are read up to 256
  bytes and no message repeats a byte of them (a decoding error named one).
- The tools that read from an endpoint you name (`tools/fetch_*.py`, `tools/scan_*.py`: 12 of them) write its
  scheme, host and port into their output (`tools/endpoint.py`), no longer the whole URL: the path or the query of a
  JSON-RPC URL is where a provider puts the key, and those outputs are files meant to be kept (`tools/anchor_msca.py`,
  `tools/rebuild_corpus.py` and `fetch_l1proof.py` already did so). The saved files of this tree are unchanged.
- `openssl` is found by `which_absolute` of omega-nucleo-comune 0.1.0 (`nucleo/`, copied by its `nucleo_sync.py`,
  `NOTICE`), never in the current folder; the temporary folders of the register and of the mandate check by its
  `private_tmpdir`.
- Every bounded read goes in pieces of at most 1 MiB: `read(bound + 1)` asked the allocator for the whole bound first,
  and under a data limit a 1-byte bundle ended in MemoryError (measured 2026-11-26, `ulimit -d 60000`). Every JSON
  reader refuses an integer of more than 4300 digits with one reason on every Python (the CI's macOS arm64 and Windows
  run CPython 3.9.13, which reads one whole).
- CI: Linux, macOS and Windows with Python 3.9 to 3.14, each with and without `cryptography` (until 0.21.7 macOS and
  Windows with 3.13 only); a newer push to a `ci-prova-*` branch stops the run it supersedes. CI run 45962233949
  (27 November 2026, commit a1cb121 of the `ci-prova-0.21.8` branch): 19 jobs, the tests on `ubuntu-24.04`,
  `macos-latest` and `windows-latest` with Python 3.9 to 3.14 and gitleaks, all passed; the release commit adds to
  a1cb121 test cases in `tests/test_secrets.py`, the anchors of four mutants in `tools/mutants03.py` and this text.
- `VERSION` is `apc_verify 0.21.8`; `regress/VERDICTS.json` refrozen with it (the verdicts and checks of the 1123
  bundles unchanged, only the verifier string). Not in this version: the mandate pack stays ap2-evidence-pack v1.7.1
  (SPEC 31, 32.12).
## 0.21.7 (2026-11-24; SPEC 32.16, section 10.2; the amendments of 32.12 and 33.11 of the same date)

The first tagged release. On the 1123 bundles of the regress list (`tools/regress.py check`, 2026-11-24) no verdict,
exit or check changes from 0.21.6; the frozen file is rewritten under 0.21.7, the verifier string the only change.

- X7, the RFC 9421 signatures of `exchange` (section 10.2): the Web Bot Auth working-group draft
  draft-ietf-webbotauth-httpsig-protocol-01 is cited in place of draft-meunier-...-02, which it replaced; its vectors
  E.2.1, E.2.2 and E.2.3 verify (E.1, RSA, is `not_evaluated:algorithm_not_supported`).
- ML-DSA-44/65/87 (IANA "HTTP Message Signature" registry, c2sp.org/httpsig-pq v1.0.1): `--http-keys` takes
  `ml-dsa-*` keys, verified with the `cryptography` package (without it: `not_evaluated:ml_dsa_needs_cryptography`).
- Components: the `key` parameter of a Dictionary field and `@query-param` are built; a derived name or a parameter
  outside the IANA registry, or one that does not apply, is `failed:component_not_valid` (it was not judged); an `alg`
  outside the registry is `failed:algorithm_not_registered`, no alias.
- Each label reports its `tag` and the profile it names (`web-bot-auth`; Visa TAP's `agent-browser-auth`,
  `agent-payer-auth`) with what it lacks; reported only, never a result.
- Hostile input (section 29, hunt of 2026-11-23): X7 parses a field or a query once per check; the authority of
  `target_uri` is read by one grammar on every Python; `apc_block.py` and `apc_batch.py` answer `refused` where they
  ended with a traceback.
- JSON nesting (sections 29.1 and 33.11): every reader that relied on the parser's RecursionError (the six named in
  33.11) counts the arrays
  and objects on the text first, in constant memory, and refuses past 64 (`tools/bench_journal.py` past 8) with one reason
  on every Python (Python 3.14 read 100,000 levels without that error). The register refuses to record an entry it
  could not read back (11.3).
- Line ends (section 32.12): a library or pack file that is the tag's file with CRLF line ends is still refused
  (the library: exit 64; the pack: MP1-MP7 `not_1.7.1`), and the refusal names that cause;
  `.gitattributes` (`* -text`) keeps this repository's bytes as committed on every platform.
- Windows and macOS: the register's writer lock is `msvcrt.locking` on Windows (it took no lock there, 11.3);
  `tools/fuzz_bundles.py` runs each case in a Job Object with the same memory and CPU limits on Windows (it did not
  import there, 29.5); the fuzz child's peak memory is read in bytes on macOS (it was read as KiB).
- Sources: the four Internet-Drafts of `sources/ietf` are removed (cited by no section); `sources/webbotauth_c2sp_20261123`
  added (IETF TLP 5.0, CC BY 4.0; `NOTICE`).
- CI (`.github/workflows/ci.yml`): Python 3.9 to 3.14 on Linux, Python 3.13 on macOS and Windows, each cell also
  without `cryptography`, and gitleaks 8.30.1 on the history and the tree; run 45375267177 on 21116a2, 9 jobs green.
- Release files: this changelog, `SECURITY.md`, `CITATION.cff`, and `.github/workflows/release.yml` (on a `v*` tag:
  the source archives of the tag from `git archive`, their SHA256SUMS, build provenance attested).

## Earlier versions (never tagged)

0.21.0 to 0.21.6 are SPEC section 32 and its Amendments 32.10 to 32.15; the versions before 0.21 are the sections that
the first lines of `SPEC.md` list, each with its date and its measurements.
