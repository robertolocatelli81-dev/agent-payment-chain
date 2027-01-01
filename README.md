# agent-payment-chain

A verifier of payments made by AI agents: one bundle in, one verdict out, offline; `apc_verify.py` calls no service,
and what the verdict rests on is said level by level below ("What exit 0 stands on"). It checks the authorization (an
AP2 mandate as an ap2-evidence-pack), the payment
(x402 schemes: EIP-3009, Permit2, ERC-7710, auth-capture, Solana, XRPL, Stellar, Hedera), the acceptance record, and the links
between them (amount, asset, payee, time windows, hashes), against the chain data carried in the bundle (headers,
transactions, receipts, inclusion proofs, state proofs). The specification is `SPEC.md` (0.21, amended up to 32.73); the verifier is
`apc_verify.py` (0.28.0) with its modules `apc_*.py`; the tools that built and measured it are in `tools/`; the tests in
`tests/`. Code identifiers and docstrings are in English.

The first commit of this repository (37a506f, 2026-11-02) was built from the author's working tree by a publication
tool, and so were later trees up to 0.21.5 (edec562, from 27bf776); the earlier history is not carried over. The
commits since edec562 are made in this repository. `SPEC.md` is the author's working document: a measure stated "on
this tree" means the author's working tree at the date given, with the real corpus, not this public tree; sections
marked "local" were written before publication.

## Running it

```
pip install "agent-payment-chain[mandate]"       # from 0.22.1; without [mandate] nothing but the standard library is needed
agent-payment-chain verify "$(agent-payment-chain example)"      # a payment of ours on Base Sepolia, with its mandate: exit 0
agent-payment-chain verify BUNDLE.json                           # yours; the other commands: agent-payment-chain --help
```

The package holds the programs of this repository as they are and the pinned files of the two libraries below, so nothing
else has to be cloned or set. `[mandate]` adds `cryptography`, which the mandate checks need: without it the example ends `chain_incomplete`, exit 2. `agent-payment-chain verify`
is `python3 apc_verify.py`, with the same arguments and exit codes. The rest of this section is for a clone.

Python 3.9 or later, standard library only (the mandate checks of SPEC 31 and the ML-DSA signatures of X7, SPEC 10.2,
apart: below). Two sibling checkouts by the
same author are read, both public:

- [x402-signature-vectors](https://github.com/robertolocatelli81-dev/x402-signature-vectors) at tag `v1.7.0`
  (`lib/eip712.py`, `lib/secp256k1.py`): path in `APC_SIGLIB` (when set and not empty), default
  `../x402-signature-vectors`. The two files are read and hashed, and only when both have the SHA-256 of that tag are
  those bytes run as the library, in pure Python (its optional native backends are turned off for the load, SPEC
  32.28 (a)); nothing else of the folder runs, and the folder is never on `sys.path` (SPEC 32.12).
  Without them, or with files of another version, the verifier does not start: one line on standard error naming the
  path tried (and the hash found), no report, exit 64 (SPEC 32.11; not a verdict);
- [ap2-evidence-pack](https://github.com/robertolocatelli81-dev/ap2-evidence-pack) at tag `v1.17.0`, for the mandate
  checks of SPEC 31: path in `APC_AP2EV`, default `../ap2-evidence-pack` (used only when the thirteen files its own code
  imports have the hashes of that tag, and only those thirteen files are run, SPEC 32.28 (b); the variable, when set and
  not empty, wins). It imports the
  `cryptography` package (`pip install cryptography`), the one dependency outside the standard library it needs
  (PyNaCl, when installed, is used by the core's `ed25519_order` for a key in the subgroup, SPEC 32.28 (b)). Without the
  pack (no `APC_AP2EV` and no sibling), or without that package, those seven checks say
  `not_evaluated:ap2_evidence_pack_unavailable`; files of another version, or an `APC_AP2EV` naming a folder without
  them, `not_evaluated:ap2_evidence_pack_not_1.17.0`; the note names the cause (SPEC 32.11). `tests/test_mandate.py`
  runs in this tree (since 0.21.10; its Solana class skips until `real_svm_mandate` is rebuilt) and skips with the
  reason if the pack, `cryptography` or `openssl` is missing.

On Windows (Git for Windows sets `core.autocrlf=true`), or wherever that setting is on, clone the two siblings with
`git -c core.autocrlf=false clone ...`: a checkout that turns LF into CRLF changes the hashed bytes, and the refusal
then says that the line ends are the cause. This repository keeps its own bytes through `.gitattributes` (`* -text`).
The CI workflow (.github/workflows/ci.yml) runs the suite on Linux and Windows with Python 3.9 to 3.14 (Windows since
0.21.8) and on macOS on Intel with 3.9 and 3.14, each with and without `cryptography`. It does not run on Apple silicon: the
author runs the suite there, on a Mac of his own with Python 3.9 to 3.14, before a release; a test that needs what a platform lacks skips with the reason.

```
python3 apc_verify.py BUNDLE.json            # verdict on standard output, exit code by SPEC section 5 and 32.24
python3 -m unittest discover -s tests -t .   # the suite; the modules that need the real corpus skip and say why
python3 tools/rebuild_corpus.py --check-manifest
```

## What exit 0 stands on (0.22.0, SPEC 32.24; released 2026-12-24)

Exit 0 is the verdict `chain_verified`: no check failed, no check of an artifact the bundle carries is left open, the
payer's signature covers the terms the payload states and, since 0.22.0, the bundle carries the record of the
settlement bound to that authorization, unless the reader accepts less with `--require-level signature`. The report
member `evidence_level` names what that record is:

| `evidence_level` | what the bundle carries | what it rests on |
|---|---|---|
| `signature` | a signed authorization | nothing shows it executed: exit 2 since 0.22.0, exit 0 only with `--require-level signature` |
| `settlement_record` | the transaction with its logs or metadata | RPC data that the maker of the bundle supplies; not shown to be on a chain |
| `inclusion_proof` | proofs up to a block header | the block the bundle names; a block made for the bundle passes (`tools/synth_mandate_block.py` makes one) |
| `finality_proven` | the L1 replies, proven | the L1 block hash the reader gives with `--l1-checkpoint` |

The last row is the one that rests on something the reader supplies (on the XRP Ledger, bundle `apc-0.16`, the row
`inclusion_proof` does: the ledger hash given with `--l1-checkpoint`; SPEC 30.2). `--require-level LEVEL` asks for more
than the default (`settlement_record`).

Changed in 0.22.0: up to 0.21.14 a bundle with a signed payload alone was exit 0, whatever the server had asked and
whatever its validity window (no clock is read: a window is compared with the block time of the execution, check B4,
and without a block it is not judged). Such a bundle is now `chain_incomplete`, exit 2.

A signature shows what the payer authorized, not that the payment was executed: x402 counts a payment as successful
once it is "verified and settled" (x402-specification-v2 §4, at x402-foundation/x402 2637197, 2026-12-23), and
`/verify` is "read-only" (§7.1). Exit 2 (`chain_incomplete`) is the third outcome of ETSI EN 319 102-1 V1.4.1
(2024-06), clause 5.1.1: INDETERMINATE, "the results of the performed checks do not allow to ascertain" either PASSED
or FAILED. A missing record of settlement is not a failed payment, so it is not exit 1; the report says what stands in
its place: "declared, not proven" (the facilitator's settlement reply, no chain data) or "absent" (SPEC 32.27).
`--require-level signature` accepts the signature alone, as a verifier's policy may (ETSI EN 319 102-1 V1.4.1, 5.1.1:
the driving application decides); the report then says that the payment is not shown executed. Under ERC-3009 (Draft)
the validity window is checked against the block's time (`now`, i.e. `block.timestamp`): without a block it cannot be
judged, and apc does not judge it by the reader's clock. AP2 (google-agentic-commerce/AP2 e1ea56d) names a Payment Receipt with `status`
Success as the record of a payment; a mandate is an authorization.

The verdict covers the artifacts present, and the report lists the absent ones. What the maker of the bundle leaves out
is not judged, so the reader says what it requires:

- `--payment-required FILE`: the x402 PaymentRequired your own server issued. The payload's `accepted` must be one of
  its `accepts`, else `chain_failed`. Without it, a payment for less than you asked, in another asset or to another
  payee is not seen when the bundle leaves `payment_required` out or carries one written to agree with the payment
  (check K4 reads the bundle's copy). The same file is taken by the MCP tools (`payment_required_json`), by
  `apc_report.py policy` and by `apc_registry.py record --bundle` (`--payment-required FILE`). `apc_batch.py` takes
  none: it reads bundles of many resources, and one PaymentRequired is the offer of one resource; check each bundle
  with `apc_verify.py --payment-required` against the PaymentRequired of its own resource.
- `--require-http-signature` (with `--http-keys`): a verified RFC 9421 signature on the recorded exchange.
- `apc_batch.py BUNDLE...`: one authorization shown for two deliveries, or with two settlements (exit 1); exit 3 when a
  bundle was left out (SPEC 32.29 (c)). One bundle carries one
  authorization, so a nonce used twice is not seen by `apc_verify.py` on one bundle.
- `apc_registry.py verify REGISTER --head HASH`: a register whose last lines were removed is a valid shorter register
  (SPEC 11.3); `--head`, with a head you kept from an earlier run, shows it.

A mandate that names no payee address is never a failure for the address: check MP4 is
`not_evaluated:mandate_names_no_address` and the verdict `chain_incomplete` (AP2 has no address field).
`python3 -m unittest tests.test_amend0220` builds its own bundles and checks the default level, `--payment-required`,
`--head` and the `jwk` header of an offer or receipt (SPEC 32.24 (d)).

Also in 0.22.0: `nucleo/` is omega-nucleo-comune 0.9.0, and a time-stamping token is judged on the day of the check by
its rules 5 and 6 (the digest of the token's signature, every key of its path: SPEC 32.25); the x402 files were read
again at 2637197 of 2026-12-23 (fourteen files pinned; multi-payee `splits` is `unsupported`, `errorMessage` and the builder code under `info`
are read, SVM `transactionVersions`, Lighthouse guards and ATA creation: SPEC 32.26), and are pinned in SOURCES.json.
The two dependencies moved to x402-signature-vectors `v1.7.0` and ap2-evidence-pack `v1.14.0`; every file the pack's
own code imports is now hashed and run from those bytes (on 0.21.13 and 0.21.14 its `ap2_nist_beacon.py` was imported
by name from the folder, unhashed), and a pack whose Ed25519 producer signature is under a key of mixed order, or has
an R of small order, is MP1 `failed:ap2_pack_not_valid` (SPEC 32.28).

## 0.28.0, SPEC 32.63 to 32.73 (dated 2027-01-02; released when the tag v0.28.0 has its GitHub release)

A private key given on the command line by mistake, where no public value belongs, is refused and not repeated (what this does not stop: SPEC 32.70 (c)). If it happened to you, with any version, change that key.
An AP2 mandate whose budget is written `300.0`, as the AP2 SDK writes 300, was `chain_failed`. It is read now; one of `200.5` is never more than `chain_incomplete`, because the pack that carries it does not read a fraction (SPEC 32.73).
Two equal payments settled in one transaction are both counted; a stranger's transaction no longer stops the statement of a Solana account; a Hedera account made after the last balance snapshot has its statement.
[`TRIAL.md`](https://github.com/robertolocatelli81-dev/agent-payment-chain/blob/main/TRIAL.md) is a trial in plain words: ten payments on Base Sepolia under two permissions and 24 on Hedera testnet, what the guard stopped, what the later check finds, and the command that does it again.
`apc_closure.py` is new. Mandate packs are verified by ap2-evidence-pack `v1.17.0`. `apc_statement.py` writes `apc-spend-statement/3` on EVM, which 0.27.0 and earlier cannot read: read the CHANGELOG before you update.

## 0.27.0, SPEC 32.50 to 32.62 (released 2026-12-31)

Bank transfers and cards leave nothing on a chain. `apc_bank.py` compares an AP2 mandate with what a bank or a payment processor wrote, and says who signed it:

| document | evidence | best answer |
|---|---|---|
| signed payment response, Open Banking UK 4.0.1, settled | `signed_by_the_bank`, by the key you give | exit 0 |
| statement, camt.053 or camt.054 (001.08) | `stated_not_signed` | exit 2, and exit 1 for a breach it states |
| signed AP2 receipt | `signed_receipt_without_an_amount` | exit 2, and exit 1 for two payments |

```
python3 apc_bank.py --user-key USER.jwk --statement STATEMENT.xml MANDATE.json
node js/apc_bank.mjs --user-key USER.jwk --statement STATEMENT.xml MANDATE.json      # the second reader, in this repository only
python3 apc_vi.py CHAIN.json --issuer-key ISSUER.jwk                                # a Verifiable Intent v0.1 chain: before the payment
```

The transfer carries `AP2` and 28 digits of the mandate's hash as its EndToEndId, 31 characters because UK Faster Payments reads no more: a rule of this repository and not of AP2 or ISO 20022, or the mandate's own `transaction_id`. No account, name or card number is printed.
Accounts are IBANs in the mandate; a UK sort code and account number in the bank's answer is compared with the end of a GB IBAN. A mandate without an expiry is said in `notices`, and changes no answer.
`mandate_exceeded` compares documents and is not a judgment of law: it does not mean "not authorised". `apc_bank.py` shows no strong customer authentication, and its answer does not replace the file of a dispute. The variable recurring payments (VRP) of Open Banking UK are not read.
A card payment is never established here: no document read has both the amount and the signature of an issuer, a network or a processor. All test data of banks and cards is invented.

Also in 0.27.0: what a mandate does not state is `not_stated` and never a match. Two verdicts of `apc_spend.py` change: read the CHANGELOG before you update.

```
python3 apc_sample.py DIRECTORY                              # an invented mandate and payment to try with; needs `cryptography`
python3 apc_profile.py --user-key USER.jwk BUNDLE.json       # the eleven checks of arXiv 2612.03456v1: a report, not a verdict
python3 apc_witness.py --help                                # the payments of a mandate that names its purchases (WITNESS)
python3 apc_sca.py --presentation VP.txt --transaction-data DATA.txt --issuer-key ISSUER.jwk --statement STATEMENT.xml      # an EU wallet's payment and the bank's
```

`apc_sca.py` was tried on presentations that its tests build from the European Commission's TS12 1.0.1, never on one of a real wallet. How the wallet says it recognised the user is printed beside the answer, and is no proof of who the person was.

## 0.26.1, SPEC 32.49, security (released 2026-12-30)

Use this version. Up to 0.26.0 whoever wrote a bundle could make a payment `chain_verified` in the name of somebody who had not signed it: for any EVM address, through `payer_wallet` and a key of their own
(Coinbase Smart Wallet, passkeys included); on Solana, for an account that signed nothing, or with an amount, payee or token that the signed message does not hold; on Hedera (0.26.0 only), through `payer_keys`. No funds move with it: what is false is the
verifier's answer. All five are now `not_evaluated`, and the bundle `chain_incomplete`, exit 2. What this costs: a payment from a Coinbase Smart Wallet, or made inside a program's call or through a lookup table on Solana, is no longer `chain_verified` even when it is real;
a Hedera payment is, with the keys you asked a node for (`--payer-keys FILE`, in `apc_verify.py`, `apc_guard.py`, `apc_spend.py`). If you kept answers of an earlier version, run those bundles again.

## 0.26.0, SPEC 32.34 to 32.48 (released 2026-12-29)

`apc_spend.py` counts a payment only when every node asked reports its debit alike. When those alone are over the mandate the answer is
`mandate_exceeded`, also when something is missing or in dispute (`also` names it: `the_nodes_disagree`, `payments_not_shown`, a status too old, ...);
when only a debit in dispute would make it so, `not_established`. Since 0.28.0 also when one of the files cannot be used, such as a payment with a wrong signature or the statement of another account: it is left out, it proves nothing,
and `also` names it (SPEC 32.64; up to 0.27.0 such a file turned a breach into `not_established`, exit 2). One node that lies cannot make a breach, and no disagreement ever ends in `mandate_respected`.
`--asked NODE` names each node that was asked, whatever it answered: with one of them silent, or none named, no answer is `mandate_respected`. A node asked and
not named is not seen, and `does_not_show`, in the answer, says so.
The answer has a row for each payment (`by_payment`): the limits it is past, the total so far, when it was signed and when it settled. The time that
counts is the second, its block's. A mandate may name more than one account: the statements of each are needed. What came in is listed (`received`, `by_token`) and
never taken off the total that is compared with the limits.
A payment whose block is later than a status list that says revoked, signed by the key you give, is a breach, `paid_after_the_revocation`, when its agent signed it after the revocation too, by
the agent's own word, or with `--stop-cancels-signed`; signed before, or not shown when, it is `not_established` (SPEC 32.54; until 0.26.1 it was a breach in every case). `--clock-tolerance SECONDS`, 60 unless given, is by how
much the two clocks may differ; within it, or with a mandate that is only suspended, the answer is `not_established` (SPEC 32.46).
Two payments for one purchase, by the name of the purchase that the agent signed (`transaction_id`), are named also within the total: `one_purchase_paid_twice`, a gap (`not_established`) and not a breach, for a purchase can be paid in parts or again after a refund, and AP2 lets an agent sign again after a rejection receipt, which is not read. `apc_guard.py` approves one payment for each purchase, and another only after `--release` shows, with a
proof of `apc_unpaid.py`, that the first expired unpaid; that proof is for EIP-3009 tokens: on Solana, on Hedera and on other tokens an approval never sent holds its purchase and its amount for good. A payment signed and never sent can be given to `apc_spend.py`: its amount is `held` until the statements show that it was not paid. An agent that gives one purchase two names is not seen (SPEC 32.48).
A stop issued after the status list a payment shows, and before its block, is not seen: `status` gives the age of that list in each row, and `does_not_show` says it.
`apc_risk.py` signs who accepted the risk that a decision of the guard left, under which act and conditions, who may stop it, who reviews it and who bears a loss; `apc_decisions.py --risk`
prints it beside the decision and changes no verdict with it; `timing` says whether it came before or after the decision, or that this is not established, and an RFC 3161 time stamp over the record (`--risk-stamps`) shows the first without the word of who signed the acceptance: on the word of the stamp's authority, which the reader chooses (`--tsa-ca`), and against the time the guard states for its decision. The rest is the word of who signs it; it asks for organisations and roles, never for a person's name.
`apc_closure.py` (0.28.0) signs how the investigation of a decision was closed while something stayed unknown, such as a source that could not be reached; `apc_decisions.py --closure` prints it beside the decision and changes no verdict with it. The gap stays open and as the guard wrote it. Whether who accepted it was allowed to is `closure_authority`:
`covered` only by an act signed with another key, which you give (`--closure-acts-key`); `excluded` when an act says that this risk is not to be accepted, with its clause as written; `conflicting` when it is both excluded and accepted; otherwise `not_established` with the reason. An act that says nothing of it excludes nothing. Each act names the mandate it rests on, its version, its SHA-256 and what was read of it: a mandate read only in part is never taken as silent, and `not_read_whole` says so beside the finding, `covered` too. `acts_not_used` says when an act you gave was left aside, and why. Three invented cases, and one with an incomplete copy, are in [`tests/fixtures_closure/`](tests/fixtures_closure/README.md) (SPEC 32.63).
The guard's decisions and those records can have a second signature, ML-DSA-65, for a reader who opens them when Ed25519 no longer holds (`--sign-ml-dsa`, `--ml-dsa`; read with `--ml-dsa-key`). It needs `cryptography`.
`apc_log.py` shows one decision to belong to the guard's whole list without showing the others: a signed head, an inclusion proof, and a consistency proof between two heads (RFC 9162).
`apc_klobos.py` reads a second form of mandate, Phi Klobos 0.1 (x402-foundation/wg-identity issue 63): is the payment tied to it, inside its limits, and not revoked when it was made.
Names, descriptions, conditions and notes are printed as quoted text and decide nothing; whoever reads the answers, a language model too, must not take them as instructions. A payment does not show what was delivered, and `does_not_show` says it: the x402 receipt in force has no digest of the request or of the answer.
`js/apc_read.mjs` reads the guard's records, the risk records, the closures and the proofs of `apc_log.py` in JavaScript, with Node alone: the same lines and exit codes as the Python programs, on generated records, altered ones and proofs. It reads no payment: that is in Python only. It is in this repository, not in the PyPI package.
x402 version 1 payments, on EVM and now on Solana, are taken by the guard and by `apc_spend.py` as those of version 2 are. `apc_report.py policy` holds its cap to what is paid: in version 1 it was held to what was asked.
Hedera: `apc_hedera.py` reads x402 `exact` payments signed as a plain transfer, in HBAR or in a token, and `apc_guard.py`, `apc_spend.py` and `apc_statement.py` work on them. On 2027-01-01 it read its first payments on the network, on `hedera:testnet` and in HBAR, whose coins have no value: 8 payments settled by one public facilitator are `chain_verified`, and none of the 35 other attempts is (wrong, out of time, a number used twice, or left pending by the service). Later that day 24 payments in test USDC were made under mandates, two of them against the guard ([`TRIAL.md`](https://github.com/robertolocatelli81-dev/agent-payment-chain/blob/main/TRIAL.md)). **None was made on mainnet.** Before that
it gave the answers of the x402 reference facilitator on 300 payments made by the Hedera SDK with test keys (2026-12-28; 120 of them are in the tests), and reads public records of mainnet. The record of the transfer is the word of a mirror node; the key of who pays must be yours to give, with `--payer-keys` (0.26.1).
AP2 does not give the unit of a budget: `--budget-unit minor` or `major` is the reader's, and without it a total between the two readings is `budget_unit_ambiguous`.

A guard's `pay` counts only the payments that guard allowed. It does not show that the payment was within the mandate's total: one
sent against a "stop" is not in its count. [`tests/fixtures_over_the_total/`](tests/fixtures_over_the_total/README.md) holds a round on Base
Sepolia, a test network, where the guard stopped the second of three payments, it was sent all the same, and the guard then allowed the third.

## 0.25.0, SPEC 32.32 and 32.33 (released 2026-12-28)

A signed payment that was never paid leaves nothing on the chain. `apc_unpaid.py` proves it from the token's own state: never executed, and
no longer executable (`expired_unsettled`, exit 0); still `open`; or `used_or_cancelled`.

```
python3 apc_nonce_proof.py RPC_URL PAYMENT.json OTHER_RPC_URL > PROOF.json     # prints the hash of the final block; on Base it can wait some twenty minutes
python3 apc_unpaid.py PAYMENT.json --proof PROOF.json --final-block HASH       # offline
```

[`tests/fixtures_unpaid/`](tests/fixtures_unpaid/README.md) holds one of each on Base Sepolia, a test network. The final block is the word of the
nodes you ask; a token whose storage was not measured, or whose code was replaced, gets no answer (SPEC 32.32).

The guard's signed decisions say who bears the loss of a revocation that comes after the last status list (`--gap-loss rule:NAME` or
`no_rule_found`), and `apc_decisions.py` calls `stale` a status older than the record's own bound. `--head SHA256`, a record's hash noted
earlier, shows that a list was cut before it or signed again.

## 0.24.0, SPEC 32.31 (released 2026-12-28)

`apc_guard.py --sign SEED_FILE` signs each decision, "stop" too; each record holds the hash of the one before, and `apc_decisions.py` checks
them. A payment that can no longer execute is stopped (0.23.0 approved it).

```
python3 apc_guard.py PAYMENT.json --user-key USER.json --status-key STATUS.json --state SPENT.db --sign SEED_FILE >> DECISIONS.jsonl     # the first time with --new-state
python3 apc_decisions.py PUBLIC_KEY DECISIONS.jsonl
```

[`tests/fixtures_revocation/`](tests/fixtures_revocation/README.md) holds a mandate revoked while it lasted, on Base Sepolia, a test network: the
guard stops the payments after the revocation, and one sent all the same does not pass the check of the whole spend, shown or left out.
A record is the guard's word on its time and on what it saw, and a revocation after the last status list is not seen.

## 0.23.0, SPEC 32.30 (released 2026-12-28)

Security: up to 0.22.1 a limit of an AP2 mandate that the presenter left undisclosed was not seen, and on Solana the mandate was
held to the amount the seller asked, not to the one the transaction moved. In both cases a payment beyond the mandate could be `chain_verified`.

New, around a payment:

- before: `apc_guard.py` says `pay` or `stop` on a signed payment not yet sent, with what the mandate has already spent;
- after: `apc_spend.py` checks ALL the payments of a mandate against the movements of the only account the mandate names, as two
  nodes tell them (`apc_statement.py` asks one). `mandate_respected` is exit 0; a payment nobody shows is `not_established`, exit 2.

```
python3 apc_guard.py PAYMENT.json --user-key USER.json --state SPENT.db
python3 apc_statement.py RPC_URL NODE_NAME NETWORK TOKEN ACCOUNT FROM TO > NODE1.json     # and NODE2.json from another node
python3 apc_spend.py --user-key USER.json --asked NODE_NAME1 --asked NODE_NAME2 --statement NODE1.json --statement NODE2.json PAYMENT1.json PAYMENT2.json
```

FROM and TO are Unix times, the same for every node: two statements that end at different times are `the_nodes_disagree`,
exit 2 (exit 1 from 0.26.0, when what both report is already over the mandate). TO is at least two minutes ago; on an EVM chain it is in a block the node holds final (on Base Sepolia some twenty
minutes back, measured 2026-12-27).

[`tests/fixtures_spend/`](tests/fixtures_spend/README.md) holds a round of three payments of 2026-12-27 to check again,
in test EURC on Base Sepolia. The author also paid one in real USDC on Solana mainnet; its files are kept private, so of that there is his word only, and the Solana round in the tests is built by test keys. What is not covered: two nodes that lie together are believed, the account must serve one mandate while it lasts and pay nothing else until the statements end, a mandate
revoked after the last status list and before the payment is not seen, and the guard binds only a payer that asks it (SPEC 32.30 (c) and (f)).

## 0.22.1, SPEC 32.29 (released 2026-12-26)

Security: an Ed25519 signature under a key of small order is refused in signed reports, register seals, HTTP signatures,
offers and receipts. Under such a key anyone makes a signature with no private key; every tag from v0.21.7 to v0.22.0 took it.
Who trusts no such key is not reached. Also: `apc_report.py` refuses an option it would not use (`verify --signed-at` was exit
0 with no time compared), `apc_batch.py` is exit 3 when a bundle was left out (it was 0), and `apc_registry.py show`
counts the accuracy of a time-stamp token in the latest time it proves. The full list is in CHANGELOG.md.

## 0.21.14, SPEC 32.23 (released 2026-12-18)

Security: the token of a time-stamping authority is refused unless every SignerInfo names a digest of SHA-2 or SHA-3.
`-auth_level 1` checks the certificates of the chain, not the token's own signature: on 0.21.13 a token signed over SHA-1
or MD5 under a SHA-256 chain verified in `--tsa`, in the recheck of `verify` and in the mandate's `time_anchor`, and so did
a SHA-1 token whose digestAlgorithm is written as sha1WithRSAEncryption (OpenSSL 3.0.22, 2026-12-17). The frozen
regression corpus of the author (1123 bundles, `tools/regress.py check`) gives the same verdicts as before.
A register that holds such a token, checked with openssl (`verify --tsa-ca`), is now damaged at that line; a mandate
anchored by one has `time_anchor` `not_evaluated` and MP7 `not_evaluated:no_time_anchor` (CHANGELOG.md, SPEC 32.23).

## 0.21.13, SPEC 32.22 (released 2026-12-16)

The two dependencies moved to their last releases: x402-signature-vectors `v1.6.2` (was `v1.4.0`) and
ap2-evidence-pack `v1.12.0` (was `v1.7.1`), each still run only from the bytes of its two files at the hashes of the tag (not so: v1.12.0 also imported
`ap2_nist_beacon.py` by name, unhashed, closed in 0.22.0, SPEC 32.28 (b)).
Measured on 2026-12-14: the frozen regression corpus of the author (1123 bundles, `tools/regress.py check`) gives the same
verdict and the same outcome of every check with the new tags as with the old ones, and so do the 11 mandate fixtures and
the 3 fuzz cases of `tests/`. What changes: with files of another version the outcome is
`not_evaluated:ap2_evidence_pack_not_1.12.0`; an `--ap2-tsa-cert` file that holds no PEM certificate, or is not a regular
file, is a usage error (exit 64), where v1.12.0 would otherwise have made the verdict `error`. The recheck of a mandate's
time-stamping authority added in 0.21.12 stays, though v1.12.0 now refuses an MD5 or SHA-1 chain itself.
The profile name `ap2-evidence-pack/1.7.1` of the bundle member is unchanged, but what the pack admits is not (SPEC 32.22
(b), measured on 401 bundles made for the comparison: 76 refused now, 5 read now, 8 not evaluated now). Refused now, where 0.21.12 said MP1 `verified`:
a mandate whose signed header names an `alg` other than ES256 under a valid ES256 signature (`none` among them), a header
`jwk` of another key, an unusable header `x5c`, an issuer JWT with no `~`. Read now, where 0.21.12 said MP1
`failed:ap2_pack_not_valid`: a pack written by the `build` of a later ap2-evidence-pack (a closed hop bound by
`issuer_jwt_hash`, a `mandate_type`, a Status List Token). A hop that such a pack reports revoked or suspended is MP2
`not_evaluated:mandate_status_...`, never a verified chain, and so is a hop whose `status` claim names no status list or
is malformed, which 0.21.12 said `verified` (SPEC 32.22 (e)).

## 0.21.12, SPEC 32.21 and 10.3 (released 2026-12-12)

Security, the device register with `--tsa`: a token whose TSA certificate, or an intermediate below the root, is signed
with MD5 was accepted. It is now refused, and so is SHA-1. With two CAs of one name in the `--tsa-ca` file the order of
the file no longer decides.

Security, the mandate with `--ap2-tsa-cert`: ap2-evidence-pack v1.7.1 made a time anchor of a TSA certificate
signed with MD5 or SHA-1; each token it accepts is now checked again by apc, and such a chain is no anchor (MP7
`not_evaluated:no_time_anchor`). Where openssl cannot make that check (no `-propquery`: OpenSSL 1.1.1, LibreSSL, the
openssl of macOS) every MP check of a mandate given `--ap2-tsa-cert` is
`not_evaluated:ap2_evidence_pack_check_not_run`, a chain signed with SHA-256 too.

X7, the RFC 9421 signatures of the recorded exchange: the field parameters `sf`, `bs` and `tr` are verified, with a new
optional member `trailers` that verifiers up to 0.21.11 refuse. Where X7 is given keys, five results that did not follow
the RFCs change; `CHANGELOG.md` lists them.

## 0.21.11, SPEC 32.20 (released 2026-12-09)

No verdict of the author's corpus changes. A bundle's block header can be made for the bundle (B1 checks that it
hashes to the block the bundle names, not that the block is on a chain), so its timestamp can be any 64-bit number:
past 9999-12-31T23:59:59Z it is now no block time for X7, the mandate checks MP3, MP6 and MP7, offers and receipts, and
the drafts' VM5 and AU5 (B4 still compares it with the authorization's window as integers). Until 0.21.10 a timestamp
of 2^63 or more (on Linux x86-64 already from 67768036191676800, the year 2147485548), with a `payment.execution_date`
window in the mandate, gave verdict `error`; where it gave no error, past the bound, a mandate with `exp` had MP6
`failed:paid_after_mandate_expiry` (now `not_evaluated:no_block_time`: `chain_incomplete`, not `chain_failed`) and one
with only `nbf` had MP6 `verified`; the x402 PR 3220 draft's AU5 read the timestamp even when B1 had failed. The
report's `mandate` member now carries `time`: the block time B1 proves, in
seconds and as UTC text, and the mandate's `exp` and `nbf`, the numbers MP6 compares. A reader whose rule is another
(a dispute policy that compares UTC dates) applies it to those numbers. `python3 -m unittest tests.test_amend02111`
builds the 2^63 bundle on a synthetic block and checks the three changes; it fails on 0.21.10.

## 0.21.10, SPEC 32.19 (released 2026-12-08)

No verdict of the author's corpus changes. The verify402 draft's VM5 uses the block time only when B1 verified the
header; an error while hashing the settlement transaction is no longer read as a signature that does not recover, nor
one while comparing the bundle's logs as a log missing from the receipt (such a log was already refused).
The mandate checks MP1-MP7 can now be rerun from this tree alone: the synthetic fixtures of
`tests/fixtures_mandate` (11 cases, two new ones for the payee address) are all checked by a public test, and
`tests/test_mandate.py` runs without the real corpus, its synthetic block included (MP6 `paid_after_mandate_expiry`,
MP7). To rerun one case by hand, with ap2-evidence-pack at the tag the list above names and the signature library as above:

```
python3 apc_verify.py tests/fixtures_mandate/payee_address_not_pay_to.json
```

`checks.MP4` is `failed:payee_address_not_the_authorization_to`; `tests/fixtures_mandate/MANIFEST.json` lists every
case with the outcomes it must give and its sha256, and `python3 -m unittest tests.test_fixtures_mandate` checks them
all.
MP6 and MP7 need a block time: `python3 tools/synth_mandate_block.py OUT_DIR` (needs `openssl` for a local
time-stamping authority) writes four bundles on a synthetic block, on no chain, with the TSA certificate, and prints
their outcomes; `after_mandate_expiry` gives MP6 `failed:paid_after_mandate_expiry`.

## 0.21.9, SPEC 32.18 (released 2026-12-08)

No verdict changes. `nucleo/` is omega-nucleo-comune 0.2.0 (it was 0.1.0): the two functions this tree calls,
`which_absolute` and `private_tmpdir`, are unchanged. A test that expected the real corpus absent now expects the
first precondition that is missing (corpus, pack, openssl), so it passes with the corpus present too.

## 0.21.8, SPEC 32.17 (released 2026-11-27)

Nothing secret given to the verifier, the register or the report tools comes out. `apc_registry.py record --tsa`
refuses a URL with user information (`user:password@`) before the network, and no refusal repeats the URL (its path and
query are recorded in the register with it: no credential there); a time-stamping authority that cannot be asked is
named by the kinds of the errors. The tools that read from an endpoint you name write its host, not its URL. A key id
of `--http-keys` or `--signer-trust`, or a member name that a reason or note repeats (SPEC 32.17 (c)), longer than 32
characters is not repeated (it could be a key put where a name goes); a did:jwk with any private member (RFC 7518, RFC
8037) is refused. `openssl` is never taken from the current folder (omega-nucleo-comune, `nucleo/`: 0.1.0 at this
release); every bounded read goes in pieces; an integer of more than 4300 digits is refused with one reason on every
Python.
`tests/test_secrets.py` searches a canary in every output.

## apc_verify 0.21.7, SPEC 32.16 (released 2026-11-24)

- X7 under the sources in force on 2026-11-23: the Web Bot Auth working-group draft
  (draft-ietf-webbotauth-httpsig-protocol-01, which replaced draft-meunier-...-02) is cited in place of -02; its
  vectors E.2.1, E.2.2 and E.2.3 verify (E.1, RSA, is `not_evaluated:algorithm_not_supported`).
- ML-DSA-44/65/87 (IANA registry of 2026-10-23, c2sp.org/httpsig-pq v1.0.1): `--http-keys` takes `ml-dsa-*` keys, and
  their signatures are verified with the `cryptography` package (without it: `not_evaluated:ml_dsa_needs_cryptography`).
- Components: the `key` parameter of a Dictionary field and `@query-param` are built; a derived name or a parameter
  outside the IANA registry, or one that does not apply, is `failed:component_not_valid` (it was not judged); an `alg`
  outside the registry (Visa TAP's `rsa-pss-sha256`) is `failed:algorithm_not_registered`, no alias.
- Each label reports its `tag` and the profile it names (`web-bot-auth`; Visa TAP's `agent-browser-auth`,
  `agent-payer-auth`) with what it lacks; reported only, never a result.
- Hostile input (SPEC 29, hunt of 2026-11-23): X7 joins and parses a field or a query once per check; the authority
  of `target_uri` is read by one grammar on every Python (SPEC 10: an IP literal without zone identifier, a port of
  digits); `apc_block.py` and `apc_batch.py` answer `refused` where they ended with a traceback.
- JSON nesting (SPEC 29.1, 33.11): every reader that relied on the parser's RecursionError (the six named in SPEC
  33.11) now counts the arrays and objects on the text before the parser and refuses past 64 (tools/bench_journal.py
  past 8) with one reason on every Python; the Python 3.14 of the CI does not raise that error at 100,000 levels. The
  register refuses to record an entry that would nest past 64 (SPEC 11.3).
- Line ends (SPEC 32.12): a library or pack file that is the tag's file with CRLF line ends (a checkout with
  `core.autocrlf=true`) is still refused, and the refusal now names that cause; `.gitattributes` keeps this
  repository's bytes as committed on every platform.
- Windows and macOS: where Windows lacks a POSIX facility the code uses its equivalent: the register's writer lock is
  msvcrt.locking (it took no lock there before, SPEC 11.3); tools/fuzz_bundles.py runs each case in a process inside
  a Job Object with the same memory and CPU limits (no fork or setrlimit; the tool did not import before, SPEC 29.5);
  tools/bench_journal.py does not open a directory to fsync it. macOS: the fuzz child's peak memory is read in bytes
  (it was read as KiB). The tests that close standard error use the `sh` on PATH (Git for Windows' on Windows); the
  case of a full standard error skips where there is no /dev/full (Windows, macOS), with that reason.

## apc_verify 0.21.6, SPEC 32.15 (released 2026-11-22, commit 111de70; never tagged)

- The RFC 9421 signatures of `exchange` (X7) and their window, SPEC 10.1: with `--http-keys`, a label whose `expires`
  is less than its `created` is `failed:expires_before_created` (it was `verified`); when the bundle proves the time
  of its block (B1 verified), the signatures follow the order of the exchange, request <= payment <= response: a
  request signed after that time, or a response signed before it or before the request, is `not_evaluated` with the
  reason (a `chain_verified` becomes `chain_incomplete`); the `expires` of a request is not compared with the block
  time (our reading, SPEC 10.1 b). No clock is read. `--http-clock-skew N` (0 to 300 seconds, default 0, with
  `--http-keys`) is the margin of these comparisons; every label reports `block_time_minus_created` and
  `expires_minus_block_time`.
- With `--http-keys`, X7 is in every report that carries checks: `not_evaluated:absent:no_exchange` for a bundle
  without `exchange`, and the keys document is checked for every bundle version; `--require-http-signature` (with
  `--http-keys`) turns a `chain_verified` whose X7 is not `verified`, or whose labels do not cover what profile
  `apc-http-coverage/1` names, into `chain_incomplete`, and lists what is missing (SPEC 10.1 d: a request covers
  `@authority` or `@target-uri` and `payment-signature` and carries `created` and `expires`; a response covers
  `@status` and `payment-response`).
- Verdicts: on the 1123 bundles of the regress list no verdict changes, with or without `--http-keys`; without it no
  check changes either, and with it the 1113 reports that are not refusals gain X7
  `not_evaluated:absent:no_exchange` (SPEC 10.1).
- The MCP server (`apc_mcp.py`) is dual-era: the current revision 2026-07-28 (`server/discover`, the version in each
  request's `_meta`, no `initialize`) and 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05 after `initialize`. A legacy
  request other than `ping` before `initialize` is now refused (-32600); from 2025-11-25 on, invalid tool arguments
  are a tool error (`isError`) instead of -32602; after an `initialize` at 2025-03-26 a JSON-RPC batch (a JSON array)
  is answered as that revision requires. A JSON line nested deeper than 64, or a message that is not a JSON-RPC 2.0
  Request object (`method` not a string, `params` not an array or object), is -32600 with id null, on every Python
  (SPEC section 8).

## The real corpus

The verifier was measured on real payments (SPEC 33). Their list is `corpus/MANIFEST.json`: chain, transaction, block
or ledger, consensus fingerprints and the sha256 of each bundle we built. The bundles (`bundles/`) and the raw RPC
replies they came from (`oracle/`) are NOT in this tree: no reply of a third-party service is redistributed. Whoever
wants the corpus rebuilds it from the chain through an endpoint of their choice, as `corpus/README.md` explains:

```
python3 tools/rebuild_corpus.py --rpc eip155:8453=https://YOUR-BASE-ENDPOINT --only real,real_v02,real_v03
```

You are responsible for the terms of service of the endpoint you name; a node of your own is the recommended one.
Three sets (52 bundles) are `local_only` and are not rebuilt (`corpus/README.md` says why). The tests that read
`bundles/` or `oracle/` skip when they are absent and name what they need; a module that skips whole also prints the
rebuild command, or says that the set is `local_only`. Two
reference-vector files (`tests/data/offer_receipt_ref_vectors.json`, `tests/data/drafts2_ref_vectors.json`, made by the
x402 reference implementation for the paid terms of two real payments) are kept with the corpus for the same reason
and are not in this tree; the tests that read them skip with the reason. The NMEA captures of gpsd that
`tests/test_registry.py` reads are fetched by `python3 tools/fetch_nmea_captures.py` (their headers name the people
who submitted them). The positive controls that extract an older version of the verifier from the git history skip
in this tree, whose history does not hold those versions.

## Addresses, privacy, removal

The bundles, the list and the specification name public on-chain facts: transaction identifiers, block hashes, the
contracts involved (token contracts, EntryPoint, Permit2, escrows, wallet implementations). In this tree the addresses
of third-party ACCOUNTS (payers, payees, the owner of a smart account) and the author's own keys of the test payment
of 2026-10-31 are not written out (the sending keys of facilitators stay as their operators publish them: the x402scan
list in `sources/`, `sources/labels_ours.json`, and one Stellar testnet signer of the x402.org facilitator in
`tests/test_xlm.py`): the text uses stable role labels (`payer-A`, `payee-B`,
`owner-D`, `feepayer-S4`...; the same label always stands for the same account) and the tests use addresses derived
from the author's deterministic test keys. The limit of this pseudonymisation is stated plainly: the transaction
identifiers stay in `corpus/MANIFEST.json` and in the text, and on a public chain a transaction identifier leads to the
accounts that took part in it. `corpus/MANIFEST.json` (format apc-corpus-0.3) names no account: payers and fee payers
are derived from the chain data the rebuild fetches, an MSCA owner is pinned by its keccak256 (SPEC 33.2); the
addresses of contracts stay. No person's name, e-mail or other enrichment is attached to any account address in the
author's files; the third-party lists in `sources/` name the operator (a service) of each facilitator key, as
published by them. The data are used only as a test oracle of a verifier. If you are the holder of an account named here, directly or through a transaction identifier, and want it
removed from the list and the tests, open an issue on this repository titled "removal request" (or write to the
author through the GitHub profile): the case will be taken out of the corpus list and of the tests, and the measures
that depended on it re-run and re-stated.

## Trademarks

x402, AP2, Coinbase, Base, Circle, USDC, EURC, MetaMask, ZeroDev, Uniswap, Permit2, Solana, Stellar, XRP Ledger, Hedera,
Google, OpenZeppelin, Routescan, Sourcify, x402scan and every other name in this tree belong to their respective
holders. They are used descriptively, to say which formats, contracts and services this verifier checks conformance
with; nothing here is affiliated with, endorsed by or approved by any of them.

## Licence

Copyright 2026 Roberto Locatelli. Licensed under the Apache License, Version 2.0 (`LICENSE`). `sources/` holds
unmodified copies of third-party files, each under its own licence (`NOTICE`, `LICENSES/`). The verifier is a tool of
verification; it is not a payment service and gives no warranty (Apache-2.0, sections 7 and 8).
