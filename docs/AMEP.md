# agent-payment-chain and AMEP

This page maps the answers of agent-payment-chain to those of AMEP (Agent Mandate Evidence Protocol,
https://github.com/stafordtituss/amep) on AP2 payments. It describes two projects, so it names the version of each, and
it changes when either of them does. It maps reasons, not only verdicts: the same verdict in one tool can be three
different answers in the other.

## Versions

- **agent-payment-chain 0.27.0** (this repository at `a3d105e`).
- **AMEP** at `stafordtituss/amep` `main`, commit `ad6a9218824710c99c64ffd21ec110b7964fd3a2` (`ad6a921`), conformance
  suite **v0.3.61** (unreleased at that commit, per its CHANGELOG). The AP2 reading is the `ap2` profile,
  `packages/conformance/src/profiles/ap2.mjs`, with `amepOf` in `interop/ap2/compare.mjs`, which builds the AMEP packet.
- **stafordtituss/amep#297** at `b124f5504affac3f0d9938152073ae47634678dc`, open and not merged (built on `6397a06`). It
  is named only for a budget in an asset such as USDC, which `ad6a921` does not map (below). It may still change before
  it is merged.

## What each tool answers

agent-payment-chain gives a verdict with an exit code and the reasons of its checks (`chain_verified` 0, `chain_failed`
1, `chain_incomplete` 2; `mandate_respected` 0, `mandate_exceeded` 1, `not_established` 2; `refused` and `unsupported`
3). Its reports have no blame field.

AMEP gives, for each payment, an outcome (`preserved`, `violated` or `unresolved`), the invariant that decided it, blame
where it is `violated`, and for `unresolved` the record that is missing (`need`). AP2 bundles are read after the
payment: the open mandate becomes an AMEP mandate, each closed mandate an invocation, a `Success` receipt an executed
effect, and an `Error` receipt a `not_executed` call statement (`interop/ap2/README.md`, lines 13 to 20). **Blame in the
tables below comes from AMEP only.**

## The mapping, by reason

| agent-payment-chain 0.27.0 | Exit | AMEP at `ad6a921` | Where AMEP says so |
|---|---|---|---|
| `chain_verified`, the bundle has a mandate | 0 | `preserved`, when the open mandate passes AP2's checks, including its signature under the user key the verifier trusts, and maps. An open mandate that fails any of them, or that the profile can't map, is left out of the packet, so the payment is `unresolved` (I7), need `root_mandate`. agent-payment-chain also notes here that who signed is not established, because the keys are the bundle's own. | `interop/ap2/compare.mjs` lines 394 to 397; `scale-mandate-asset-no-decimals` in `verdicts-amount.json` |
| `chain_verified`, the bundle has no mandate | 0 | No counterpart. The payment is what was signed, and nothing is said about authority. An AP2 bundle in AMEP always has an open mandate; where it is left out, the answer is `unresolved`, need `root_mandate`, never `preserved`. | as above |
| `chain_failed`, `paid_after_mandate_expiry` | 1 | `violated` | no AMEP case yet |
| `chain_failed`, the amount changed in the closed mandate | 1 | `unresolved` (I7), need `signature`, cause `missing`; the failed AP2 checks are listed | `s8-altered-amount`, `verdicts.json` line 327 |
| `chain_failed`, a transaction that reverted, so nothing moved | 1 | Depends on the receipt. A signed `Error` receipt is `preserved` (the processor signed that nothing executed). A `Success` that cites a settlement with no outflow from the payer it binds is `unresolved` (I7), need `value`, `amount_gap` `payer_binding`. | `s4-declined`, `verdicts.json` line 237; `profiles/ap2.mjs` line 347 |
| `mandate_exceeded` | 1 | For the mandate as a whole, `violated`; per payment, not every payment is. Payments are taken in the order of their signed times: in `s6` the first is `preserved` and the one that crosses the budget `violated` (I2), blame agent. Two payments signed in the same second that pass the budget only together are both `unresolved` (I2), need `ordering`. | `s6-budget`, `verdicts.json` line 278; `sdk-budget`, line 105; `interop/ap2/README.md` line 22 |
| `mandate_expired` (the guard says no before anything is paid) | | Not a verdict on a payment, so no AMEP counterpart: AMEP judges a payment afterwards. | |
| `chain_incomplete`, a missing record | 2 | `unresolved` (I7), with the missing record as `need` (for example `receipt`) | `s5-lost-receipt`, `verdicts.json` line 255 |
| `chain_incomplete`, the `cryptography` package is missing | 2 | No counterpart: a property of the reader's installation, not of the bundle. | |
| `chain_incomplete`, one payment with nothing wrong under a mandate with a budget (alone it can't show what was spent before; the total is the answer of `spend`) | 2 | `preserved`. AMEP starts the budget at zero on the importer's assertion that the bundle holds every payment under the open mandate; without that assertion it answers `unresolved` (spec 7.6, rule 5). | `s1-within`, `verdicts.json` line 183; `interop/ap2/README.md` line 90 |
| `mandate_respected` | 0 | About all the payments of a mandate, and rests on what the nodes asked have answered. AMEP's nearest is every payment of the mandate `preserved`. | |
| `not_established`, the budget's unit decides and the reader gave no `--budget-unit` (AP2#340) | 2 | At `ad6a921`: an ISO 4217 budget is read as major units, as AP2's SDK defines `Budget.max`; a budget in an asset such as USDC is not mapped, and then the whole open mandate is left out (need `root_mandate`). In #297 at `b124f55`: an asset budget with no stated unit is read both ways; a payment the two readings judge differently is `unresolved` (I7), need `budget_unit`. | `interop/ap2/README.md` lines 87 and 182; `profiles/ap2.mjs` lines 779 to 784; #297 `interop/ap2/README.md` line 359 |
| `over_the_reader_s_cap` | 1 | Not `violated`: the limit is the reader's, not the mandate's. No AMEP counterpart. | |
| `refused`, `unsupported` | 3 | Judge nothing. | |

## Cases

The bundles are AMEP's own AP2 fixtures, not bundles in agent-payment-chain's format. Each is one member of a fixture
file, `bundles["<id>"]`, in AMEP's AP2 bundle shape (`chains`, `receipts`, and `settlements` where there are any), with
the verifier's keys in the file's top-level `trust`. Each file is pinned by its SHA-256 at the commit named, which is the
hash AMEP's verdicts file records for it.

AMEP's answers are copied from AMEP's committed verdicts files. agent-payment-chain was not run for this page: its
expected answer below is what #3 says to expect, and the column for the actual run is empty. The same rows, with each
payment's full AMEP result, are in [amep-cases.json](amep-cases.json).

Fixture files:

| File | Commit | SHA-256 |
|---|---|---|
| [`bundles.json`](https://raw.githubusercontent.com/stafordtituss/amep/ad6a9218824710c99c64ffd21ec110b7964fd3a2/packages/conformance/test/fixtures/ap2/bundles.json) | `ad6a921` | `bd530228cb9880d33f49016ab85f426a6c0e9668f3b6e47734b4aa779a71c4fc` |
| [`sdk-bundles.json`](https://raw.githubusercontent.com/stafordtituss/amep/ad6a9218824710c99c64ffd21ec110b7964fd3a2/packages/conformance/test/fixtures/ap2/sdk-bundles.json) | `ad6a921` | `7e1dd6d97003d11f61ee2b60625bc1fff282d9a5f1eaa7426b276bbd3140b61f` |
| [`amount-bundles.json`](https://raw.githubusercontent.com/stafordtituss/amep/ad6a9218824710c99c64ffd21ec110b7964fd3a2/packages/conformance/test/fixtures/ap2/amount-bundles.json) | `ad6a921` | `98c693748a758a2352bbc9a6aba646c76943f82413b0cd08810ec4fb1287c668` |
| [`completeness-bundles.json`](https://raw.githubusercontent.com/stafordtituss/amep/b124f5504affac3f0d9938152073ae47634678dc/packages/conformance/test/fixtures/ap2/completeness-bundles.json) | `b124f55` (#297) | `a7e6eb0f6d8dfe001569d57feee7e2dccb0badaeeecea30ed81458320f7d95c0` |

| Case | File | AMEP, per payment | agent-payment-chain 0.27.0, expected from #3 | agent-payment-chain 0.27.0, actual |
|---|---|---|---|---|
| `s1-within`: one clean payment, mandate with a budget | `bundles.json` | `preserved` | `chain_incomplete`: alone it can't show prior spend | |
| `sdk-within`: the same, made with AP2's SDK | `sdk-bundles.json` | `preserved` | `chain_incomplete`, as `s1-within` | |
| `s4-declined`: signed `Error` receipt | `bundles.json` | `preserved` | `chain_failed`, as #3 pairs a reverted transaction with `s4`; but `s4` carries no chain transaction, only the signed `Error`, so the run may say otherwise | |
| `s5-lost-receipt`: the receipt never arrives | `bundles.json` | `unresolved` (I7), need `receipt` | `chain_incomplete` (not stated case by case in #3) | |
| `s6-budget`: two payments at different times, over the budget together | `bundles.json` | 1: `preserved`; 2: `violated` (I2), blame agent | `mandate_exceeded`, for the mandate | |
| `s8-altered-amount`: closed mandate's amount changed after signing | `bundles.json` | `unresolved` (I7), need `signature`, cause `missing`; AP2 checks failed: every referenced disclosure present, vct `mandate.payment.1` | `chain_failed` | |
| `sdk-budget`: two payments signed in the same second, over the budget only together | `sdk-bundles.json` | 1: `unresolved` (I2), need `ordering`; 2: `unresolved` (I2), need `ordering` | `mandate_exceeded`, in either reading of the unit | |
| `chain-payer-unbound`: `Success` citing a real settlement, but binding no payer | `amount-bundles.json` | `unresolved` (I7), need `value` (`amount_gap` `payer_binding`) | not stated in #3 | |
| `scale-mandate-asset-no-decimals`: USDC mandate without decimals, left out by AMEP | `amount-bundles.json` | `unresolved` (I7), need `root_mandate` | not stated in #3 (for agent-payment-chain the bundle still has a mandate) | |
| `cs-unit-readings-disagree`: USDC budget 20, no unit, 0.09 + 0.08 + 0.08 | `completeness-bundles.json` (#297) | 1: `preserved`; 2: `preserved`; 3: `unresolved` (I7), need `budget_unit` | `not_established` without `--budget-unit` | |

`chain-payer-unbound` is the nearest pinned case to a `Success` citing a settlement with no outflow from the payer, not
the same case: its receipt binds no payer at all, and the transaction it cites did move 1.00 USDC.

## Reasons with no AMEP case yet

None of AMEP's pinned AP2 fixtures has:

- a payment after the open mandate's `exp` (`paid_after_mandate_expiry`);
- a bundle with no mandate, or an open mandate that fails its signature under the trusted user key;
- a reverted transaction, or a `Success` citing a settlement where the bound payer has no outflow;
- a `mandate_expired` refusal, `over_the_reader_s_cap`, `refused` or `unsupported` (these are not verdicts on a payment,
  or are the reader's own, so AMEP has nothing to compare them with);
- `chain_incomplete` for a missing `cryptography` package (a property of the installation).

A budget in an asset has cases only in #297, which is not merged.
