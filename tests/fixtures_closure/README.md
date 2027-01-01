# An investigation closed while a source stayed unreachable: three invented cases, and an incomplete copy

Everything here is invented: the organisations, the roles, the acts, the payment and its mandate. The keys are test keys of public seeds, of no value. No register was looked for and none failed to answer.
The cases are those asked for in FG-TIDA/use-cases 92 (veritaschain, 2026-12-31; the third also by VoiceScapee, 2027-01-01): the source not reached, who closes and the reasons of the closure stay the same, and only the authority to accept what stays unknown differs.
The mandates and the clause of case C are invented too. The answers are not: they are what the programs print.

| file | what it is | signed by |
|---|---|---|
| `decision.jsonl` | one record of `apc_guard.py`: "pay", with two entries of `evidence`, one `verified` and one `source_not_reached` | `guard_key.txt` |
| `closure.jsonl` | the closure, in every case | `closer_key.txt` |
| `act_a.jsonl` | case A: an act that lets who closed accept `source_not_reached` | `board_key.txt` |
| `act_b.jsonl` | case B: an act for the same role that does not name `source_not_reached` | `board_key.txt` |
| `act_c.jsonl` | case C: the act of case B, but for its name, its mandate and one clause, which lets that role close the investigation and excludes that it accepts `source_not_reached` | `board_key.txt` |
| `act_b2.jsonl` | case B2: the act of case B, but for its `mandate`: the copy that was read lacks the page with section 4 | `board_key.txt` |
| `mandate_a.txt`, `mandate_b.txt`, `mandate_b2.txt`, `mandate_c.txt` | the text that each act rests on, the bytes whose SHA-256 the act gives | nobody |
| `expected_a.json`, `expected_b.json`, `expected_b2.json`, `expected_c.json` | the answer of both programs in each case, one member on a line, to read without running anything | nobody |

The five things that FG-TIDA/use-cases 92 (gouda11-11, 2026-12-31) asks to keep apart, and where each stands in the answer:

| | member of the answer | case A | case B | case C |
|---|---|---|---|---|
| the gap | `evidence_gap`, read from the guard's record alone | `open`, `source_not_reached` | the same | the same |
| who must reconcile it | `closure.reconciled.responsible`; who did, `closure.reconciled.by` | "payment reconciliation"; "register administration" | the same | the same |
| the authority to accept | `closure_authority`, from an act signed with another key | `covered`, by "Delegation 7 (invented)" | `not_established`: the act says nothing of `source_not_reached` | `excluded`, by "Delegation 9 (invented)", with the clause |
| the decision to close | `closure.state` and `closure.closed` (who, when, for what reason); the technical result is `verdict` | `closed`; `allowed` | the same | the same |
| what stays uncertain | `closure.residual`: `uncertain`, `considered`, `decision`, `basis` | `accepted`, with its reason and two documents | the same | the same |

Why B is not established, for another reviewer to check (asked for by veritaschain, 2027-01-01 02:58 UTC). `closure_authority.acts` names the mandate, its version, the SHA-256 of the copy and the sections that were read:

| | B | B2 |
|---|---|---|
| document and version | "Delegation 8 (invented)", "2.1 of 2026-12-30" | the same |
| read | `all`, sections 1 to 4 | `part`, sections 1 to 3 |
| what it says of `source_not_reached` | nothing: the mandate is silent | not known: section 4 was not read, and in C it is section 4 that excludes |
| `reason` | `no_act_covers_it` | `a_mandate_was_not_read_whole`, and `not_read_whole` names the act |

`sha256sum mandate_b.txt` gives the SHA-256 in `act_b.jsonl`; then read the four sections. The programs do not read the mandates: that the act reports them well is the word of who signed it.

The clause of case C, as `closure_authority.excluded_by` gives it:

> The head of payment risk may close the investigation of a payment decision. Accepting a risk that stays unknown because a source could not be reached is excluded from this delegation.

The words of the programs are not those of the assessment terms that the thread uses (gouda11-11, ORGANIZATIONAL-RECONCILIATION-ASSESSMENT.md, section 3), and one is easy to mistake. By the reading of veritaschain and VoiceScapee:

| case | here | there |
|---|---|---|
| A | `covered` | Established |
| B | `not_established` | Indeterminate |
| C | `excluded` | Not established |

So `not_established` here is not their "Not established". B2 is ours, not one of the cases they named; `not_established` there has the same sense. The programs do not print their words: who assesses gives them. `conflicting`, which is in none of the three cases, is nearest to their Indeterminate, whose definition names conflicting evidence.

The programs say no more than this. Whether the organisation did well to close, in A, in B or in C, is for who reads the cases: nothing here answers it.

From this folder, with the two dependencies in place (README of the repository, "Running it"); for case B put `act_b.jsonl` in the place of `act_a.jsonl`, for case B2 `act_b2.jsonl`, for case C `act_c.jsonl`:

```
python3 ../../apc_decisions.py $(cat guard_key.txt) decision.jsonl --closure closure.jsonl --closure-key $(cat closer_key.txt) --closure-acts act_a.jsonl --closure-acts-key $(cat board_key.txt)
node ../../js/apc_read.mjs decisions $(cat guard_key.txt) decision.jsonl --closure closure.jsonl --closure-key $(cat closer_key.txt) --closure-acts act_a.jsonl --closure-acts-key $(cat board_key.txt)
```

Both programs print the same line and end with exit 0 in every case: the closure decides nothing of the payment. The answers differ in `closure_authority` alone: `covered` in A; `not_established`, `no_act_covers_it`,
`does_not_cover`: `the_outcome:source_not_reached` in B; `excluded` in C, with the clause in `excluded_by`. `evidence_gap` is `open` in all, with the entry as the guard wrote it. Without `--closure-acts` the finding is `not_established`, `no_act_given`.
SPEC 32.63 says what each member means and what it does not show.
