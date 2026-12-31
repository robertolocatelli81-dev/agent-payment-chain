# An investigation closed while a source stayed unreachable: two invented cases

Everything here is invented: the organisations, the roles, the acts, the payment and its mandate. The keys are test keys of public seeds, of no value. No register was looked for and none failed to answer.
The two cases are those asked for in FG-TIDA/use-cases 92 (veritaschain, 2026-12-31): the source not reached and the reasons of the closure stay the same, and only the authority to accept what stays unknown differs.

| file | what it is | signed by |
|---|---|---|
| `decision.jsonl` | one record of `apc_guard.py`: "pay", with two entries of `evidence`, one `verified` and one `source_not_reached` | `guard_key.txt` |
| `closure.jsonl` | the closure, in both cases | `closer_key.txt` |
| `act_a.jsonl` | case A: an act that lets who closed accept `source_not_reached` | `board_key.txt` |
| `act_b.jsonl` | case B: an act for the same role that does not name `source_not_reached` | `board_key.txt` |
| `expected_a.json`, `expected_b.json` | the answer of both programs in each case, one member on a line, to read without running anything | nobody |

The five things that FG-TIDA/use-cases 92 (gouda11-11, 2026-12-31) asks to keep apart, and where each stands in the answer:

| | member of the answer | case A | case B |
|---|---|---|---|
| the gap | `evidence_gap`, read from the guard's record alone | `open`, `source_not_reached` | the same |
| who must reconcile it | `closure.reconciled.responsible`; who did, `closure.reconciled.by` | "payment reconciliation"; "register administration" | the same |
| the authority to accept | `closure_authority`, from an act signed with another key | `covered`, by "Delegation 7 (invented)" | `not_established`: the act does not cover `source_not_reached` |
| the decision to close | `closure.state` and `closure.closed` (who, when, for what reason); the technical result is `verdict` | `closed`; `allowed` | the same |
| what stays uncertain | `closure.residual`: `uncertain`, `considered`, `decision`, `basis` | `accepted`, with its reason and two documents | the same |

The programs say no more than this. Whether the organisation did well to close, in A or in B, is for who reads the two cases: nothing here answers it.

From this folder, with the two dependencies in place (README of the repository, "Running it"); for case B put `act_b.jsonl` in the place of `act_a.jsonl`:

```
python3 ../../apc_decisions.py $(cat guard_key.txt) decision.jsonl --closure closure.jsonl --closure-key $(cat closer_key.txt) --closure-acts act_a.jsonl --closure-acts-key $(cat board_key.txt)
node ../../js/apc_read.mjs decisions $(cat guard_key.txt) decision.jsonl --closure closure.jsonl --closure-key $(cat closer_key.txt) --closure-acts act_a.jsonl --closure-acts-key $(cat board_key.txt)
```

Both programs print the same line and end with exit 0 in both cases: the closure decides nothing of the payment. The two answers differ in `closure_authority` alone: `covered` in A; `not_established`, `no_act_covers_it`,
`does_not_cover`: `the_outcome:source_not_reached` in B. `evidence_gap` is `open` in both, with the entry as the guard wrote it. Without `--closure-acts` the finding is `not_established`, `no_act_given`.
SPEC 32.63 says what each member means and what it does not show.
