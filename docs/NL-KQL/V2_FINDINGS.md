# V2 findings: valid but dead rules

Last updated: 2026-12-26. Numbers here come from saved result files. Anything unfinished is marked.

## Claim
LLM-written KQL can pass Microsoft's parser, use only real columns, and still
match nothing, because a filter does not fit the form the column's values take
(`Process == "net.exe"` where `Process` holds a full path). "Dead" is relative
to the documented form: sources that map a bare name (e.g. SentinelOne) differ.

## Evidence that does not rely on our checker
Events: 79 OTRF Security-Datasets recordings (MIT). Engine: KustoLoco 1.5.2 (MIT).
Microsoft's Kusto emulator is not used; its licence restricts publishing benchmarks.

- All 976 recorded process creations hold a full path in the created-process column
  (495 Sysmon, 481 Security 4688).
- `Process == "powershell.exe"` finds 0 events; `Process endswith "\\powershell.exe"` finds 12.
- Checker vs engine, 4,590 filters built from programs in the recordings
  (`checker_validation.json`): 1,690 DEAD, 0 returned an event; 339 VACUOUS, all
  returned every event; 20 disagreements, all missed detections for files named
  "SYSTEM" or "Registry".
- Limits: the 4,590 filters are templates over a few hundred file names, so they are
  not independent samples. The recordings are Sysmon and Security logs only. The
  Defender tables are our own mapping from Sysmon, so they are weaker evidence.
- The recordings also exposed a checker error, now fixed: Windows writes the kernel as
  plain `System`. The validation above was run after that fix.

## Repair without a language model (`src/liveness/repair.py`)
- Wrong form: rewrite and keep the value (`Process == "net.exe"` to `Process endswith "\\net.exe"`;
  a 40-character "SHA256" moves to the SHA1 column).
- Impossible value: ask the user. The filter is never deleted.
- Unattested: Defender `ActionType` values no public source lists. Clear misspellings are
  corrected (`ProcessCreate` to `ProcessCreated`), others only raise a warning, because the
  public list is incomplete (it lacks the real value `ConnectionRequest`).
- Use it: `python -m src.liveness rule.kql --request "..." --prove`

## Certification by execution (`src/liveness/witness.py`)
Build an event in documented form, run the rule, accept only if it fires.
- Unseen Sigma rules, first run, no tuning: 197 of 204 process rules (97%), 32 of 68 file rules (47%).
- 111 development rules: 76. The generator was improved on these, so do not quote this as held-out.
- No rule the checker calls dead ever fired.

## Test sets
- Development: `eval/v2_set.json`, 111 focus rules. Methods and scoring were tuned on it.
- Test: `eval/sigma_set.json`, 152 SigmaHQ rules (120 process, 32 file), drawn with a fixed seed
  after an eligibility check that uses only the reference rule. Selecting certified references
  favours rules our generator can handle. Sigma rules are public, so models may have seen them.
- Disclosure: the first 13 test rules of qwen were read on 2026-12-26 to check the scorer. That
  led to one scoring change, which helps a baseline: a rule may match the program in System32 or
  elsewhere. Report results with and without those 13.

## Protocol, fixed 2026-12-26 before the full test results
- Behaviour score (`eval/replay/intent.py`), judged by the engine and the reference rule, not by
  our checker: detects, robust, pass (detects and stays quiet on near misses).
- Main comparisons: `parser+fix` against `parser` and against `docs+parser`, on pass and robust.
- `ask` counts as no rule. Report every model, including those with no gain.

## Results so far
Development set, qwen2.5-coder:7b, all 111 rules:
- Dead among valid: 9/94 with parser repair, 8/93 with example values added, 9/94 after
  self-review, 0/93 with checker feedback.
- That last number overstates the benefit. In 3 of 8 repaired first drafts the model had deleted
  the value. This is why the deterministic repair replaced it as the main method.
- Behaviour, 76 rules with reference events: pass 27 for `parser`, 29 for `parser+fix`, 29 for
  `docs+parser`. A small gain with no losses, not significant (p = 0.5).

Test set, qwen2.5-coder:7b, all 152 rules, complete. (llama3.1:8b and phi4-mini are below, superseded, then gemma3:4b.)

| Method | Valid | Dead among valid | Detects | Robust | Pass |
|---|---|---|---|---|---|
| `direct` | 99/152 | 43/99 (43%) | 6 | 6 | 3 |
| `direct+docs` | 79/152 | 4/79 (5%) | 7 | 5 | 5 |
| `parser` | 122/152 | 55/122 (45%) | 6 | 6 | 3 |
| `docs+parser` | 109/152 | 8/109 (7%) | 9 | 6 | 7 |
| `parser+review` | 122/152 | 56/122 (46%) | 5 | 5 | 3 |
| `parser+live` | 125/152 | 0/125 | 15 | 15 | 11 |
| `parser+fix` | 118/152 (4 more asked) | 0 by design | 14 | 14 | 10 |

Protocol comparisons for `parser+fix` (exact McNemar, not corrected for multiple tests):

| Against | Metric | All 152 | Without the 13 rules that were read |
|---|---|---|---|
| `parser` | pass | 10 to 3, p = 0.016 | 8 to 3, p = 0.063 |
| `parser` | robust | 14 to 6, p = 0.008 | 12 to 6, p = 0.031 |
| `docs+parser` | pass | 10 to 7, p = 0.55 | 8 to 5, p = 0.51 |
| `docs+parser` | robust | 14 to 6, p = 0.039 | 12 to 6, p = 0.11 |

- `parser+fix` never lost a rule that `parser` had.
- The advantage over `docs+parser` is not established.
- Reviewing its own filters did not reduce the number of dead rules.
- Example values make the model hard-code one exact path, which passes the checker but misses the
  program in any other folder.
- `parser+live`, which feeds checker errors back to the model, does as well as `parser+fix` (pass 11 to 10)
  but needs more model calls. It deleted the value in 7 of 56 repaired first drafts.

**Known flaw in the validity check, found 2026-12-26 on the test set.** Microsoft's parser reports no
error for a script that only defines a variable (`let X = ...` and nothing after it), so our harness
called it valid. Such a script returns nothing. Affected `parser` rules: 30 of 30 for
phi4-mini, 18 of 100 for llama3.1:8b, 0 of 122 for qwen, 0 of the 263 human references.
The models were never told about this error, so the first llama and phi results below are superseded by the final table. The
harness now rejects these scripts and tells the model why (`src/liveness/run.py`). All four models are
rerun with this check into `eval/results/sigma_strict/`; `eval/results/sigma/` keeps the first version. This changes the protocol after results were seen, so both versions must be reported.

Test set, llama3.1:8b, all 152 rules, first version (counts before the correction):

| Method | Valid | Dead among valid | Detects | Robust | Pass |
|---|---|---|---|---|---|
| `direct` | 80/152 | 22/80 (28%) | 0 | 0 | 0 |
| `direct+docs` | 17/152 | 2/17 (12%) | 0 | 0 | 0 |
| `parser` | 100/152 | 25/100 (25%) | 0 | 0 | 0 |
| `docs+parser` | 44/152 | 3/44 (7%) | 0 | 0 | 0 |
| `parser+review` | 95/152 | 27/95 (28%) | 0 | 0 | 0 |
| `parser+live` | 101/152 | 1/101 (1%) | 2 | 2 | 1 |
| `parser+fix` | 97/152 (3 more asked) | 0 by design | 1 | 1 | 1 |

- The dead-rule problem appears in a second model, at a lower rate. The repair shows NO measurable
  behaviour gain here (pass 1 to 0, p = 1), so the qwen gain has not been replicated.
- Why almost nothing passes (counted after seeing the scores, so descriptive only): 77 of the 100 valid
  `parser` rules filter on `Type`, `EventSeverity` or `EventMessage`, against 32 of 122 for qwen and
  0 of 152 reference rules. Typical: `Type == "Process"`, `EventSeverity == "High"`. The checker does
  not flag these, so its dead count is a lower bound. Our events leave these columns unset, so
  the score cannot credit such a filter even if some real source would satisfy it.
- Counting rules where only one side of an `or` (or one exclusion) is dead as well, the `parser` totals are
  57/122 for qwen and 50/100 for llama.

- Without the variable-only scripts, `parser` has 82 valid rules, 25 of them dead (30%).

Test set, phi4-mini, all 152 rules, first version: `parser` 30/152 counted valid, but all 30 are
variable-only scripts, so none can run. No method detects anything. This model says nothing about dead
rules or the repair.

Test set, gemma3:4b, all 152 rules, first version of the check (no valid rule is a variable-only script):

| Method | Valid | Dead among valid | Detects | Robust | Pass |
|---|---|---|---|---|---|
| `direct` | 96/152 | 36/96 (38%) | 0 | 0 | 0 |
| `direct+docs` | 76/152 | 30/76 (39%) | 0 | 0 | 0 |
| `parser` | 115/152 | 42/115 (37%) | 0 | 0 | 0 |
| `docs+parser` | 100/152 | 41/100 (41%) | 0 | 0 | 0 |
| `parser+review` | 109/152 | 37/109 (34%) | 0 | 0 | 0 |
| `parser+live` | 109/152 | 1/109 (1%) | 0 | 0 | 0 |
| `parser+fix` | 113/152 (2 more asked) | 0 by design | 0 | 0 | 0 |

- Example values did not lower the dead rate here, unlike for qwen (45% to 7%) and llama (25% to 7%).
- The repair shows no behaviour gain. 105 of the 115 valid `parser` rules filter on `Type`,
  `EventSeverity` or `EventMessage` (counted after seeing the scores).
- `parser+live` deleted the value in 7 of 34 repaired first drafts.

### Final results, corrected validity check (`eval/results/sigma_strict/`)
The tables above are the first version, kept for disclosure. Quote these. Counts are out of 152.

| Model | Method | Valid | Dead among valid | Detects | Robust | Pass |
|---|---|---|---|---|---|---|
| qwen2.5-coder:7b | `direct` | 99 | 43/99 (43%) | 6 | 6 | 3 |
| qwen2.5-coder:7b | `direct+docs` | 79 | 4/79 (5%) | 7 | 5 | 5 |
| qwen2.5-coder:7b | `parser` | 122 | 55/122 (45%) | 6 | 6 | 3 |
| qwen2.5-coder:7b | `docs+parser` | 109 | 8/109 (7%) | 9 | 6 | 7 |
| qwen2.5-coder:7b | `parser+review` | 122 | 56/122 (46%) | 5 | 5 | 3 |
| qwen2.5-coder:7b | `parser+live` | 125 | 0/125 (0%) | 15 | 15 | 11 |
| qwen2.5-coder:7b | `parser+fix` | 118 | 0 by design | 14 | 14 | 10 |
| llama3.1:8b | `direct` | 67 | 22/67 (33%) | 0 | 0 | 0 |
| llama3.1:8b | `direct+docs` | 10 | 2/10 (20%) | 0 | 0 | 0 |
| llama3.1:8b | `parser` | 94 | 27/94 (29%) | 3 | 3 | 0 |
| llama3.1:8b | `docs+parser` | 39 | 5/39 (13%) | 3 | 3 | 0 |
| llama3.1:8b | `parser+review` | 92 | 29/92 (32%) | 3 | 3 | 0 |
| llama3.1:8b | `parser+live` | 92 | 2/92 (2%) | 5 | 5 | 1 |
| llama3.1:8b | `parser+fix` | 91 | 0 by design | 4 | 4 | 1 |
| phi4-mini | `direct` | 0 | - | 0 | 0 | 0 |
| phi4-mini | `direct+docs` | 0 | - | 0 | 0 | 0 |
| phi4-mini | `parser` | 3 | 0/3 (0%) | 0 | 0 | 0 |
| phi4-mini | `docs+parser` | 2 | 0/2 (0%) | 0 | 0 | 0 |
| phi4-mini | `parser+review` | 3 | 0/3 (0%) | 0 | 0 | 0 |
| phi4-mini | `parser+live` | 3 | 0/3 (0%) | 0 | 0 | 0 |
| phi4-mini | `parser+fix` | 3 | 0 by design | 0 | 0 | 0 |
| gemma3:4b | `direct` | 96 | 36/96 (38%) | 0 | 0 | 0 |
| gemma3:4b | `direct+docs` | 76 | 30/76 (39%) | 0 | 0 | 0 |
| gemma3:4b | `parser` | 115 | 42/115 (37%) | 0 | 0 | 0 |
| gemma3:4b | `docs+parser` | 100 | 41/100 (41%) | 0 | 0 | 0 |
| gemma3:4b | `parser+review` | 109 | 37/109 (34%) | 0 | 0 | 0 |
| gemma3:4b | `parser+live` | 109 | 1/109 (1%) | 0 | 0 | 0 |
| gemma3:4b | `parser+fix` | 113 | 0 by design | 0 | 0 | 0 |

- qwen2.5-coder:7b: 0 of 152 rules changed in the rerun. `parser+fix` pass vs `parser`: +7/-0, p = 0.016; robust vs `parser`: +8/-0, p = 0.0078; pass vs `docs+parser`: +7/-4, p = 0.55; robust vs `docs+parser`: +10/-2, p = 0.039.
- llama3.1:8b: 76 of 152 rules changed in the rerun. `parser+fix` pass vs `parser`: +1/-0, p = 1; robust vs `parser`: +1/-0, p = 1; pass vs `docs+parser`: +1/-0, p = 1; robust vs `docs+parser`: +4/-3, p = 1.
- phi4-mini: 74 of 152 rules changed in the rerun. `parser+fix` pass vs `parser`: +0/-0, p = 1; robust vs `parser`: +0/-0, p = 1; pass vs `docs+parser`: +0/-0, p = 1; robust vs `docs+parser`: +0/-0, p = 1.
- gemma3:4b: 0 of 152 rules changed in the rerun. `parser+fix` pass vs `parser`: +0/-0, p = 1; robust vs `parser`: +0/-0, p = 1; pass vs `docs+parser`: +0/-0, p = 1; robust vs `docs+parser`: +0/-0, p = 1.

- Main result: 29% to 45% of valid `parser` rules are dead in the three models that write runnable
  rules. phi4-mini writes almost none (3 of 152), so it gives no evidence either way.
- The behaviour gain of the repair is established only for qwen, the one model that writes nearly
  correct rules. p-values are not corrected for multiple tests.

Limits of the method: most rules that fail do so for other reasons (wrong field, invented
keywords). Pass is at most 11 of 152 for any method. Removing dead filters is necessary, not sufficient.

## Added after the main experiment (2026-12-26)
Post hoc: designed after seeing test outputs. It changes no frozen result. `python -m eval.metadata_filters`.

| Model (`parser`) | Valid | Wrong value form | Impossible metadata | Either |
|---|---|---|---|---|
| qwen2.5-coder:7b | 122 | 47 (39%) | 0 | 47 (39%) |
| gemma3:4b | 115 | 40 (35%) | 74 (64%) | 88 (77%) |
| llama3.1:8b | 94 | 26 (28%) | 38 (40%) | 53 (56%) |
| phi4-mini | 3 | 0 | 2 | 2 |

- **Quote "wrong value form", not the frozen dead count.** The frozen count also treats `EventSubType` values
  outside the documented list as dead (8 qwen, 2 gemma, 1 llama rules), but the docs introduce that list
  with "include", so it is not closed.
- "Impossible metadata" (`src/liveness/metadata.py`): `Type` that is not a table name, or an `EventSeverity`
  outside the four documented values. Microsoft's parsers map "Critical" to "High". `EventType` is only a
  warning, because one parser writes an undocumented value.
- Control: neither check flags any of the 926 valid human Sigma rules (934 converted). The metadata check flags
  none of the 452 development references.
- The failure depends on the schema: qwen has 45 of 97 dead process rules on the test set, but 9 of 94 on
  the development set, which is mostly Defender tables whose file-name columns hold bare names. The
  test rates are not estimates for all rules.
- Holm correction, qwen, four primary comparisons: pass vs `parser` 0.047, robust vs `parser` 0.031, pass
  vs `docs+parser` 0.55, robust vs `docs+parser` 0.077. Nothing survives correction over all 16.

## Paper
Draft: `paper/paper.tex` and `paper/paper.pdf`. Tables: `python -m paper.make_tables`.

## Public rules
Of 1,028 valid rules from Microsoft's repository, three contain a dead filter. All three were
still there on 2026-12-26:
- `RobbinhoodDriver.yaml`: 64-character hashes compared with the SHA1 column.
- `PossibleCommandInjectionagainstAzureIR.yaml`: `ActingProcessName == "cmd.exe"`. Line 54 also has
  `NewProcessName =~ "cmd.exe"` on a computed column, found by reading, missed by the checker.
- `SdeletedeployedviaGPOandrunrecursively(ASIMVersion).yaml`: one dead side of an `or`.

## Still needed before submission
- A frontier model (API key) and two KQL-literate raters.
- A second rule language, and a wider related-work search.

## Reproduce
Needs Node.js, the .NET 10 SDK, Ollama, and `pip install -r requirements.txt`. Sources and versions:
`data/raw/SOURCE_ATTRIBUTION.md`. The two test sets are committed, so the Sigma steps are optional.

    npm ci --prefix tools/kqlcheck
    # recordings: the zips under datasets/atomic/windows/*/host/ in OTRF/Security-Datasets
    python eval/replay/build_events.py <OTRF zips> .local/replay
    dotnet build tools/kqlrun -c Release -o .local/kqlrun
    # optional, in an environment with pysigma and pysigma-backend-kusto:
    #   python eval/sigma_convert.py <SigmaHQ rules> <out.jsonl>
    #   python -m eval.make_sigma_set <out.jsonl>
    python -m eval.replay.validate_checker
    python -m eval.replay.certify gold
    python -m eval.run_v2 --model <ollama model> --set eval/sigma_set.json
    python -m eval.analyze_v2
    python -m eval.replay.intent eval/results/sigma/<model>.jsonl eval/sigma_set.json
