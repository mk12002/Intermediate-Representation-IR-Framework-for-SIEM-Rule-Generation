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

Test set, qwen2.5-coder:7b, all 152 rules, complete. The other three models are RUNNING.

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

Limits of the method: most rules that fail do so for other reasons (wrong field, invented
keywords). Pass is at most 11 of 152 for any method. Removing dead filters is necessary, not sufficient.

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
