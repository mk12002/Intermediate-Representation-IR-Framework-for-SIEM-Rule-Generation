# V2 findings: valid but dead rules

Numbers here come from saved result files. Anything unfinished is marked.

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

Test set: RUNNING. In the first 10 rules all 10 parser-repaired rules were valid and dead.
Example values led the model to hard-code one exact path, so no such rule was robust.
Too few rules for any claim.

Limits of the method: most rules that fail do so for other reasons (wrong field, invented
keywords). Removing dead filters is necessary, not sufficient.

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
    python eval/replay/build_events.py <OTRF zips> .local/replay
    dotnet build tools/kqlrun -c Release -o .local/kqlrun
    python -m eval.replay.validate_checker
    python -m eval.replay.certify gold
    python -m eval.run_v2 --model <ollama model> --set eval/sigma_set.json
    python -m eval.analyze_v2
    python -m eval.replay.intent eval/results/sigma/<model>.jsonl eval/sigma_set.json
