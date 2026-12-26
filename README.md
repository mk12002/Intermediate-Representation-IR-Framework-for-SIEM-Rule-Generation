# Valid but Dead: Finding and Repairing LLM-Written KQL Rules That Can Never Match

An LLM can write a Microsoft Sentinel rule that passes Microsoft's own parser, uses only real
columns, and still never fires. `Process == "net.exe"` is an example: `Process` holds a full
path, so the comparison is never true for data in the documented form. This project measures how
often that happens, repairs it, and proves the result by running the rule on events.

> Independent personal research project. Not affiliated with any employer.

**Current work (v2, December 2026):** the valid-but-dead study. Numbers, protocol and limits are in
[`docs/NL-KQL/V2_FINDINGS.md`](docs/NL-KQL/V2_FINDINGS.md). The four-model experiment is complete.

**Earlier work (v1, June to July 2026):** a natural-language-to-KQL pipeline built on a typed
intermediate representation (IR). Its code is unchanged since July and is described [below](#v1-the-ir-pipeline). A later
audit found that its headline comparison overstates the gain; read
[the corrections](docs/NL-KQL/RESULTS_DRAFT.md) before quoting any v1 number.

## Check a rule

```bash
pip install -r requirements.txt
npm ci --prefix tools/kqlcheck        # Microsoft's official KQL parser, needs Node.js
python -m src.liveness rule.kql --request "what the rule should detect"
```

```
Result: repaired
  Process == "net.exe"
    -> Process endswith "\\net.exe"
```

The tool rewrites a value written in the wrong form and keeps the value. If no column could hold the
value, it asks a question instead of deleting the filter. Add `--prove` to build an event the rule
should catch and run the rule on it (needs the replay engine, see [Getting Started](#getting-started)).

Coverage: columns whose documented form is known, mainly paths, file names, hashes, IP addresses and
fixed value lists in ASIM and Defender tables. "No dead filter found" does not mean that a rule is correct.

---

## Table of Contents

- [Check a rule](#check-a-rule)
- [v2: how it works](#v2-how-it-works)
- [v1: the IR pipeline](#v1-the-ir-pipeline)
- [Overview](#overview)
- [The Problem](#the-problem)
- [Why an Intermediate Representation](#why-an-intermediate-representation)
- [Architecture](#architecture)
- [The Security IR Schema](#the-security-ir-schema)
- [Research Questions & Hypotheses](#research-questions--hypotheses)
- [Dataset](#dataset)
- [Evaluation](#evaluation)
- [Repository Structure](#repository-structure)
- [Getting Started](#getting-started)
- [Project Status & Roadmap](#project-status--roadmap)
- [Limitations](#limitations)
- [Acknowledgements & Data Sources](#acknowledgements--data-sources)
- [License](#license)

### Deep-Dive Documentation

This README is a landing page. Full technical depth lives in `docs/`:

| Document | Covers |
|---|---|
| [`V2_FINDINGS.md`](docs/NL-KQL/V2_FINDINGS.md) | **Start here.** Current results, protocol, limits, how to reproduce |
| [`PROJECT_STATUS.md`](docs/NL-KQL/PROJECT_STATUS.md) | Full chronological history; v2 is section 4AI |
| [`RESULTS_DRAFT.md`](docs/NL-KQL/RESULTS_DRAFT.md) | v1 results, with corrections |
| [`architecture_v2_ast.md`](docs/NL-KQL/architecture_v2_ast.md) | v1 pipeline: agents, IR schema, repair loop |
| [`dataset.md`](docs/NL-KQL/dataset.md), [`evaluation.md`](docs/NL-KQL/evaluation.md) | v1 dataset and metrics |
| [`kql-asim-primer.md`](docs/NL-KQL/kql-asim-primer.md) | KQL and ASIM background |
| [`SOURCE_ATTRIBUTION.md`](data/raw/SOURCE_ATTRIBUTION.md) | Data sources and licences |

The other files in `docs/` are earlier plans, kept for history and marked as such.

---

## v2: how it works

1. **Check.** Microsoft's parser finds each `column <op> literal` filter. The checker compares the
   literal with the form Microsoft documents for that column (`src/liveness/liveness.py`).
2. **Repair or ask.** Rewrite rules keep the value; impossible values become a question
   (`src/liveness/repair.py`). No model call is needed.
3. **Prove.** An event in documented form is built and the rule is run on it with an independent
   open-source engine, KustoLoco (`src/liveness/witness.py`, `tools/kqlrun/`).
4. **Measure.** Generated rules are scored on events defined by human-written rules, not by the
   checker (`eval/replay/intent.py`).

---

## v1: the IR pipeline

Everything from here to [Repository Structure](#repository-structure) describes v1.

## Overview

Security Operations Center (SOC) analysts routinely need to translate natural-language detection requirements — a line in an SOP, a sentence in a threat intel report, an analyst's shorthand — into executable [Kusto Query Language (KQL)](https://learn.microsoft.com/en-us/kusto/query/) rules for Microsoft Sentinel.

Direct LLM generation of KQL from such descriptions is unreliable: single-prompt generation produces syntactically invalid queries, hallucinated field names, and logically incorrect filters at rates too high for unsupervised use in a SOC context.

This project tests a specific hypothesis: **inserting an explicit, schema-validated Intermediate Representation (IR) between natural language input and KQL output reduces hallucination compared to direct generation** — and measures *how much*, *where*, and *why*, using a purpose-built dataset derived from Microsoft's public [`Azure/Azure-Sentinel`](https://github.com/Azure/Azure-Sentinel) repository.

The project is intentionally scoped to one platform (KQL / Microsoft Sentinel) and one schema standard (ASIM), with a small 2–3 agent pipeline — narrow enough to evaluate rigorously, with a real dataset, real baselines, and statistical testing, within a single research cycle. Additional target platforms are out of scope.

---

## The Problem

> 📄 For the full KQL/ASIM technical background behind this taxonomy — operators, naming conventions, and why KQL is easily confused with SQL/SPL — see [`docs/NL-KQL/kql-asim-primer.md`](docs/NL-KQL/kql-asim-primer.md).

> **Given** a natural-language description of a detection requirement, and the ASIM/Sentinel schema as a ground-truth field reference, **generate** a KQL query that is syntactically valid, uses only fields that exist in the target schema, and correctly implements the described detection logic — **while requiring less correction effort than direct single-prompt LLM generation.**

KQL generation fails along (at least) three independent dimensions, which this project measures separately rather than as one bucket called "hallucination":

| Failure Dimension | Example | How It's Measured |
|---|---|---|
| **Syntax invalidity** | Using `CONTAINS` as a standalone clause; SQL-style `GROUP BY` | Parse against KQL grammar (pass/fail) |
| **Field hallucination** | Referencing `SourceIP` when the ASIM field is `SrcIpAddr` | Field-existence check against ASIM schema dump |
| **Table hallucination** | Querying a table that doesn't exist in Sentinel/ASIM | Table-existence check against schema catalogue |
| **Missing temporal logic** | Aggregation with no `bin()`/time window — scans the entire dataset | Static check for required IR temporal field |
| **Logic/semantic error** | Filtering `EventResult == "Success"` when the rule means failed logins | Manual review against held-out ground truth |

```
LAYER 1 — Natural Language
  "Detect when an attacker attempts logins with many different
   usernames from a single IP address"
          │
          │  GAP 1 — Threat → Detection Logic
          ▼
LAYER 2 — Security IR  (★ this project's core contribution)
  { "event_type": "AuthenticationFailure",
    "aggregation": "distinct_count(TargetUsername)",
    "group_by": "SourceIpAddress", "threshold": 20,
    "window": "5m", "schema": "ASIM" }
          │
          │  GAP 2 — Logic → KQL syntax
          ▼
LAYER 3 — Executable KQL
  imAuthentication
  | where EventResult == "Failure"
  | summarize DistinctUsers = dcount(TargetUsername) by SrcIpAddr, bin(TimeGenerated, 5m)
  | where DistinctUsers > 20
```

---

## Why an Intermediate Representation

Borrowed directly from compiler design: source code isn't translated straight to machine code — it passes through an IR, a structured, language-agnostic form that captures program logic independently of source syntax and target instruction set. This is what lets one frontend target many backends, and what makes validation tractable (checking an IR for well-formedness is far easier than checking generated assembly).

This project applies the same idea: instead of asking an LLM to go straight from *"detect credential stuffing"* to a raw KQL string, the system first produces a structured, typed, schema-checkable JSON object — the **Security IR** — describing the detection logic in a vendor-neutral form. Only once validated against the ASIM schema is it deterministically compiled into KQL via templates.

**The bet:** this separates *"does the model understand the threat"* from *"does the model remember KQL syntax,"* and the second problem is better solved by deterministic code than free-form generation.

---

## Architecture

> 📄 Full specification — agent prompts, schema validator logic, the repair loop's code, and a worked end-to-end example — in [`docs/NL-KQL/architecture_v2_ast.md`](docs/NL-KQL/architecture_v2_ast.md).

Two complete pipelines are run on identical inputs so all measured differences are attributable to the IR layer, not incidental implementation differences.

### System A — Baseline (Direct Generation)

A single prompt with the NL description, a KQL syntax primer, and relevant ASIM fields → LLM returns KQL directly. Mirrors naive real-world usage of a general-purpose assistant today.

### System B — IR-Mediated Generation (this project's contribution)

```
  NL input
     │
     ▼
  [Extraction Agent]  ──uses──>  ASIM field reference (read-only)
     │
     ▼
  [IR Builder Agent] ──> Security IR (JSON)
     │
     ▼
  [Schema Validator] ──fail──> back to IR Builder (≤3x) ──┐
     │ pass                                                │
     ▼                                                     │
  [KQL Generator]  (deterministic, template-based, no LLM call)
     │                                                      │
     ▼                                                      │
  [KQL Syntax Validator] ──fail──> back to IR Builder (≤3x)─┘
     │ pass
     ▼
  Validated KQL output
```

| Stage | Role |
|---|---|
| **Extraction Agent** | Parses NL input into candidate entities, behaviors, and detection intent (event type, actor, action, threshold/time language) |
| **IR Builder Agent** | Converts extraction output into a typed Security IR (Pydantic-validated), selecting fields only from the supplied ASIM reference — not free recall |
| **Schema Validator** | Deterministically checks every referenced field exists in the ASIM schema; required fields (event type, time window) are present |
| **KQL Generator** | Deterministically compiles a validated IR into KQL via Jinja2 templates — **no LLM call** |
| **KQL Syntax Validator** | Parses generated KQL against a grammar/linter |
| **Repair Loop** | On validator failure, feeds the specific structured error back to the IR Builder Agent (≤3 attempts) before marking a failure |

**Why exactly 2–3 agents:** more agents (e.g. separate threat-intel extraction, metadata generation, MITRE mapping, orchestration) would decompose along organizational lines that matter for a production system but aren't independently testable research variables at this scope. This project keeps exactly the decomposition needed to answer RQ2 (does splitting extraction from IR construction help) and no more.

---

## The Security IR Schema

> This shows the first, flat IR. The shipped IR is a typed list of pipeline stages (`KqlPipeline`), specified in
> [`architecture_v2_ast.md`](docs/NL-KQL/architecture_v2_ast.md).

A deliberately reduced subset of the original IR design — enough to express the detection logic in real Sentinel analytics rules, not a general-purpose schema covering every SIEM construct.

| Field | Type | Purpose |
|---|---|---|
| `event_type` | `string` (enum, ASIM schema name) | Which normalized ASIM table/schema, e.g. `AuthenticationEvent` |
| `filters` | `list[{field, operator, value}]` | Row-level filters, each field validated against ASIM schema for `event_type` |
| `aggregation` | `{function, field} \| null` | Optional aggregation, e.g. distinct count over a field |
| `group_by` | `list[string] \| null` | Grouping keys for aggregation |
| `threshold` | `{operator, value} \| null` | Comparison applied after aggregation, e.g. `> 20` |
| `time_window` | `string (ISO 8601 duration) \| null` | **Required** whenever `aggregation` is present — enforced by the schema validator |
| `output_fields` | `list[string] \| null` | Fields to project in the final result |

```python
# Example IR — credential stuffing detection
{
  "event_type": "AuthenticationEvent",
  "filters": [
    {"field": "EventResult", "operator": "==", "value": "Failure"}
  ],
  "aggregation": {"function": "distinct_count", "field": "TargetUsername"},
  "group_by": ["SrcIpAddr"],
  "threshold": {"operator": ">", "value": 20},
  "time_window": "PT5M",
  "output_fields": ["SrcIpAddr", "DistinctUsers", "TimeGenerated"]
}
```

Deliberately **excluded** from this scoped IR (reserved for productization): MITRE ATT&CK mapping, multi-event correlation chains, cross-platform vendor mapping tags, confidence/severity metadata. The schema is designed so these can be added as new optional fields later without breaking the template compiler.

---

## Research Questions & Hypotheses

| # | Research Question |
|---|---|
| **RQ1** | Does a schema-validated IR reduce syntax and field hallucination vs. direct single-prompt generation? |
| **RQ2** | Does decomposing extraction into separate agents improve IR correctness vs. a monolithic extraction prompt? |
| **RQ3** | Does a closed-loop repair mechanism meaningfully improve final success rate within ≤3 iterations? |
| **RQ4** | How does performance vary across detection-logic complexity (simple filters vs. aggregation/correlation/temporal windows)? |

| # | Hypothesis | Rationale |
|---|---|---|
| **H1** | IR-mediated generation achieves materially higher syntax validity (target ≥90% vs. an expected 55–75% baseline) | Deterministic templates can't produce invalid syntax by construction |
| **H2** | IR-mediated generation achieves higher field validity | Schema grounding turns open-ended recall into constrained selection |
| **H3** | The repair loop recovers ≥50% of initially-failing cases within 3 iterations, with diminishing returns after iteration 2 | Most syntax/field errors are local and mechanical, well suited to targeted re-prompting |
| **H4** | The IR-vs-direct gap widens as detection-logic complexity increases | Complex logic requires holding more constraints in working memory during single-shot generation; the IR offloads that into a checkable step |

---

## Dataset

> 📄 Full methodology — step-by-step procedure, paraphrasing guidelines, the manual verification rubric, and complexity-tagging criteria — in [`docs/NL-KQL/dataset.md`](docs/NL-KQL/dataset.md).

Built primarily from Microsoft's public [`Azure/Azure-Sentinel`](https://github.com/Azure/Azure-Sentinel) repository — not just for sample logs, but because its `Detections/` folder contains hundreds of production-quality YAML analytics rules that already pair a `description` (NL ground truth) with a working `query` (KQL ground truth).

### Repository folders used

| Folder | Contents | Use Here |
|---|---|---|
| `Detections/` | YAML rules per data source: name, description, query | **Primary source** of (NL, KQL) ground-truth pairs |
| `Hunting Queries/` | KQL hunting queries, less rigidly templated | Secondary source for complexity diversity |
| `Sample Data/` | Scrubbed sample log rows per connector | Sanity-checking referenced fields; future execution-validation fixtures |
| `ASIM/` | ASIM schema definitions and field documentation | Direct source for the schema reference used by the validator |
| `Parsers/` | KQL parser functions mapping raw → ASIM-normalized fields | Reference for understanding raw-to-ASIM field mapping |

### Construction procedure

1. Pull all `Detections/*.yaml` targeting Sentinel/ASIM-normalized tables.
2. Extract `description` (NL) and `query` (KQL) per rule.
3. Paraphrase each description into 2–3 analyst-style variants (casual, SOP-imperative, threat-report-style) — manual or lightly LLM-assisted, **with manual review**.
4. Manually verify each pair: KQL still parses, description genuinely matches query logic; discard/fix loose correspondences.
5. Tag each pair with a complexity tier and source ASIM schema.
6. Hold out a fixed **20% test split** before any development or prompt engineering begins.

### Target composition

~100–150 verified pairs after filtering:

| Tier | Definition | Target Share |
|---|---|---|
| Simple | Single event type, 1–2 filters, no aggregation | ~35% |
| Moderate | Single event type, aggregation + threshold, single time window | ~35% |
| Complex | Multiple filters, group-by aggregation, explicit window, possible join/correlation | ~30% |

> **Licensing note:** `Azure/Azure-Sentinel` is MIT-licensed and explicitly designed for community reuse. This repository credits it as the data source; any paraphrased descriptions or modified queries are clearly marked as derived/adapted, not original Microsoft content.

---

## Evaluation

> 📄 Exact metric formulas, the full ablation protocol, statistical methodology (bootstrap CIs, McNemar's test), and the logic-correctness scoring rubric — in [`docs/NL-KQL/evaluation.md`](docs/NL-KQL/evaluation.md).

| Metric | Definition | Tests |
|---|---|---|
| **Syntax Validity Rate (SVR)** | % of generated queries that parse against a KQL grammar/linter | H1 |
| **Field Validity Rate (FVR)** | % of queries where every referenced table/field exists in the ASIM schema | H2 |
| **Logic Correctness** (manual) | % of syntax/schema-valid queries judged to correctly implement the described logic, scored against held-out ground truth | catches errors SVR/FVR can't |
| **CodeBLEU** | Structural/token similarity to ground-truth KQL | continuous proxy metric |
| **Repair Recovery Rate** | % of initially-failing cases passing after ≤3 repair iterations | H3 |
| **Latency / Token Cost** | Wall-clock time and LLM tokens per query, both systems | honest cost accounting |

### Ablations

| Ablation | Configuration | Isolates |
|---|---|---|
| No-repair IR | System B, repair loop disabled | IR/schema-grounding effect alone (H1/H2 independent of H3) |
| Monolithic extraction | Extraction + IR Builder merged into one prompt | Whether agent decomposition itself helps (RQ2) |
| No schema grounding | IR Builder without the ASIM field reference | The specific contribution of explicit schema grounding |

All metrics are reported **in aggregate and stratified by complexity tier** (tests H4), with confidence intervals (bootstrap) and paired significance testing (e.g. McNemar's test for SVR/FVR, since both systems run on identical NL inputs).

**Baseline fairness:** System A receives the same ASIM field reference, same underlying LLM, and a few-shot KQL syntax primer — the comparison is about IR-mediation vs. direct generation, not about who has schema access.

---

## Repository Structure

```
.
├── app.py                 Streamlit demo of the v1 pipeline
├── data/
│   ├── benchmarks/        NL2KQL benchmark (Microsoft)
│   ├── processed/, raw/, splits/, rag_indexes/   v1 dataset and indexes
│   └── schema/            ASIM and Defender columns, types, value forms, ActionType values
├── docs/NL-KQL/           current documentation
├── eval/
│   ├── run_v2.py, analyze_v2.py                  v2 experiment
│   ├── v2_set.json, sigma_set.json               development set, unseen test set
│   ├── replay/            recorded events, checker validation, behaviour scoring
│   ├── run_comparison.py, run_ablations.py       v1 experiments
│   └── results/
├── src/
│   ├── liveness/          v2: check, repair, prove
│   ├── agents/, ir_engine/, generator/, pipeline/, validation/, baseline/   v1 pipeline
│   ├── clarification/, execution/, retrieval/, synthesis/                   v1 extensions
│   └── data/              dataset construction
├── tests/                 unit tests; integration tests need a live model
└── tools/
    ├── kqlcheck/          bridge to Microsoft's KQL parser (Node.js)
    └── kqlrun/            runs KQL on events with KustoLoco (.NET 10)
```

---

## Getting Started

```bash
git clone https://github.com/mk12002/Intermediate-Representation-IR-Framework-for-SIEM-Rule-Generation.git
cd Intermediate-Representation-IR-Framework-for-SIEM-Rule-Generation
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
npm ci --prefix tools/kqlcheck
python -m pytest tests/unit                         # no model needed
```

| To do this | You need | Run |
|---|---|---|
| Check or repair a rule | Node.js | `python -m src.liveness rule.kql` |
| Prove a rule on an event | .NET 10 SDK | `dotnet build tools/kqlrun -c Release -o .local/kqlrun`, then add `--prove` |
| Run the v2 experiment | Ollama and a model | `python -m eval.run_v2 --model qwen2.5-coder:7b --set eval/sigma_set.json` |
| Try the v1 demo | A model set in `.env` | `streamlit run app.py` |
| Rerun the v1 comparison | A model set in `.env` | `python -m eval.run_comparison` |

Copy `.env.example` to `.env` for v1. The v2 experiment uses Ollama directly; set `OLLAMA_BASE_URL` in the
shell if it is not on `http://127.0.0.1:11434`.

---

## Project Status & Roadmap

| Part | Status |
|---|---|
| Checker, repair, proof by execution | Built; unit tests pass |
| Checker validation on recorded attack events | Done |
| Four open models on 152 unseen rules | Done, with a corrected rerun. Paper draft in [`paper/`](paper/paper.pdf) |
| A frontier model | Not started, needs an API key |
| Human raters for detection intent | Not started, needs two KQL-literate people |
| A second rule language | Not started |
| Paper draft | Waits for the results |
| Azure API key exposed in June 2026 | Must be rotated by its owner; no record that this was done |

---

## Limitations

**v2**
- "Dead" is relative to the documented form. Some sources deviate from it (SentinelOne can supply a bare
  process name), so such a rule could still match there.
- The checker covers columns with a documented form only, and does not follow computed columns.
- Defender's full `ActionType` list is not public, so unknown values are a warning, not a verdict.
- The engine is an open reimplementation of KQL, not Microsoft's. It lacks some functions.
- Firing on a constructed event proves that a rule can match, not that it detects what was asked.

**v1**
- Its field-validity comparison is confounded: the baseline was never told the table names.
- The 45 test cases are 15 rules in 3 phrasings each, not 45 independent rules.
- Logic correctness was scored by AI raters only.
- Execution was simulated by `src/execution/ir_interpreter.py`, which runs the IR, not the generated KQL.
- The source descriptions are cleaner than real analyst language.

### Future Extensions

Ideas for the v1 pipeline that are not being worked on:

| Extension | What It Would Add | Why It's Out of Scope Now |
|---|---|---|
| Multi-platform generation (Sigma, SPL) | New templates consuming the same IR | Each platform needs its own schema reference and dataset |
| OCSF as a second normalization layer | Cross-platform field mapping | Only necessary once a second platform is in scope |
| MITRE ATT&CK mapping | Automatic technique/tactic tagging on generated rules | Orthogonal to the core hallucination question this project tests |
| Production hardening | RBAC, containerization, observability, scaling | Pure engineering, no research content |

**Design discipline:** the IR is kept vendor-neutral on purpose — no KQL-specific fields, even though KQL is the only consumer today — so that a future platform extension would require only a new template and schema reference, not a rewrite of the IR or the agents.

---

## Acknowledgements & Data Sources

- Dataset derived and adapted from [`Azure/Azure-Sentinel`](https://github.com/Azure/Azure-Sentinel) (MIT License), Microsoft's public Sentinel content repository — `Detections/`, `Hunting Queries/`, `Sample Data/`, and `ASIM/` folders specifically.
- [ASIM (Advanced Security Information Model)](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema) documentation, Microsoft.
- v2 also uses SigmaHQ rules, OTRF Security-Datasets, the NL2KQL benchmark, KustoLoco and Google's Defender parser
  reference. Versions and licences: [`SOURCE_ATTRIBUTION.md`](data/raw/SOURCE_ATTRIBUTION.md).
- [Kusto Query Language documentation](https://learn.microsoft.com/en-us/kusto/query/), Microsoft.

---

## License

This repository's original code and written content: [MIT](LICENSE).

Dataset content adapted from `Azure/Azure-Sentinel` retains attribution to Microsoft per the [upstream MIT license](https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE). See [`data/raw/SOURCE_ATTRIBUTION.md`](data/raw/SOURCE_ATTRIBUTION.md) for provenance. Third-party data keeps its own licence; the Sigma-derived test set is under the Detection Rule License 1.1.
