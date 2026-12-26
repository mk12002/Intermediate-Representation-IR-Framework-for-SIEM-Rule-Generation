# Source Attribution

## Detection rule pairs

- Source: https://github.com/Azure/Azure-Sentinel (MIT License)
- Commit: `012a82a211647a541a5975c860c756311278cf12`
- Pulled: 2026-06-22
- Folders used: `Detections/`

## ASIM field reference

The Azure-Sentinel repo's `ASIM/schemas/*.yaml` files use a declarative
format (`Include:` directives, `<<Role>>` placeholder substitution resolved
per-entity) that requires reimplementing ASIM's own schema compiler to
resolve correctly — out of scope here. There is no `ASIM/ASimSchemas/*.md`
folder in the repo (an earlier, incorrect assumption).

Instead, `data/raw/asim_docs/*.md` are condensed field tables transcribed
from the authoritative published reference at:

- https://learn.microsoft.com/en-us/azure/sentinel/normalization-common-fields
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-authentication
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-file-event
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web
- https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-registry-event

Fetched: 2026-06-22. Doc source git_commit_id (MicrosoftDocs/defender-docs-pr):
`758c40dcd3c98207d86c06af4af61ecc23c8ad96`.

`WebSessionEvent` includes all `NetworkSessionEvent` fields — the Web Session
schema is documented as a superset of the Network Session schema.

Field names were transcribed by hand from the fetched pages (not the full
verbatim doc text — descriptions were dropped, only `Field`/`Class` kept)
since only the field-existence set is needed for validation. Re-verify
against the live docs before relying on this for anything beyond this
project's schema-validation use case, and re-pull if ASIM schema versions
referenced in `data/raw/asim_docs/*.md` (see per-schema "Schema updates"
sections on the live pages) have since advanced.

## Added for v2 (2026-12-26)

| Source | Version | Licence | Used for |
|---|---|---|---|
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | release `r2026-07-01` | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) | `eval/sigma_set.json`. Titles, descriptions and logic come from Sigma rules, converted to KQL with pySigma. Each item keeps its rule ID and author. |
| [microsoft/NL2KQL](https://github.com/microsoft/NL2KQL) | downloaded 2026-12-26 | MIT, copy in `data/benchmarks/nl2kql/LICENSE` | `data/benchmarks/nl2kql/`, part of `eval/v2_set.json` |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | `master`, 79 host recordings, 2026-12-26 | MIT | Replay events. Downloaded locally, not committed |
| [Google SecOps, Defender for Endpoint parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/microsoft-defender-endpoint) | page of 2026-12-26 | CC BY 4.0 | `data/schema/actiontype_vocab.json` |
| [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) ASIM parsers | `master`, 2026-12-26 | MIT | Column mappings for replay events, ActionType values |
| pySigma, pySigma-backend-kusto | 1.5.1, 1.0.1 | see each package | Conversion; Defender mappings also give ActionType values |
| Microsoft Learn, ASIM and Azure Monitor table pages | 2026-12-26 | see Microsoft Learn terms | Column types and value forms in `data/schema/asim_typed_schema.json` and `asim_value_shapes.json` |

The 63 ASIM process and file parsers of the same repository also give the source tables in `src/liveness/metadata.py`.

Tools: `@kusto/language-service-next` 12.4.1 (MIT) and KustoLoco 1.5.2 (MIT).
