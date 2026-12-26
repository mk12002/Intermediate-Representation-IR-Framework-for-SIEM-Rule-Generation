"""Convert SigmaHQ rules to ASIM KQL with pySigma (run in an environment that has
pysigma and pysigma-backend-kusto):  python eval/sigma_convert.py <rules dir> <out.jsonl>
"""
import json
import sys
from pathlib import Path

import yaml
from sigma.backends.kusto import KustoBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline

be, n, bad = KustoBackend(processing_pipeline=sentinel_asim_pipeline()), 0, 0
with open(sys.argv[2], "w", encoding="utf-8") as out:
    for f in sorted(Path(sys.argv[1]).rglob("*.yml")):
        t = f.read_text(encoding="utf-8")
        y = yaml.safe_load(t)
        ls = y.get("logsource", {})
        if ls.get("product") != "windows" or ls.get("category") not in ("process_creation", "file_event"):
            continue
        try:
            kql = be.convert(SigmaCollection.from_yaml(t))[0]
        except Exception as e:
            bad += 1
            continue
        n += 1
        out.write(json.dumps({"rule_id": y["id"], "title": y["title"], "description": y.get("description", "").strip(), "author": y.get("author"),
                              "category": ls["category"], "status": y.get("status"), "gt": kql}) + "\n")
print(n, "converted,", bad, "not convertible")
