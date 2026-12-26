"""Collect ActionType values that public sources attest.

    python -I src/liveness/build_vocab.py <chronicle.html> <parser yaml or raw jsonl>...

Microsoft lists the full set only inside the Defender portal, so this list may be
incomplete. A value missing from it is therefore UNATTESTED, never DEAD.
Sources: Google SecOps "Microsoft Defender for Endpoint" default-parser page
(CC BY 4.0), Microsoft's Azure-Sentinel repository (MIT) and pySigma's Defender
mappings. NL2KQL reference
queries are NOT used, because they are test answers.
"""
import html
import json
import re
import sys
from pathlib import Path

camel = re.compile(r"\b(?:[A-Z][a-z0-9]+){2,}[A-Za-z0-9]*\b")
vocab = set()
for f in sys.argv[1:]:
    t = Path(f).read_text(encoding="utf-8", errors="replace")
    if f.endswith(".html"):
        t = html.unescape(re.sub(r"<[^>]+>", " ", t))
        # rows "<ActionType> <UDM_EVENT_TYPE>" and the plain lists of connection types
        vocab |= {m[1] for m in re.finditer(r"\b([A-Z][A-Za-z0-9]{5,})\s+[A-Z]+_[A-Z_]+\b", t) if camel.fullmatch(m[1])}
        for m in re.finditer(r"(?:\b[A-Z][A-Za-z0-9]{5,}\s+){4,}", t):
            vocab |= {w for w in m[0].split() if camel.fullmatch(w)}
        vocab |= {w for m in re.finditer(r"\(\?i\)\(?([A-Za-z|]+)\)?", t) for w in m[1].split("|") if camel.fullmatch(w)}
    else:
        for m in re.finditer(r"ActionType\s*(?:==|=~|in~?|!=)\s*(\([^)]*\)|\\?[\"'][^\"']+)", t):
            vocab |= set(camel.findall(m[1]))
        if f.endswith("mappings.py"):
            vocab |= {m[1] for m in re.finditer(r"\"([A-Z][A-Za-z]+(?:Created|Loaded|Set|Deleted|Renamed|Modified|Success))\"", t)}
out = Path(__file__).resolve().parents[2] / "data/schema/actiontype_vocab.json"
out.write_text(json.dumps(sorted(vocab), indent=0), encoding="utf-8")
print(len(vocab), "values")
