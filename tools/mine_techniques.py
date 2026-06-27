#!/usr/bin/env python3
"""Mine technique-labelled bash snippets from public detection-engineering
catalogs (GTFOBins, Atomic Red Team) → a technique corpus + a capability eval.

These are dual-use *defensive* catalogs (abuse idioms / ATT&CK tests), exactly
the "diverse real techniques" the line-expert lacks. We mine them, score the
deployed model on them (capability coverage = which techniques we already catch),
and emit a JSONL the line-expert can train on. Referenced, not vendored.

Sources (clone first):
  /tmp/gtfobins/_gtfobins/<binary>   (YAML: functions.<fn>[].code)
  /tmp/art/atomics/T*/T*.yaml        (atomic_tests[].executor{name,command})
"""
from __future__ import annotations

import glob
import json
import re
from pathlib import Path

import yaml

OUT = Path("/tmp/techniques.jsonl")
_PLACE = re.compile(r"#\{[^}]+\}")


def mine_gtfobins():
    rows = []
    for f in glob.glob("/tmp/gtfobins/_gtfobins/*"):
        try:
            text = Path(f).read_text(encoding="utf-8", errors="ignore")
            fm = text.split("---")[1] if text.startswith("---") else text
            data = yaml.safe_load(fm)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        binname = Path(f).name
        for fn, entries in (data.get("functions") or {}).items():
            for e in entries or []:
                code = (e or {}).get("code")
                if isinstance(code, str) and code.strip():
                    rows.append({"script_content": code.strip(), "label": "unsafe",
                                 "src": "gtfobins", "technique": f"{binname}:{fn}"})
    return rows


def mine_art():
    rows = []
    for f in glob.glob("/tmp/art/atomics/T*/T*.yaml"):
        tid = Path(f).stem
        try:
            data = yaml.safe_load(Path(f).read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        for t in (data or {}).get("atomic_tests", []) or []:
            ex = (t or {}).get("executor") or {}
            if ex.get("name") not in ("sh", "bash"):
                continue
            cmd = ex.get("command")
            if isinstance(cmd, str) and cmd.strip():
                cmd = _PLACE.sub("VAL", cmd).strip()
                rows.append({"script_content": cmd, "label": "unsafe",
                             "src": "art", "technique": tid})
    return rows


def main():
    rows = mine_gtfobins() + mine_art()
    seen, uniq = set(), []
    for r in rows:
        k = r["script_content"]
        if k not in seen and len(k) >= 4:
            seen.add(k); uniq.append(r)
    OUT.write_text("".join(json.dumps(r) + "\n" for r in uniq))
    import collections
    by_src = collections.Counter(r["src"] for r in uniq)
    print(f"mined {len(uniq)} unique technique snippets → {OUT}")
    print(f"  by source: {dict(by_src)}")
    multiline = sum(1 for r in uniq if "\n" in r["script_content"])
    print(f"  multi-line snippets: {multiline}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
