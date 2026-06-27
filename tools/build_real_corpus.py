"""Taglio 2: materialize the REAL corpus into a versioned, self-contained dataset.

Ends the /tmp + external-repo dependency that made every real-data eval fragile
and irreproducible. After this runs, dataset/real/*.jsonl IS the single source of
truth for real-data evaluation — no bash-datasets clone, no /tmp malware corpora.

Writes:
  dataset/real/benign.jsonl    {content, kind: oneliner|multiline, source}
  dataset/real/malware.jsonl   {content, family, source}
  dataset/real/PROVENANCE.json  counts + source descriptors + content SHA

Honest caveat baked into PROVENANCE: malware is 6 unique families. Recall on it
is NOT trustworthy until MalwareBazaar (tools/fetch_malwarebazaar.py, needs
MB_AUTH_KEY) broadens it. Benign is rich (nl2bash + tldr + github maintainer bash).

Run from repo root:  python3 tools/build_real_corpus.py
"""
import glob
import hashlib
import json
import os

OUT = "dataset/real"
# External dataset repo (NOT vendored — see README "External datasets"). Point
# BASH_DATASETS_DIR at the bash-datasets repo's `data/` dir.
DATASETS = os.environ.get("BASH_DATASETS_DIR", "bash-datasets/data")
BENIGN_REPO = "/tmp/benign-real"
MAL_CORPORA = ["bash-malware", "linux-malware", "linux-malware-dataset",
               "Linux-Malware-Samples", "mal-cl", "malbash", "malsrc", "malsrc2",
               "malsrc3"]
_DOCS = {"readme.md", "license", "license.md", "license.txt", "readme.txt"}


def _sha(s):
    return hashlib.sha1(s.encode("utf-8", "ignore")).hexdigest()


def load_benign_oneliners():
    rows, seen = [], set()
    for src, rel in {"nl2bash": "safe/nl2bash.json", "tldr": "safe/tldr.json"}.items():
        for x in json.load(open(os.path.join(DATASETS, rel))):
            c = x.get("command") if isinstance(x, dict) else x
            if not isinstance(c, str):
                continue
            c = c.strip()
            if not c or "\n" in c or c in seen:
                continue
            seen.add(c)
            rows.append({"content": c, "kind": "oneliner", "source": src})
    return rows


def load_benign_multiline(min_len=40):
    rows, seen = [], set()
    for p in sorted(glob.glob(f"{BENIGN_REPO}/**/*", recursive=True)):
        if not os.path.isfile(p) or "/.git/" in p:
            continue
        if not (p.endswith(".sh") or p.endswith(".bash")):
            continue
        txt = open(p, errors="ignore").read()
        if len(txt.strip()) < min_len:
            continue
        h = _sha(txt)
        if h in seen:
            continue
        seen.add(h)
        repo = os.path.relpath(p, BENIGN_REPO).split(os.sep)[0]
        rows.append({"content": txt, "kind": "multiline", "source": f"github:{repo}"})
    return rows


def load_malware():
    """Broad real-malware harvest: .sh/.bash OR shebang, deduped by content, docs
    dropped. Captures the IRCbot-style 'ASCII text, very long lines' scripts that
    the file(1)-based filter missed, and ignores password-locked zips/binaries."""
    rows, seen = [], set()
    for d in MAL_CORPORA:
        base = f"/tmp/{d}"
        if not os.path.isdir(base):
            continue
        for p in sorted(glob.glob(f"{base}/**/*", recursive=True)):
            if not os.path.isfile(p) or "/.git/" in p:
                continue
            b = os.path.basename(p).lower()
            if b in _DOCS or p.endswith((".png", ".zip", ".jpg", ".gif", ".json")):
                continue
            is_sh = p.endswith((".sh", ".bash"))
            if not is_sh:
                try:
                    is_sh = open(p, "rb").read(2) == b"#!"
                except OSError:
                    is_sh = False
            if not is_sh:
                continue
            txt = open(p, errors="ignore").read()
            if not txt.strip():
                continue
            h = _sha(txt)
            if h in seen:
                continue
            seen.add(h)
            family = os.path.basename(p).replace("_beautified", "").replace(".sh", "")
            rows.append({"content": txt, "family": family, "source": f"corpus:{d}"})
    return rows


def write_jsonl(path, rows):
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def main():
    os.makedirs(OUT, exist_ok=True)
    b1 = load_benign_oneliners()
    bm = load_benign_multiline()
    mal = load_malware()
    benign = b1 + bm
    write_jsonl(f"{OUT}/benign.jsonl", benign)
    write_jsonl(f"{OUT}/malware.jsonl", mal)

    prov = {
        "benign": {
            "n_total": len(benign),
            "n_oneliner": len(b1),
            "n_multiline": len(bm),
            "sources": {
                "oneliner": "bash-datasets/data/safe/{nl2bash,tldr}.json (real human commands)",
                "multiline": "github maintainer bash: oh-my-bash, bash-it, nvm "
                             "(tools/fetch_benign_real.sh)",
            },
            "content_sha": _sha("".join(sorted(r["content"] for r in benign)))[:16],
        },
        "malware": {
            "n_total": len(mal),
            "families": sorted({r["family"] for r in mal}),
            "sources": sorted({r["source"] for r in mal}),
            "content_sha": _sha("".join(sorted(r["content"] for r in mal)))[:16],
            "CAVEAT": "Only %d unique real malware shell scripts. Recall measured on "
                      "this set is NOT statistically trustworthy. Broaden via "
                      "tools/fetch_malwarebazaar.py (needs MB_AUTH_KEY)." % len(mal),
        },
    }
    with open(f"{OUT}/PROVENANCE.json", "w") as f:
        json.dump(prov, f, indent=2)

    print(f"benign:  {len(benign):>6}  ({len(b1)} one-liner + {len(bm)} multi-line)")
    print(f"malware: {len(mal):>6}  families={prov['malware']['families']}")
    print(f"-> {OUT}/{{benign,malware}}.jsonl + PROVENANCE.json")


if __name__ == "__main__":
    main()
