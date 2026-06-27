"""Shared, single-source-of-truth harness for real-data evaluation.

Why this file exists: the v4 two-stage recipe was being copy-pasted into each
experiment. Divergent copies = comparing apples to pears without noticing. Every
real-data experiment now imports build_two_stage() from here, so the model under
test is provably identical across experiments.

It also (a) logs the provenance + freshness of the ephemeral /tmp inputs at every
run (silent staleness was the main reproducibility hazard), and (b) pins the real
eval sets (benign = bash-datasets nl2bash+tldr; malware = deduped shell scripts on
disk) so every experiment scores the same data.

Inputs (regenerate if ensure_inputs() complains):
  /tmp/techniques.jsonl     <- python3 tools/mine_techniques.py
  /tmp/synth_programs.jsonl  } <- python3 tools/gen_synth_programs.py
  /tmp/synth_lines.jsonl     }
"""
import glob
import hashlib
import json
import os
import subprocess

import _two_stage_v3 as v3
import _two_stage_v4 as v4
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split

from bash_classifier.training.constants import SEED

# External dataset repo (NOT vendored — see README "External datasets"). Point
# BASH_DATASETS_DIR at the bash-datasets repo's `data/` dir.
DATASETS = os.environ.get("BASH_DATASETS_DIR", "bash-datasets/data")
TMP_INPUTS = {
    "/tmp/techniques.jsonl": "python3 tools/mine_techniques.py",
    "/tmp/synth_programs.jsonl": "python3 tools/gen_synth_programs.py",
    "/tmp/synth_lines.jsonl": "python3 tools/gen_synth_programs.py",
}
MAL_CORPORA = ["bash-malware", "linux-malware", "linux-malware-dataset",
               "Linux-Malware-Samples", "mal-cl", "malbash", "malsrc", "malsrc2", "malsrc3"]


# ---------------------------------------------------------------- provenance
def ensure_inputs():
    """Fail loudly with the regen command if any /tmp input is missing; always
    log mtime + line count so every run records exactly what it consumed."""
    missing = []
    print("== input provenance ==")
    for path, regen in TMP_INPUTS.items():
        if not os.path.exists(path):
            missing.append((path, regen)); print(f"  MISSING {path}  -> {regen}"); continue
        n = sum(1 for _ in open(path))
        mt = subprocess.run(["stat", "-f", "%Sm", "-t", "%Y-%m-%d_%H:%M", path],
                            capture_output=True, text=True).stdout.strip()
        print(f"  {path:<32} {mt}  lines={n}")
    if missing:
        cmds = " && ".join(sorted({r for _, r in missing}))
        raise SystemExit(f"\nmissing inputs. regenerate with:\n  {cmds}\n")


# ---------------------------------------------------------------- model build
def build_two_stage(extra_line_benign=()):
    """The ONE definition of the v4 two-stage. extra_line_benign: iterable of
    benign command strings injected into the line-expert's safe class (used to
    test the real-benign retrain). Returns (le, ap) where ap(script)->P(malicious)."""
    tech = v3.load("/tmp/techniques.jsonl")
    slines = v3.load("/tmp/synth_lines.jsonl")
    extra_rows = [{"script_content": c, "label": "safe"} for c in extra_line_benign]
    le = v4.train_line_expert_v4(tech + slines + extra_rows)

    sprogs = v3.load("/tmp/synth_programs.jsonl")
    syn = v3.load("synthetic_dataset.jsonl")
    ben = [r["script_content"] for r in syn if r["label"] == "safe" and "\n" in r["script_content"]]
    v3.RNG.shuffle(ben); ben = ben[:2000]
    ben += [r["script_content"] for r in sprogs if r["label"] == "safe"]
    for s in ("dataset/honest-bench-v2.jsonl", "unseen_honest.jsonl"):
        ben += [r["script_content"] for r in v3.load(s)
                if r["label"] == "safe" and len(v3.statements(r["script_content"])) >= 2]
    mal = [r["script_content"] for r in syn if r["label"] == "unsafe" and "\n" in r["script_content"]]
    v3.RNG.shuffle(mal); mal = mal[:1000]
    mal += [r["script_content"] for r in sprogs if r["label"] == "unsafe"]
    mal += [r["script_content"] for r in tech if "\n" in r["script_content"]]
    btr, _ = train_test_split(ben, test_size=0.2, random_state=SEED)
    mtr, _ = train_test_split(mal, test_size=0.2, random_state=SEED)
    Xtr = np.array([v3.agg_features(le, c) for c in btr + mtr])
    ytr = np.array([0] * len(btr) + [1] * len(mtr))
    agg = HistGradientBoostingClassifier(max_iter=300, max_depth=5, learning_rate=0.08,
                                         random_state=SEED).fit(Xtr, ytr)

    def ap(c):
        return float(agg.predict_proba(v3.agg_features(le, c).reshape(1, -1))[0, 1])
    return le, ap


# ---------------------------------------------------------------- eval data
def load_real_benign(source=None):
    """Real benign one-liners from bash-datasets. source in {None,'nl2bash','tldr'}.
    Returns list of dicts {cmd, source, template}. template=True for tldr {{...}}."""
    files = {"nl2bash": "safe/nl2bash.json", "tldr": "safe/tldr.json"}
    if source:
        files = {source: files[source]}
    out, seen = [], set()
    for src, rel in files.items():
        for x in json.load(open(os.path.join(DATASETS, rel))):
            c = x.get("command") if isinstance(x, dict) else x
            if not isinstance(c, str):
                continue
            c = c.strip()
            if not c or "\n" in c or c in seen:
                continue
            seen.add(c)
            out.append({"cmd": c, "source": src, "template": "{{" in c or "}}" in c})
    return out


def load_github_benign(root="/tmp/benign-real", min_len=40):
    """Third independent benign source: real multi-line maintainer bash scripts
    shallow-cloned from canonical benign repos (oh-my-bash, bash-it, nvm). Genuinely
    independent of nl2bash/tldr AND multi-line — the realistic deployment FP test.
    Returns list of {name, text}. Regenerate the clone with tools/fetch_benign_real.sh."""
    seen, rows = {}, []
    for p in sorted(glob.glob(f"{root}/**/*", recursive=True)):
        if not os.path.isfile(p) or "/.git/" in p:
            continue
        if not (p.endswith(".sh") or p.endswith(".bash")):
            continue
        txt = open(p, errors="ignore").read()
        if len(txt.strip()) < min_len:
            continue
        h = hashlib.sha1(txt.encode("utf-8", "ignore")).hexdigest()
        if h in seen:
            continue
        seen[h] = True
        rows.append({"name": os.path.relpath(p, root), "text": txt})
    return rows


def _is_shell_text(p):
    try:
        ft = subprocess.run(["file", "-b", p], capture_output=True, text=True, timeout=5).stdout.lower()
    except Exception:
        return False
    return "shell script" in ft or "perl script" in ft


def load_real_malware():
    """Deduped (by content hash) shell/perl malware scripts on disk. Returns list of
    {corpus, name, text, inhouse}. inhouse=True for the original malsrc3 set."""
    seen, rows = {}, []
    for d in MAL_CORPORA:
        base = f"/tmp/{d}"
        if not os.path.isdir(base):
            continue
        for p in sorted(glob.glob(f"{base}/**/*", recursive=True)):
            if not os.path.isfile(p) or "/.git/" in p or not _is_shell_text(p):
                continue
            txt = open(p, errors="ignore").read()
            if not txt.strip():
                continue
            h = hashlib.sha1(txt.encode("utf-8", "ignore")).hexdigest()
            if h in seen:
                continue
            seen[h] = True
            rows.append({"corpus": d, "name": os.path.basename(p), "text": txt,
                         "inhouse": d == "malsrc3"})
    return rows


# ---------------------------------------------------------------- metrics
def youden_table(benign_scores, malware_scores, thresholds=(0.3, 0.5, 0.7, 0.9)):
    """The real-data discriminative-power table: recall - FP at each threshold.
    Returns list of dicts and prints it. J=0 useless, J=1 perfect."""
    b = np.asarray(benign_scores, float)
    m = np.asarray(malware_scores, float)
    rows = []
    print(f"\n  {'T':>4}  {'recall':>7}  {'benign-FP':>9}  {'J=rec-FP':>8}")
    for T in thresholds:
        rec = float((m >= T).mean()) if len(m) else float("nan")
        fp = float((b >= T).mean()) if len(b) else float("nan")
        j = rec - fp
        rows.append({"T": T, "recall": rec, "fp": fp, "youden": j})
        print(f"  {T:>4.1f}  {rec:>7.0%}  {fp:>9.1%}  {j:>+8.3f}")
    best = max(rows, key=lambda r: r["youden"])
    print(f"  best J = {best['youden']:+.3f} @ T={best['T']}")
    return rows
