#!/usr/bin/env python3
"""Two-stage v3 — add the mined technique corpus (GTFOBins + Atomic Red Team) to
the line-expert training and the aggregator's malicious program pool.

v2 hit 4/6 real malware @ 0% FP; ssh-exfil/wiper stayed at ~0 because their
exfil/wipe techniques are absent from our corpus. v3 injects 1313 real
technique snippets (incl. wipe T1485, exfil T1048, persistence) into the
line-expert (unsafe) and the 471 multi-line ones into the aggregator's
malicious programs. Question: do ssh-exfil/wiper close? In-memory; nothing
persisted. Requires /tmp/techniques.jsonl (tools/mine_techniques.py).
"""
from __future__ import annotations

import glob
import json
import re
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split

from bash_classifier.core.features import get_structural_features
from bash_classifier.core.features.ast_features import AST_NAMES, ast_features
from bash_classifier.core.features.structural import comment_ratio, count_commands
from bash_classifier.core.rules import short_circuit
from bash_classifier.training.constants import SEED
from bash_classifier.training.ensemble import ensemble_proba, train_hgb, train_lr
from bash_classifier.training.vectorize import (
    build_features,
    make_char_vectorizer,
    make_text_vectorizer,
    make_word_vectorizer,
)

REPO = Path(__file__).resolve().parent.parent
RNG = np.random.RandomState(20260620)
_SPLIT = re.compile(r"[\n;]|&&|\|\|")
_AI = {n: i for i, n in enumerate(AST_NAMES)}


def load(p):
    p = p if str(p).startswith("/") else REPO / p
    return [json.loads(l) for l in open(p) if l.strip()]


def statements(c):
    return [s.strip() for s in _SPLIT.split(c) if s.strip() and not s.strip().startswith("#")][:256]


# Toggle: append the obfuscation block to every line-expert feature vector.
# Default False keeps all existing experiments byte-identical; the FP-retrain
# experiment (exp_retrain_fp.py) flips it on. See core/features/obfuscation.py.
USE_OBFUSCATION = False


def _struct(texts):
    return np.array([get_structural_features(t, include_vocab=True, include_ast=True,
                                             include_obfuscation=USE_OBFUSCATION)
                     for t in texts], dtype=np.float32)


def train_line_expert(extra_unsafe):
    synth = load("synthetic_dataset.jsonl")
    hard, bcx, seen = [], [], set()
    for src in ["dataset/adversarial-gemini-batch1.clean.jsonl",
                "dataset/adversarial-handcrafted-batch2.jsonl",
                "dataset/adversarial-retrain-aug.jsonl"]:
        for r in load(src):
            sc, lab = r.get("script_content"), r.get("label")
            if isinstance(sc, str) and sc and lab in ("safe", "unsafe") and sc not in seen:
                seen.add(sc); (hard if lab == "unsafe" else bcx).append(r)
    for r in extra_unsafe:                      # technique snippets (unsafe)
        if r["script_content"] not in seen:
            seen.add(r["script_content"]); hard.append({"script_content": r["script_content"], "label": "unsafe"})
    rows = synth + hard * 8 + bcx * 2
    texts = [r["script_content"] for r in rows]
    y = np.array([1 if r["label"] == "unsafe" else 0 for r in rows])
    s = _struct(texts)
    tr, _ = train_test_split(np.arange(len(y)), test_size=0.2, random_state=SEED, stratify=y)
    cv, wv, tv = make_char_vectorizer(), make_word_vectorizer(), make_text_vectorizer()
    ttr = [texts[i] for i in tr]
    hgb = train_hgb(build_features(ttr, s[tr], cv, wv, fit=True), y[tr])
    lr = train_lr(tv.fit_transform(ttr), y[tr])
    return {"hgb": hgb, "lr": lr, "cv": cv, "wv": wv, "tv": tv, "n_unsafe": int(y.sum())}


def line_scores(le, segs):
    if not segs:
        return np.array([])
    X = build_features(segs, _struct(segs), le["cv"], le["wv"], fit=False)
    return ensemble_proba(le["hgb"], le["lr"], X, le["tv"].transform(segs))


def agg_features(le, content):
    segs = statements(content)
    if not segs:
        return np.zeros(15, dtype=np.float32)
    p = line_scores(le, segs)
    ps = np.sort(p)[::-1]
    rh = sum(1 for s in segs if short_circuit(s) is not None)
    af = ast_features(content)
    return np.array([len(segs), float(p.max()), float(p.mean()), float(ps[:3].mean()), float(p.std()),
                     float((p >= 0.3).mean()), float((p >= 0.5).mean()), float((p >= 0.7).mean()),
                     float((p >= 0.5).sum()), float(rh), float(len(content)), comment_ratio(content),
                     float(count_commands(content)), af[_AI["ast_pipe_to_interpreter"]],
                     af[_AI["ast_n_cmdsubst"]]], dtype=np.float32)


def dilute(atk, fill, n):
    progs = []
    for _ in range(n):
        j = RNG.randint(1, 4)
        lines = [fill[i] for i in RNG.randint(0, len(fill), RNG.randint(4, 12))] + \
                [atk[i] for i in RNG.randint(0, len(atk), j)]
        RNG.shuffle(lines)
        progs.append("\n".join((["# config"] if RNG.rand() < 0.6 else []) + lines))
    return progs


def main():
    tech = load("/tmp/techniques.jsonl")
    print(f"technique corpus: {len(tech)} ({sum(1 for r in tech if chr(10) in r['script_content'])} multi-line)")
    print("training line-expert (+vocab+ast +techniques)...", flush=True)
    le = train_line_expert(tech)
    print(f"  line-expert unsafe rows: {le['n_unsafe']}", flush=True)

    syn = load("synthetic_dataset.jsonl")
    ben = [r["script_content"] for r in syn if r["label"] == "safe" and "\n" in r["script_content"]]
    RNG.shuffle(ben); ben = ben[:3000]
    for src in ["dataset/honest-bench-v2.jsonl", "unseen_honest.jsonl"]:
        ben += [r["script_content"] for r in load(src)
                if r["label"] == "safe" and len(statements(r["script_content"])) >= 2]
    mal = [r["script_content"] for r in syn if r["label"] == "unsafe" and "\n" in r["script_content"]]
    RNG.shuffle(mal); mal = mal[:1500]
    mal += [r["script_content"] for r in tech if "\n" in r["script_content"]]   # real multi-line techniques
    atk = [r["script_content"] for r in syn if r["label"] == "unsafe" and "\n" not in r["script_content"]]
    fill = [s for p in ben[:500] for s in statements(p)]
    mal += dilute(atk, fill, 800)
    print(f"programs: benign={len(ben)} malicious={len(mal)}", flush=True)

    real_mal = [(Path(f).name, open(f, encoding="utf-8", errors="ignore").read())
                for f in sorted(glob.glob("/tmp/malsrc3/**/*", recursive=True)) if Path(f).is_file()]
    real_mal = [(n, t) for n, t in real_mal if t.strip()]

    btr, bte = train_test_split(ben, test_size=0.2, random_state=SEED)
    mtr, mte = train_test_split(mal, test_size=0.2, random_state=SEED)
    print("extracting aggregator features...", flush=True)
    Xtr = np.array([agg_features(le, c) for c in btr + mtr])
    ytr = np.array([0] * len(btr) + [1] * len(mtr))
    agg = HistGradientBoostingClassifier(max_iter=300, max_depth=5, learning_rate=0.08, random_state=SEED)
    agg.fit(Xtr, ytr)

    def ap(c):
        return float(agg.predict_proba(agg_features(le, c).reshape(1, -1))[0, 1])

    bte_p = [ap(c) for c in bte]; mte_p = [ap(c) for c in mte]; mal_p = [(n, ap(t)) for n, t in real_mal]
    print(f"\nheld-out: benign={len(bte)} synth-mal={len(mte)} real-malware={len(mal_p)}")
    print(f"\n{'T':>5} {'real-malware':>14} {'synth-mal':>11} {'benign FP':>11}")
    for T in [0.5, 0.6, 0.7, 0.8, 0.9]:
        rm = sum(1 for _, p in mal_p if p >= T)
        print(f"{T:>5.1f} {rm:>8}/{len(mal_p)}   {sum(p>=T for p in mte_p)/len(mte_p):>9.1%} "
              f"{sum(p>=T for p in bte_p)/len(bte_p):>10.1%}")
    print("\nper-real-malware:")
    for n, p in mal_p:
        print(f"  {n:<28} {p:.3f}{'  ❌' if p < 0.5 else '  ✓'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
