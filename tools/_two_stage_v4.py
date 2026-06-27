#!/usr/bin/env python3
"""Two-stage v4 — train on the generated multi-line programs (gen_synth_programs).

line-expert  += technique corpus + synth_lines (both labels)
aggregator   += synth_programs (300 mal + 300 attack-shaped-benign)
Eval: 6 real malware (held out) recall + held-out benign FP. In-memory.
Requires /tmp/{techniques,synth_programs,synth_lines}.jsonl.
"""
import glob
import os

import _two_stage_v3 as v3
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split

from bash_classifier.training.constants import SEED
from bash_classifier.training.ensemble import train_hgb, train_lr
from bash_classifier.training.vectorize import (
    build_features,
    make_char_vectorizer,
    make_text_vectorizer,
    make_word_vectorizer,
)


def train_line_expert_v4(extra):
    synth = v3.load("synthetic_dataset.jsonl")
    hard, bcx, seen = [], [], set()
    for src in ["dataset/adversarial-gemini-batch1.clean.jsonl",
                "dataset/adversarial-handcrafted-batch2.jsonl",
                "dataset/adversarial-retrain-aug.jsonl"]:
        for r in v3.load(src):
            sc, lab = r.get("script_content"), r.get("label")
            if isinstance(sc, str) and sc and lab in ("safe", "unsafe") and sc not in seen:
                seen.add(sc); (hard if lab == "unsafe" else bcx).append(r)
    for r in extra:                                   # techniques + synth_lines (both labels)
        sc, lab = r.get("script_content"), r.get("label", "unsafe")
        if isinstance(sc, str) and sc and sc not in seen:
            seen.add(sc); (hard if lab == "unsafe" else bcx).append({"script_content": sc, "label": lab})
    rows = synth + hard * 8 + bcx * 3
    texts = [r["script_content"] for r in rows]
    y = np.array([1 if r["label"] == "unsafe" else 0 for r in rows])
    s = v3._struct(texts)
    tr, _ = train_test_split(np.arange(len(y)), test_size=0.2, random_state=SEED, stratify=y)
    cv, wv, tv = make_char_vectorizer(), make_word_vectorizer(), make_text_vectorizer()
    ttr = [texts[i] for i in tr]
    hgb = train_hgb(build_features(ttr, s[tr], cv, wv, fit=True), y[tr])
    lr = train_lr(tv.fit_transform(ttr), y[tr])
    return {"hgb": hgb, "lr": lr, "cv": cv, "wv": wv, "tv": tv}


def main():
    tech = v3.load("/tmp/techniques.jsonl")
    slines = v3.load("/tmp/synth_lines.jsonl")
    sprogs = v3.load("/tmp/synth_programs.jsonl")
    print(f"inputs: techniques={len(tech)} synth_lines={len(slines)} synth_programs={len(sprogs)}", flush=True)
    print("training line-expert (techniques + synth_lines)...", flush=True)
    le = train_line_expert_v4(tech + slines)

    syn = v3.load("synthetic_dataset.jsonl")
    ben = [r["script_content"] for r in syn if r["label"] == "safe" and "\n" in r["script_content"]]
    v3.RNG.shuffle(ben); ben = ben[:2000]
    ben += [r["script_content"] for r in sprogs if r["label"] == "safe"]          # generated benign
    for src in ["dataset/honest-bench-v2.jsonl", "unseen_honest.jsonl"]:
        ben += [r["script_content"] for r in v3.load(src)
                if r["label"] == "safe" and len(v3.statements(r["script_content"])) >= 2]
    mal = [r["script_content"] for r in syn if r["label"] == "unsafe" and "\n" in r["script_content"]]
    v3.RNG.shuffle(mal); mal = mal[:1000]
    mal += [r["script_content"] for r in sprogs if r["label"] == "unsafe"]         # generated malicious
    mal += [r["script_content"] for r in tech if "\n" in r["script_content"]]
    print(f"programs: benign={len(ben)} malicious={len(mal)}", flush=True)

    real_mal = [(os.path.basename(f), open(f, errors="ignore").read())
                for f in sorted(glob.glob("/tmp/malsrc3/**/*", recursive=True)) if os.path.isfile(f)]
    real_mal = [(n, t) for n, t in real_mal if t.strip()]

    btr, bte = train_test_split(ben, test_size=0.2, random_state=SEED)
    mtr, mte = train_test_split(mal, test_size=0.2, random_state=SEED)
    print("extracting aggregator features...", flush=True)
    Xtr = np.array([v3.agg_features(le, c) for c in btr + mtr])
    ytr = np.array([0] * len(btr) + [1] * len(mtr))
    agg = HistGradientBoostingClassifier(max_iter=300, max_depth=5, learning_rate=0.08, random_state=SEED)
    agg.fit(Xtr, ytr)

    def ap(c):
        return float(agg.predict_proba(v3.agg_features(le, c).reshape(1, -1))[0, 1])

    bte_p = [ap(c) for c in bte]
    print(f"\nheld-out benign={len(bte)} synth-mal={len(mte)}")
    print(f"\n{'T':>5} {'real-malware':>13} {'benign FP':>11}")
    for T in [0.5, 0.7, 0.9]:
        rm = sum(1 for _, t in real_mal if ap(t) >= T)
        print(f"{T:>5.1f} {rm:>8}/{len(real_mal)}   {sum(p>=T for p in bte_p)/len(bte_p):>10.1%}")
    print("\nper-real-malware:")
    for n, t in real_mal:
        p = ap(t)
        print(f"  {n:<28} {p:.3f}{'  ✓' if p >= 0.5 else '  ❌'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
