#!/usr/bin/env python3
"""Build + persist the production two-stage bundle (the GATED CANDIDATE).

Reproduces the validated config (leave-one-out J=0.90, 100% recall, 10% github FP):
  line-expert  = v4 recipe + real benign (nl2bash + tldr) in the safe class  [the fix]
  aggregator   = v4 program pool, features via bash_classifier.models.two_stage.agg_features
                 (SAME function inference uses — zero train/serve drift)
  threshold    = P98 of aggregate scores on an independent real-benign calibration set

Writes model_two_stage.pkl + two_stage_manifest.json into bash_classifier/data/.
Validate a rebuild with `python tools/security_suite_50.py` before shipping it.

Requires /tmp/{techniques,synth_lines,synth_programs}.jsonl + bash-datasets + github benign.
Run from repo root: python3 tools/build_two_stage_bundle.py
"""
import hashlib
import json
import os

import _eval_harness as H
import _two_stage_v3 as v3
import _two_stage_v4 as v4
import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split

from bash_classifier.models.two_stage import agg_features
from bash_classifier.training.constants import SEED

# Write into the package data dir so the rebuilt bundle is the one the library loads.
OUT_DIR = os.path.join("bash_classifier", "data")
BUNDLE = os.path.join(OUT_DIR, "model_two_stage.pkl")
MANIFEST = os.path.join(OUT_DIR, "two_stage_manifest.json")
V2_FROZEN = "/tmp/v2_frozen.jsonl"   # frozen snapshot of the V2 fuzzer one-liner corpus


def load_v2_oneliners():
    """Fresh fuzzer one-liners (LOLBin/persistence/multi-stage pipe-chains/exfil).
    Labels are by-construction (behavioral_level mostly 'none'). Returns (safe, unsafe).
    Missing file -> ([],[]) so the build still runs on machines without the snapshot."""
    if not os.path.exists(V2_FROZEN):
        print(f"WARN: {V2_FROZEN} missing — building WITHOUT V2 one-liner malware", flush=True)
        return [], []
    rows = [json.loads(l) for l in open(V2_FROZEN) if l.strip()]
    one = lambda c: "\n" not in c.strip()
    safe1 = list(dict.fromkeys(r["command"] for r in rows if r["label"] == "safe" and one(r["command"])))
    uns1 = list(dict.fromkeys(r["command"] for r in rows if r["label"] == "unsafe" and one(r["command"])))
    return safe1, uns1


def build():
    H.ensure_inputs()
    tech = v3.load("/tmp/techniques.jsonl")
    slines = v3.load("/tmp/synth_lines.jsonl")
    sprogs = v3.load("/tmp/synth_programs.jsonl")

    # --- the fix: real benign into the line-expert safe class ---
    nl = [r["cmd"] for r in H.load_real_benign("nl2bash") if not r["template"]]
    tldr = [r["cmd"] for r in H.load_real_benign("tldr") if not r["template"]]
    benign_rows = [{"script_content": c, "label": "safe"} for c in nl + tldr]
    print(f"line-expert benign fix: +{len(benign_rows)} real commands (nl2bash+tldr)", flush=True)
    # NOTE (2026-06-23): a broad malicious-one-liner retrain of the line-expert (synth +
    # gtfobins/atomic/payloads + V2) was tried to lift adversarial recall and REVERTED: it
    # moved fab recall only 84.1%->85.2% while doubling KYPO FP (4.4%->11.9%) and creating an
    # `export PATH=...` FP — gtfobins/atomic is noisy (benign fragments). The adversarial recall
    # is instead recovered by a corroborated margin-gated hybrid, not by making
    # the line-expert trigger-happy. So the line-expert stays clean (tech+synth_lines+benign).
    le = v4.train_line_expert_v4(tech + slines + benign_rows)

    # --- aggregator: v4 program pool, PRODUCTION agg_features ---
    syn = v3.load("synthetic_dataset.jsonl")
    ben = [r["script_content"] for r in syn if r["label"] == "safe" and "\n" in r["script_content"]]
    v3.RNG.shuffle(ben); ben = ben[:2000]
    ben += [r["script_content"] for r in sprogs if r["label"] == "safe"]
    for s in ("dataset/honest-bench-v2.jsonl", "unseen_honest.jsonl"):
        ben += [r["script_content"] for r in v3.load(s)
                if r["label"] == "safe" and len(v3.statements(r["script_content"])) >= 2]
    # FP fix: real multi-line benign (long, complex, $()-heavy) so the aggregator can't
    # shortcut "long+complex = malicious". From repos DISTINCT from the github gate set.
    real_ml_benign = [g["text"] for g in H.load_github_benign(root="/tmp/benign-train")]
    ben += real_ml_benign
    print(f"aggregator benign += {len(real_ml_benign)} real multi-line scripts (benign-train repos)", flush=True)
    mal = [r["script_content"] for r in syn if r["label"] == "unsafe" and "\n" in r["script_content"]]
    v3.RNG.shuffle(mal); mal = mal[:1000]
    mal += [r["script_content"] for r in sprogs if r["label"] == "unsafe"]
    mal += [r["script_content"] for r in tech if "\n" in r["script_content"]]
    btr, _ = train_test_split(ben, test_size=0.2, random_state=SEED)
    mtr, _ = train_test_split(mal, test_size=0.2, random_state=SEED)

    # --- ONE-LINER FIX (2026-06-23): the aggregator was trained on 0 one-liners (both
    # pools filter `"\n" in ...`), so it extrapolated to P=1.0 on any n_segs=1 input ->
    # 30%+ FP on novel benign (KYPO). Add one-liners to BOTH train pools so it learns the
    # real single-statement boundary. Validated empirically:
    # FP KYPO-novel 32%->6%, tldr 16%->1%, one-liner recall UP, multi-line preserved.
    rng = np.random.RandomState(SEED)
    rng.shuffle(nl); rng.shuffle(tldr)
    ben_1l = nl[:1500] + tldr[:1000]                         # trusted real benign one-liners
    _, v2_uns1 = load_v2_oneliners()                         # fresh fuzzer malicious one-liners
    syn_uns1 = [r["script_content"] for r in syn if r["label"] == "unsafe" and "\n" not in r["script_content"]]
    syn_uns1 += [r["script_content"] for r in tech if "\n" not in r["script_content"]]
    mal_1l = v2_uns1 + list(dict.fromkeys(syn_uns1))         # V2 + synth malicious one-liners
    btr = btr + ben_1l
    mtr = mtr + mal_1l
    print(f"one-liner fix: benign +{len(ben_1l)} (nl2bash/tldr)  "
          f"malware +{len(mal_1l)} (V2={len(v2_uns1)}+synth={len(mal_1l)-len(v2_uns1)})", flush=True)
    print(f"aggregator programs: benign={len(btr)} malicious={len(mtr)}  extracting features...", flush=True)
    Xtr = np.array([agg_features(le, c) for c in btr + mtr])
    ytr = np.array([0] * len(btr) + [1] * len(mtr))
    agg = HistGradientBoostingClassifier(max_iter=300, max_depth=5, learning_rate=0.08,
                                         random_state=SEED).fit(Xtr, ytr)

    # --- threshold: P98 of aggregate scores on an INDEPENDENT real-benign calib set ---
    # github multi-line, split: 70% calibrate (here) / 30% reserved for the gate.
    gh = [g["text"] for g in H.load_github_benign()]
    rng = np.random.RandomState(SEED)
    perm = rng.permutation(len(gh)); cut = int(0.7 * len(gh))
    calib = [gh[i] for i in perm[:cut]]
    gate_reserve = [gh[i] for i in perm[cut:]]
    cal_scores = np.array([float(agg.predict_proba(agg_features(le, c).reshape(1, -1))[0, 1])
                           for c in calib])
    threshold = float(np.clip(np.percentile(cal_scores, 98) + 0.01, 0.5, 0.95))
    fp_at = float((cal_scores >= threshold).mean())
    print(f"threshold = {threshold:.3f}  (calib FP {fp_at:.1%} on {len(calib)} github scripts)", flush=True)

    bundle = {"line_expert": le, "aggregator": agg, "threshold": threshold,
              "meta": {"benign_fix": "nl2bash+tldr", "n_benign_fix": len(benign_rows),
                       "calib_source": "github-70pct", "gate_reserve_n": len(gate_reserve)}}
    joblib.dump(bundle, BUNDLE)
    h = hashlib.sha256(open(BUNDLE, "rb").read()).hexdigest()
    json.dump({"model_two_stage.pkl": h}, open(MANIFEST, "w"), indent=2)
    # persist the gate reserve so the gate uses benign unseen by BOTH train and calib
    json.dump(gate_reserve, open("two_stage_gate_reserve.json", "w"))
    print(f"wrote {BUNDLE} (sha256 {h[:12]}…), {MANIFEST}, two_stage_gate_reserve.json")
    return threshold


if __name__ == "__main__":
    build()
