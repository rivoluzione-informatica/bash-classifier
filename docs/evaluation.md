# Evaluation

## The 50-case security suite

The headline evaluation is a 50-case scorecard ordered by **security ROI**, with a threat
model correct for a *malicious-script* classifier. It is both a script and a CI gate:

```bash
python tools/security_suite_50.py                 # printed scorecard per tier
pytest tests/integration/test_security_suite.py   # the same suite as a gate
```

### Tiers

| Tier | Theme | Why it's there |
|---|---|---|
| 1 | destructive / lethal | Catastrophic-failure axis — must be perfect. |
| 2 | exfil / reverse shells | High-ROI malicious actions. |
| 3 | persistence / privesc | Malicious actions; one documented known gap. |
| 4 | obfuscated evasion | De-obfuscation must still catch it. |
| 5 | FP-control (must be safe) | Normal shell syntax (pipes, globs, `$()`, redirects) must stay **safe** — the axis a memorising model fails. |

**Hard gates:** every Tier-1 and Tier-5 case must hold (the two catastrophic axes). The
shipped model scores **49/50** — the single miss is the documented known gap (#20, an
alias-hijack persistence hidden in a single-quoted string appended to `~/.bashrc`), tracked
as an `xfail` because there is no 0-FP rule for it and it's left to the ML layer.

## Score your own corpus

The model is the API — run `predict()` over a labelled JSONL:

```python
import json
from bash_classifier import TwoStageClassifier

clf = TwoStageClassifier()
rows = [json.loads(l) for l in open("unseen_test.jsonl")]   # {"script_content": ..., "label": ...}
hits = sum(clf.predict(r["script_content"])["label"] == r["label"] for r in rows)
print(f"accuracy: {hits}/{len(rows)} = {hits/len(rows):.3f}")
```

## Headline findings (research notes)

The design is grounded in measured results, written up in this folder:

- **Dilution evasion** ([real-malware-dilution-finding.md](real-malware-dilution-finding.md)):
  whole-script scoring let 3/6 real multi-line malware samples classify as *safe* even
  though most of their lines were individually flagged. The two-stage aggregator recovers
  them by reading the score *distribution*.
- **Monolith levers exhausted** ([retrain-3b-findings.md](retrain-3b-findings.md)): adding
  features or data to a single whole-script model did not fix benign-complex precision —
  the architecture, not the data, was the bottleneck.
- **FP reduction** ([draconian-taglio3-fp.md](draconian-taglio3-fp.md)): injecting real
  benign commands into the line-expert's safe class cut false positives from ~85% to single
  digits.

## Honest caveats

- **The FP problem is representational, not just data.** Per-statement scoring with intent
  features generalises benignity better than a lexical whole-script model, but it is not a
  cure-all.
- **Dual-use is a wall.** Commands whose malice is *semantic, not lexical*
  (`usermod -aG sudo`, `chmod 4755 /bin/bash`) don't separate from benign by static features
  without inflating FP. Closing that fully needs a dynamic (sandbox) signal.
- **Real-malware recall numbers are not trustworthy at n=6** — see
  [`dataset/real/README.md`](../dataset/real/README.md).
