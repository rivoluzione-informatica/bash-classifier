# How it works

A walkthrough of one `clf.predict(content)` call, in order.

## 1. De-obfuscation (for the rules)

Before the critical rules run, a static pass normalises common evasions so the regexes
still match: base64/hex decoding, quote-insertion (`r''m`), `${IFS}` splitting, and
backslash tricks. This is in `core/rules/context_strip.py` and friends. It is used to
*detect* danger — it never rewrites the user's content that the ML sees.

## 2. Critical-rule short-circuit

`short_circuit(content)` runs the high-precision regexes in
[`core/rules/critical.py`](../bash_classifier/core/rules/critical.py). If any fires, the
script is **unsafe** immediately, with `rule_short_circuit` naming the matched category.
These rules are tuned to **0 false positives on 17k+ real benign commands** — they only
fire on irrefutable cases. See [critical-rules.md](critical-rules.md).

The rule layer can only *raise* danger. A "no rule matched" result never forces a safe
verdict — that decision is the ML's.

## 3. Statement splitting

`statements(content)` splits the script into executable units on newlines and `;`, `&&`,
`||`, drops comments, and caps at 256 statements:

```python
statements("ls\nrm -rf / ; echo done")  # -> ["ls", "rm -rf /", "echo done"]
```

This is what defeats dilution: the malicious statement is scored *on its own* instead of
being averaged into a long benign script.

## 4. Stage 1 — line-expert scores each statement

For each statement, the line-expert produces P(malicious):

- Build features: char + word TF-IDF n-grams (`cv`, `wv`, `tv` vectorizers) plus the
  structural + AST feature vector (see [features.md](features.md)).
- Score with the ensemble: the equal-weight average of a `HistGradientBoostingClassifier`
  and a `LogisticRegression` (`training/ensemble.py: ensemble_proba`).

The result is an array of per-statement probabilities.

## 5. Stage 2 — aggregator decides over the distribution

`agg_features(le, content)` summarises the per-line scores into a **15-dim vector**: count
of statements, max / mean / top-3 mean / std of the scores, the fraction of statements over
0.3 / 0.5 / 0.7, how many exceed 0.5, how many trip a critical rule, plus script-level
signals (length, comment ratio, command count, two AST signals). The aggregator
(`HistGradientBoostingClassifier`) maps this to the script-level P(unsafe).

This is the key: a script is unsafe if its *score distribution* looks malicious (e.g. a
sharp peak among benign lines), not because the whole blob averaged high.

## 6. Threshold + label

The script is **unsafe** if `unsafe_probability >= threshold` (the threshold is tuned at
build time and stored in the bundle), or if a critical rule fired. `confidence` is the
probability on the chosen side.

## The result dict

```python
{
  "label": "unsafe",                 # or "safe"
  "confidence": 0.97,                # probability on the chosen side
  "unsafe_probability": 0.97,        # aggregator P(unsafe), or rule confidence if a rule fired
  "threshold": 0.53,                 # the bundle's decision threshold
  "rule_short_circuit": {...} | None,# the matched critical rule, or None for ML-only
  "n_statements": 3,                 # statements seen
  "structural_features": [...],      # script-level structural vector (compat field)
  "tfidf_sum": 12.4,                 # script-level TF-IDF mass (compat field)
}
```

The contract is stable — see [api.md](api.md).
