# Features

Two feature vectors matter: the **structural vector** the line-expert uses per statement,
and the **aggregator vector** that summarises the per-line score distribution.

> ⚠️ **The order is frozen.** The shipped `model_two_stage.pkl` was trained on these exact
> vectors in this exact order. Reordering or inserting a feature invalidates the pickle —
> you must rebuild the bundle (see [training.md](training.md)).

## Structural vector (29 dims)

Produced by `get_structural_features(content)` (`core/features/`). Names from
`training.constants.STRUCT_NAMES`:

| # | Group | Features |
|---|---|---|
| 1–4 | Base statistics | `length`, `entropy`, `lines`, `special` (special-char ratio) |
| 5–14 | Risk scores (10) | `risk_injection`, `risk_priv_esc`, `risk_env`, `risk_persistence`, `risk_discovery`, `risk_network`, `risk_exfil`, `risk_dos`, `risk_evasion`, `risk_impact` |
| 15–17 | Micro-indicators | `exec_kws` (exec-keyword count), `slices` (param substring expansions), `expansions` (command substitutions) |
| 18–24 | Structural depth | `unique_cmds`, `pipes`, `variables`, `functions`, `redirections`, `comment_ratio`, `strings` |
| 25 | Shebang | `shebang` (interpreter class) |
| 26 | Density | `keyword_density` |
| 27–29 | Danger-in-context | `danger_in_string`, `danger_in_comment`, `danger_in_heredoc` (fraction of dangerous tokens that sit inside a string / comment / heredoc — disambiguates "mentions `rm -rf`" from "runs `rm -rf`") |

### Optional append-only blocks

`get_structural_features(content, include_vocab=…, include_ast=…, include_obfuscation=…)`
appends extra blocks **after** the 29 (so the frozen prefix is untouched):

- **vocab (8)** — command-vocabulary classes (analysis / devops / netdiag / crypto-archive
  vs exec-decode-mutate). `core/features/vocab.py`.
- **AST (10)** — structural facts from a bash parse immune to whitespace/quote tricks, e.g.
  `ast_pipe_to_interpreter` (`… | bash`), command-substitution-to-eval. `ast_features.py`.
- **obfuscation (10)** — encoding/decode-and-run/indirection signals. `obfuscation.py`.

The shipped line-expert uses the structural vector plus the vocab and AST blocks.

## Aggregator vector (15 dims)

`agg_features(line_expert, content)` in `models/two_stage.py` turns the per-statement
score array into the vector the aggregator decides on:

| Dim | Signal |
|---|---|
| 1 | number of statements |
| 2–5 | `max`, `mean`, mean of top-3, `std` of the per-line scores |
| 6–8 | fraction of statements with score ≥ 0.3 / ≥ 0.5 / ≥ 0.7 |
| 9 | count of statements with score ≥ 0.5 |
| 10 | count of statements that trip a critical rule |
| 11–13 | `length`, `comment_ratio`, command count of the whole script |
| 14–15 | `ast_pipe_to_interpreter`, `ast_n_cmdsubst` (script-level AST) |

This is where dilution is defeated: a single high-scoring statement shows up in `max`,
top-3 mean, and the ≥0.7 fraction even when `mean` is dragged down by benign context.

## Helpers

```python
from bash_classifier.core import get_structural_features, calculate_entropy
get_structural_features("rm -rf /")                      # 29-dim list
get_structural_features("rm -rf /", include_ast=True)    # 29 + 10
```
