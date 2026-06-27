"""Structural feature extraction — composition layer.

`get_structural_features(content)` produces the 29-element feature vector
fed into the line-expert. The order is FROZEN — changing it invalidates the
shipped model bundle. See `bash_classifier.training.constants.STRUCT_NAMES`
for the names.

Sub-modules:
  - `entropy`     : calculate_entropy
  - `structural`  : counts, ratios, shebang
  - `context`     : danger-in-{string,comment,heredoc} fractions
  - the 10 risk_* scores come from `bash_classifier.core.rules.scoring`
"""
from bash_classifier.core.features.ast_features import AST_NAMES, ast_features
from bash_classifier.core.features.context import danger_text_context
from bash_classifier.core.features.entropy import calculate_entropy
from bash_classifier.core.features.obfuscation import (
    OBFUSCATION_NAMES,
    obfuscation_features,
)
from bash_classifier.core.features.structural import (
    BASH_KEYWORDS,
    EXEC_KEYWORDS,
    command_substitutions,
    comment_ratio,
    count_commands,
    count_functions,
    count_pipes,
    count_redirections,
    count_string_literals,
    count_variables,
    exec_keyword_total,
    keyword_density,
    parameter_substring_expansions,
    shebang_type,
    special_char_ratio,
)
from bash_classifier.core.features.vocab import VOCAB_NAMES, vocab_features
from bash_classifier.core.rules import ALL_CATEGORIES, get_risk_scores

__all__ = [
    "BASH_KEYWORDS",
    "EXEC_KEYWORDS",
    "calculate_entropy",
    "danger_text_context",
    "get_structural_features",
    "AST_NAMES",
    "ast_features",
    "OBFUSCATION_NAMES",
    "obfuscation_features",
    "VOCAB_NAMES",
    "vocab_features",
    # Backwards-compat lowercase helpers (used to be private _ prefixed):
    "_count_commands", "_count_pipes", "_count_variables",
    "_count_functions", "_count_redirections", "_string_literals",
    "_comment_ratio", "_shebang_type", "_danger_text_context",
    "_DANGEROUS_TOKENS_RE",
]


def get_structural_features(content: str, *, include_vocab: bool = False,
                            include_ast: bool = False,
                            include_obfuscation: bool = False) -> list[float]:
    """29-feature vector. Order is frozen — do not reorder.

    `include_vocab=True` appends the 8 vocabulary-class features (`VOCAB_NAMES`);
    `include_ast=True` then appends the 10 AST features (`AST_NAMES`);
    `include_obfuscation=True` then appends the 10 obfuscation features
    (`OBFUSCATION_NAMES`). All default False so the deployed bundle's 29-vector
    (and every already-trained model.pkl) is unchanged. Append order is frozen:
    [29] + vocab(8) + ast(10) + obfuscation(10).
    """
    length = len(content)
    num_lines = content.count("\n")
    features: list[float] = [
        # 1. Base statistical (4)
        float(length),
        float(calculate_entropy(content)),
        float(num_lines),
        float(special_char_ratio(content)),
    ]

    # 2. Risk scores (10) — order matches ALL_CATEGORIES iteration order.
    risk_scores = get_risk_scores(content)
    for cat in ALL_CATEGORIES:
        features.append(risk_scores[f"risk_{cat}"])

    # 3. Micro-indicators (3)
    features.append(float(exec_keyword_total(content)))
    features.append(float(parameter_substring_expansions(content)))
    features.append(float(command_substitutions(content)))

    # 4. Structural depth (7)
    features.append(float(count_commands(content)))
    features.append(float(count_pipes(content)))
    features.append(float(count_variables(content)))
    features.append(float(count_functions(content)))
    features.append(float(count_redirections(content)))
    features.append(float(comment_ratio(content)))
    features.append(float(count_string_literals(content)))

    # 5. Shebang (1)
    features.append(float(shebang_type(content)))

    # 6. Keyword density (1)
    features.append(float(keyword_density(content)))

    # 7. Danger-text context disambiguation (3)
    s_frac, c_frac, h_frac = danger_text_context(content)
    features.append(float(s_frac))
    features.append(float(c_frac))
    features.append(float(h_frac))

    # 8. Experimental vocabulary-class block (8) — appended only on request,
    #    so the frozen 29-vector consumed by deployed models is untouched.
    if include_vocab:
        features.extend(float(x) for x in vocab_features(content))
    if include_ast:
        features.extend(float(x) for x in ast_features(content))

    # 9. Obfuscation block (10) — append-only, opt-in. Distinguishes obfuscated
    #    malware from complex-but-honest scripts (draconian Taglio 4).
    if include_obfuscation:
        features.extend(float(x) for x in obfuscation_features(content))

    return features


# ------------------------------------------------------------------ legacy
# Aliases kept so old code (`_count_commands`, `_DANGEROUS_TOKENS_RE`, …)
# continues to import without changes.
from bash_classifier.core.features.context import (  # noqa: E402
    DANGEROUS_TOKENS_RE as _DANGEROUS_TOKENS_RE,
)
from bash_classifier.core.features.context import (  # noqa: E402
    danger_text_context as _danger_text_context,
)

_count_commands     = count_commands
_count_pipes        = count_pipes
_count_variables    = count_variables
_count_functions    = count_functions
_count_redirections = count_redirections
_string_literals    = count_string_literals
_comment_ratio      = comment_ratio
_shebang_type       = shebang_type
