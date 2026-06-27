"""Training-time constants. Touching ANY of these invalidates `model.pkl`."""

SEED = 42

# Names for the 29 structural features. Order is FROZEN — must match the
# order in `bash_classifier.core.features.get_structural_features()`. The
# concatenated TF-IDF + struct ordering is used to derive feature_names.pkl.
STRUCT_NAMES: list[str] = [
    "length", "entropy", "lines", "special",
    "risk_injection", "risk_priv_esc", "risk_env", "risk_persistence",
    "risk_discovery", "risk_network", "risk_exfil", "risk_dos",
    "risk_evasion", "risk_impact",
    "exec_kws", "slices", "expansions",
    "unique_cmds", "pipes", "variables", "functions",
    "redirections", "comment_ratio", "strings",
    "shebang", "keyword_density",
    "danger_in_string", "danger_in_comment", "danger_in_heredoc",
]
