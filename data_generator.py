"""Top-level CLI shim — kept so `python data_generator.py` still works.

The real generator lives in `bash_classifier.datasets.synthetic`.
"""
from bash_classifier.datasets.synthetic import (  # noqa: F401
    ADVANCED_BENIGN,
    ATTACK_PATTERNS,
    GLOBAL_SEED,
    HARD_BENIGN,
    augment_entries,
    generate_dataset,
)
from bash_classifier.datasets.synthetic import (
    __name__ as _mod_name,  # noqa: F401
)

if __name__ == "__main__":
    import json
    data = generate_dataset(15000)
    with open("synthetic_dataset.jsonl", "w") as f:
        for entry in data:
            f.write(json.dumps(entry) + "\n")
    print(f"Generated {len(data)} samples.")
