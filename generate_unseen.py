"""Top-level CLI shim. Real generator in
`bash_classifier.datasets.unseen_calibration`."""
import json

from bash_classifier.datasets.unseen_calibration import (  # noqa: F401
    UNSEEN_SAMPLES,
    UNSEEN_SEED,
    generate_unseen_dataset,
)

if __name__ == "__main__":
    n = 500
    data = generate_unseen_dataset(n)
    with open("unseen_test.jsonl", "w") as f:
        for entry in data:
            f.write(json.dumps(entry) + "\n")
    print(f"Generated {n} adversarial samples in unseen_test.jsonl (Seed: {UNSEEN_SEED})")
