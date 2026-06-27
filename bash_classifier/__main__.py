"""Command-line interface: classify a bash script as safe / unsafe.

    python -m bash_classifier path/to/script.sh
    cat script.sh | python -m bash_classifier
    bash-classifier path/to/script.sh        # when installed (console script)

Prints the prediction as JSON. The deployed two-stage model ships inside the
package (``bash_classifier/data/``), so this works out of the box — no training
step needed.
"""
from __future__ import annotations

import json
import sys


def _load_classifier():
    """Load the deployed two-stage classifier (bundled in the package)."""
    from bash_classifier.models.two_stage import TwoStageClassifier
    return TwoStageClassifier()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    try:
        content = (
            open(argv[0], encoding="utf-8", errors="ignore").read()
            if argv else sys.stdin.read()
        )
    except OSError as e:
        sys.exit(f"error: cannot read input: {e}")
    clf = _load_classifier()
    print(json.dumps(clf.predict(content), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
