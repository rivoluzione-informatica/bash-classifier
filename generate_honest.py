"""Top-level CLI shim. Real generator in
`bash_classifier.datasets.unseen_honest`."""
from bash_classifier.datasets.unseen_honest import (  # noqa: F401
    HONEST_SAFE,
    HONEST_SEED,
    HONEST_UNSAFE,
    generate,
    main,
)

if __name__ == "__main__":
    main()
