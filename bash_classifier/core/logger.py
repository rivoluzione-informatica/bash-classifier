import logging
import sys


def setup_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Configures a professional logger with a consistent format."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        # Diagnostics go to stderr so stdout stays clean for program output
        # (e.g. `… | python -m bash_classifier` must emit only the JSON result).
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(level)
    return logger

# Default logger for the package
logger = setup_logger("bash_classifier")
