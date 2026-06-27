import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    # Verify the model pickle against its SHA-256 manifest before loading.
    ENFORCE_MODEL_INTEGRITY: bool = (
        os.getenv("ENFORCE_MODEL_INTEGRITY", "true").lower() in ("1", "true", "yes")
    )


config = Config()
