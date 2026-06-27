class BashClassifierError(Exception):
    """Base exception for bash_classifier."""
    pass

class ModelLoadError(BashClassifierError):
    """Raised when the ML model or vectorizer fails to load."""
    pass

class ProcessingError(BashClassifierError):
    """Raised when file processing or inference fails."""
    pass
