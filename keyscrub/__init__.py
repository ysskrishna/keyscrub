"""keyscrub: strip API keys out of LLM traces, spans and logs before they are stored."""
from .core import Hit, Scrubber
from .patterns import DEFAULT_PATTERNS, Pattern

__all__ = ["Scrubber", "Hit", "Pattern", "DEFAULT_PATTERNS"]
__version__ = "1.0.2"
