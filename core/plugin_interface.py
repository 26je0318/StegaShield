from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class BasePlugin(ABC):
    """
    Standard interface for every StegaShield plugin.
    """

    @abstractmethod
    def supported_formats(self) -> list[str]:
        """Return the file formats supported by this plugin."""
        pass

    @abstractmethod
    def analyze(self, file_path: Path) -> dict[str, Any]:
        """Perform format-specific forensic analysis."""
        pass

    def embed(self, carrier_path: Path, payload_path: Path, **kwargs) -> Path:
        """Embed a payload. Override if supported."""
        raise NotImplementedError("Embedding is not supported by this plugin.")

    def extract(self, carrier_path: Path, **kwargs) -> Path:
        """Extract a payload. Override if supported."""
        raise NotImplementedError("Extraction is not supported by this plugin.")
