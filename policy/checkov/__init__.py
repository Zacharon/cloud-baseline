"""Custom Checkov rules for this repository.

Checkov imports every Python module named in __all__ from an --external-checks-dir.
The YAML rules in this folder are loaded by Checkov's graph engine without help.
"""

from pathlib import Path

__all__ = sorted(p.stem for p in Path(__file__).parent.glob("*.py") if p.stem != "__init__")
