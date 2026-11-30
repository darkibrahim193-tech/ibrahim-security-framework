"""Shared pytest configuration for the ISF test-suite.

Makes the repository root importable so tests can do
``from plugins import ...`` and ``import main``.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
