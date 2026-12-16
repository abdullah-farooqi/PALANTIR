"""Offline model-training workspace. Nothing in here is imported by the backend or shipped in an image."""

import sys
from pathlib import Path

# Training must read captures with the same parser production uses, so import it instead of copying it.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
