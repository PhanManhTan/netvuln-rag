"""Build evaluation datasets and compare LLM-only with RAG."""

from pathlib import Path

_root = Path(__file__).resolve().parent

# Keep imports and python -m evaluation.<command> stable across the source groups.
__path__.extend(str(_root / group) for group in ("datasets", "benchmarks", "scoring", "experiment_tools"))
