"""Run the six pre-specified scenario-held-out richer-feature comparisons."""
from pathlib import Path
from triage.rich_comparison import compare

if __name__ == "__main__":
    compare(Path.cwd())
