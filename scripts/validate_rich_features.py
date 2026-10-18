"""Independently recompute the saved six-configuration results."""
from pathlib import Path
from triage.rich_checks import validate

if __name__ == "__main__":
    print(validate(Path.cwd()))
