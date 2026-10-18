"""Make a new reproduction workspace without replacing completed results.

Copies code and compact references; symlinks large, immutable input artifacts.
Does not extract data, fit models, run tests or modify the source repository.
"""
import argparse
from pathlib import Path
import shutil


def prepare(source, destination):
    source, destination = source.resolve(), destination.resolve()
    if destination.exists() or destination.is_relative_to(source):
        raise ValueError("Choose a nonexistent destination outside the repository")
    destination.mkdir(parents=True)
    for name in ("src", "scripts", "tests"):
        shutil.copytree(source / name, destination / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copytree(source / "results", destination / "results", ignore=shutil.ignore_patterns(
        "aminer_context_comparison.json", "aminer_context_validation.json", "aminer_context_example_audit.json",
        "AMINER_CONTEXT_COMPARISON.md"))
    for name in ("requirements.txt", ".gitignore"):
        shutil.copy2(source / name, destination / name)
    for name in ("data", ".venv"):
        (destination / name).symlink_to(source / name, target_is_directory=True)
    (destination / "outputs").mkdir()
    for name in ("rich_features", "temporal_context"):
        (destination / "outputs" / name).symlink_to(source / "outputs" / name, target_is_directory=True)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(prepare(Path.cwd(), args.destination))
