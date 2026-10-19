"""Prepare an isolated control reproduction; never refit either reference."""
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
        "aminer_control_comparison.json", "aminer_control_allocations.json", "aminer_control_validation.json", "AMINER_CONTEXT_CONTROL.md"))
    for name in ("requirements.txt", ".gitignore"):
        shutil.copy2(source / name, destination / name)
    for name in ("data", ".venv"):
        (destination / name).symlink_to(source / name, target_is_directory=True)
    (destination / "outputs").mkdir()
    for name in ("rich_features", "temporal_context", "aminer_context"):
        (destination / "outputs" / name).symlink_to(source / "outputs" / name, target_is_directory=True)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(prepare(Path.cwd(), args.destination))
