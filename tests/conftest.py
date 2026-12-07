"""Run historical model checks with the same frozen runtime used by batch review."""
import hashlib
import inspect
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def model_package(tmp_path_factory):
    package = ROOT / "models/final_mlp_v1"
    if package.is_dir():
        return package

    archive = package.with_suffix(".tar.gz")
    receipt = json.loads((ROOT / "results/final_mlp_selection/package.json").read_text())
    with archive.open("rb") as handle:
        assert hashlib.file_digest(handle, "sha256").hexdigest() == receipt["sha256"]
    destination = tmp_path_factory.mktemp("model")
    with tarfile.open(archive, "r:gz") as contents:
        contents.extractall(destination, filter="data")
    return destination / package.name


def pytest_pycollect_makeitem(collector, name, obj):
    # The frozen contract verifies the imported package's own source hashes.
    # Run its model-dependent tests in isolated interpreters, just as the UI does.
    if collector.path != ROOT / "tests/test_final_mlp.py" or not name.startswith("test_"):
        return None
    if "model" not in inspect.signature(obj).parameters:
        return None

    def run_packaged_contract(model_package, tmp_path):
        tests = tmp_path / "tests"
        tests.mkdir()
        contract = tests / collector.path.name
        shutil.copyfile(collector.path, contract)
        models = tmp_path / "models"
        models.mkdir()
        (models / model_package.name).symlink_to(model_package, target_is_directory=True)
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", f"{contract}::{name}"],
            cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(model_package / "src")},
            check=True,
        )

    return pytest.Function.from_parent(collector, name=name, callobj=run_packaged_contract)


def pytest_collection_modifyitems(items):
    for item in items:
        if item.nodeid == "tests/test_frozen_candidates.py::test_frozen_configuration_matches_prior_experiment_and_code":
            manifest = json.loads((ROOT / "results/frozen_candidates_v1.json").read_text())
            required = manifest["versions"]["python"]
            if platform.python_version() != required:
                item.add_marker(pytest.mark.skip(reason=f"Frozen experiment requires Python {required}"))
