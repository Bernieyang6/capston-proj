# Reproduce the AIT-LDS v1.1 evaluation on redbud.rlogin

Run these blocks in the existing VS Code Remote SSH terminal on `redbud.rlogin`. The checkout started at `69132e386713af9c27d9ca4e4132ba6aeaaeef3e`. Use the working tree containing this evaluation's batch adapter, viewer choice and scripts. Python is the checkout's existing 3.12.16 environment.

## Host, storage, and pinned inputs

```bash
set -eu
hostname
test "$(hostname)" = redbud.rlogin
cd /home/ugrads/majors/ybernie/capston
git status --short --branch
git rev-parse --show-toplevel HEAD
df -B1 .
quota -s || true
getfattr -n ceph.dir.rbytes "$HOME"
getfattr -n ceph.quota.max_bytes "$HOME"
du -B1 --max-depth=1 .
du -h --max-depth=1 outputs | sort -hr
find . -type f -printf '%s %p\n' | sort -rn | head -20

rev=4a6aa599a455d6bffc226f48bbc3ee493f546bfa
base="https://raw.githubusercontent.com/ait-aecid/aecid-alert-aggregation/$rev"
dest=data/external/ait_lds_v11
mkdir -p "$dest"
fetch() {
  if [ ! -f "$dest/$2" ]; then
    curl -fLsS --retry 2 --max-time 120 "$1" -o "$dest/$2.part"
    mv "$dest/$2.part" "$dest/$2"
  fi
}
for server in cup onion insect spiral; do
  fetch "$base/data/ossec/ossec_$server.json" "ossec_$server.json"
  fetch "$base/data/aminer/aminer_$server.txt" "aminer_$server.txt"
done
fetch "$base/attacktimes.py" attacktimes.py
fetch https://www.skopik.at/ait/2022_tops.pdf 2022_tops.pdf
sha256sum -c results/ait_lds_v11/SHA256SUMS
sha256sum models/final_mlp_v1/{manifest.json,model.joblib}
```

Audit the raw fields using the shipped extractor. Read the pre-inference mapping before producing any predictions. The evaluation script uses one ordinary batch per server and writes the four CSVs to this results directory. Reruns replace only the generated evaluation tables and import audit.

```bash
export PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
PYTHONPATH=models/final_mlp_v1/src .venv/bin/python -B scripts/audit_lds_import.py
cat results/ait_lds_v11/PROTOCOL.md
PYTHONPATH=src .venv/bin/python -B scripts/evaluate_lds.py
cat results/ait_lds_v11/servers.csv
```

## Regression and evidence checks

```bash
PYTHONPATH=models/final_mlp_v1/src .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_final_mlp.py
PYTHONPATH=src .venv/bin/python -m pytest -q -rs -p no:cacheprovider tests/test_batch_review.py tests/test_ait_ads.py tests/test_pipeline.py tests/test_correlation.py tests/test_phase_review.py
RUN_LDS_VIEWER=1 PYTHONPATH=src .venv/bin/python -m pytest -qs -p no:cacheprovider tests/test_lds_external.py
PYTHONPATH=src .venv/bin/python - <<'PY'
from triage import batch
src, missing = batch.full_sources(batch.server_catalog(
    batch.RAW_DIR / 'ait_ads', batch.RAW_DIR / 'ait_ads_original_exports.tar.gz'))
assert not missing and len(set(src)) == 16
for item in src:
    print(item.name, item.member or item.path)
PY
```

## Presentation viewer

The viewer was launched on the host's loopback port 8502. If it needs restarting, run the following from this checkout on `redbud.rlogin`.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m streamlit run src/triage/viewer.py --server.address 127.0.0.1 --server.port 8502
```

Forward port 8502 in VS Code's Ports panel, then open [Batch alert review](http://127.0.0.1:8502/Batch_alert_review). Select **AIT-LDS v1.1**, leave **cup** selected and click **Analyze alerts**. With filters cleared, open **Show details** on the third card, **incident-13260**, priority score **38/100**. Select **2020-03-04T19:38:27Z · privilege_escalation** and click **View supporting original alert** with supporting alert 1 selected. Wazuh record **7,925** opens. The same card at **19:37:19Z** opens record **7,923** with prediction **service_stop**.

## Cleanup performed once

The four relative paths were `.pytest_cache`, `scripts/__pycache__`, `src/triage/__pycache__` and `tests/__pycache__`. The checkout was initially clean. Checks included `git ls-files` on those paths, the file inventory, tracked references, the host process list and `lsof -w +D` on each directory. There were no open files and no tracked contents. The only project references concerned ignoring or removing caches. The before/after measurement used `du -B1 -s .` immediately around deletion of those four paths. Cleanup is unnecessary to reproduce the evaluation.
