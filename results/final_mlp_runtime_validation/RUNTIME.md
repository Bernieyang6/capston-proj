# Frozen MLP runtime validation

**PASS on pawpaw.rlogin, Linux x86_64.** The packaged CLI and Python API reproduced the saved development example. The presentation computer has not been identified or verified. If inference will execute elsewhere, verification on that machine requires its identity, an existing authorized transfer and execution route, and a writable staging location. No transfer was needed for this host.

## Package and environment

| Item | Observed |
| --- | --- |
| Repository | `/home/ugrads/majors/ybernie/capston` |
| Archive | `models/final_mlp_v1.tar.gz`, 587959 bytes |
| Archive SHA256 | `4727c4dd095005c90e39d696ca68b1bb0bdc4b9e5aff2bcba14c8cf69cf4bbe9` |
| Manifest SHA256 | `96c636e5683aaccc4baafec2bbfbe61caddee58ac3ea797a9e55e30d3b0ba209` |
| Model SHA256 | `bc7659671f61935666b3bcc4c1aeeb611d352ce877ed4d0263743adc1647457c` |
| Fresh extraction, relative to this report | `extracted/final_mlp_v1/` |
| Existing isolated interpreter | `capston/.venv/bin/python`, CPython 3.12.16 |
| Inference dependencies | numpy 2.5.3, scipy 1.18.1, scikit-learn 1.9.1, threadpoolctl 3.7.0, joblib 1.6.0 |
| Thread settings | OPENBLAS_NUM_THREADS, OMP_NUM_THREADS and MKL_NUM_THREADS all set to 1 |

All three hashes and the archive size matched `results/final_mlp_selection/package.json`. The archive digest was checked before extraction into a newly created directory. The extracted configuration was byte-identical to `configs/final_mlp_v1.json`. The packaged loader verified 62 artifact hashes, 40 inference source hashes, package versions, 160 ordered inputs and ten ordered classes. The bundle contained an MLPClassifier, StandardScaler and DetectorVocabulary. The feature, vocabulary and class sidecars, manifest, portable source, inference requirements and all three example files passed integrity checks. The running interpreter and installed dependency versions matched the frozen configuration. Setup required no installation.

## Example results

| Check | Result |
| --- | --- |
| CLI and API | Both returned `final-mlp-v1` and `cracking` for the single `fox` target |
| Scores | All ten labels in frozen order. Maximum absolute difference from saved scores and between interfaces was 0. Documented tolerances are rtol 1e-12 and atol 1e-14 |
| Intervals in Unix seconds | History [1642509541, 1642509551), target [1642509551, 1642509552), prediction time 1642509552 |
| Evidence | All nine references matched the saved example |
| Feature availability | Current and history counts, parsing and detector information, and all twelve semantic values matched. Both interfaces reported complete-context. The saved reference declares complete-export, as documented |
| Repeatability | Two clean-shell invocations produced distinct output paths and byte-identical CLI predictions |
| Launcher diagnostics | Missing interpreter and missing package paths each produced an explicit error and nonzero exit |

The fixture is a packaged development example. These checks establish inference reproducibility on the named host only.

## Demonstration

Run from any directory on pawpaw.rlogin. The launcher prints the fresh prediction file path.

```bash
/home/ugrads/majors/ybernie/capston/results/final_mlp_runtime_validation/demo.sh
```

The defaults are relative to the launcher. To use another verified installation, set `MLP_PYTHON` to its virtual environment's Python executable, `MLP_PACKAGE` to the extracted package directory, and optionally `MLP_OUTPUT_DIR` to a writable output parent. The launcher creates a unique run directory on every invocation.

## Verification commands and outputs

The fresh-shell test below ran twice. The demo.sh file contains the exact packaged CLI invocation and preflight checks.

```bash
env -i PATH=/usr/bin:/bin /bin/bash --noprofile --norc -c 'cd / && exec /home/ugrads/majors/ybernie/capston/results/final_mlp_runtime_validation/demo.sh'
```

The first run produced [CLI output](runs/run-FSbcuyMv/cli.jsonl). The API comparison below produced [API output](runs/run-FSbcuyMv/api.jsonl) and [check results](checks.json). The second run produced [repeat CLI output](runs/run-1LmKcNxi/cli.jsonl). To repeat the API check, substitute a fresh CLI output path. The checker opens new output files exclusively.

```bash
cd /home/ugrads/majors/ybernie/capston/results/final_mlp_runtime_validation
env -i PATH=/usr/bin:/bin PYTHONPATH=extracted/final_mlp_v1/src \
  OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
  ../../.venv/bin/python -BsP verify_example.py \
  extracted/final_mlp_v1 runs/run-FSbcuyMv/cli.jsonl
cmp runs/run-FSbcuyMv/cli.jsonl runs/run-1LmKcNxi/cli.jsonl
```
