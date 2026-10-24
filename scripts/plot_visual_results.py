"""Render saved capstone results; never fit models or rebuild experiment inputs.

Run from any directory with the plotting dependencies installed:
    .venv/bin/python scripts/plot_visual_results.py
Only results/visual_results/ and results/VISUAL_RESULTS.md are written.
"""
from __future__ import annotations

from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

os.environ.setdefault("MPLCONFIGDIR", "/tmp/capston-matplotlib")
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.ticker import PercentFormatter, StrMethodFormatter
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/visual_results"
TABLES = OUT / "tables"
DURATIONS = ("1", "10", "30", "60")
MODELS = ("logistic_regression", "random_forest", "hist_gradient_boosting")
NAMES = {"logistic_regression": "Logistic Regression", "random_forest": "Random Forest",
         "hist_gradient_boosting": "Histogram gradient boosting"}
COLORS = {"logistic_regression": "#0072B2", "random_forest": "#D55E00",
          "hist_gradient_boosting": "#009E73"}
SEVERITIES = ("low", "medium", "high", "critical", "unknown")
SEVERITY_NAMES = {s: s.title() for s in SEVERITIES} | {"unknown": "Unavailable"}
SEVERITY_COLORS = dict(zip(SEVERITIES, ("#56B4E9", "#B98500", "#D55E00", "#882255", "#999999")))
F1 = "macro_f1_present_classes"
DEV = "Development comparisons • attack-time proxy labels • eight reused scenarios"
SOURCE_FILES = (
    "results/CONTROLLED_EXPERIMENTS.md", "results/completed_window_comparison.json",
    "results/completed_window_validation.json", "results/model_comparison.json",
    "results/model_comparison_validation.json", "results/REFERENCE_INCIDENT_METHODS.md",
    "results/reference_case_adoption.json", "results/reference_case_validation.json",
    "configs/completed_window_protocol.json", "src/triage/viewer.py", "src/triage/summarize.py",
)


def read(path):
    return json.loads((ROOT / path).read_text())


def digest(path):
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def close(actual, expected, message, tolerance=5.01e-7):
    require(abs(actual - expected) <= tolerance, f"{message}: {actual} != {expected}")


def check_metrics(metric, classes):
    """Independently reconcile saved metrics against integer confusion counts."""
    counts = np.asarray(metric["confusion_matrix"], dtype=int)
    require(counts.shape == (len(classes), len(classes)) and (counts >= 0).all(), "Invalid matrix")
    support, predicted = counts.sum(axis=1), counts.sum(axis=0)
    require(int(counts.sum()) == metric["n"], "Matrix / sample-size mismatch")
    require(int(np.trace(counts)) == metric["correct"], "Matrix / correct mismatch")
    scores = []
    for i, name in enumerate(classes):
        row = metric["per_class"][name]
        require(row["support"] == support[i] and row["predicted"] == predicted[i], "Support mismatch")
        if not support[i]:
            require(all(row[k] is None for k in ("precision", "recall", "f1")), "Unsupported must be null")
            continue
        p = counts[i, i] / predicted[i] if predicted[i] else 0.0
        r = counts[i, i] / support[i]
        f = 2 * counts[i, i] / (support[i] + predicted[i])
        for key, value in (("precision", p), ("recall", r), ("f1", f)):
            close(row[key], value, key)
        scores.append(f)
    close(metric[F1], float(np.mean(scores)), "Macro F1")
    close(metric["accuracy"], np.trace(counts) / counts.sum(), "Accuracy", 1e-12)
    return counts


def verify(w, m, a, protocol):
    checks = []
    for result, validation, field in (
        ("completed_window_comparison", "completed_window_validation", "metrics_sha256"),
        ("model_comparison", "model_comparison_validation", "metrics_sha256"),
        ("reference_case_adoption", "reference_case_validation", "adoption_audit_sha256"),
    ):
        v = read(f"results/{validation}.json")
        require(v["validation_passed"], f"Saved validation failed: {validation}")
        require(v[field] == digest(ROOT / f"results/{result}.json"), f"Stale validation: {validation}")
    checks.append("All three saved independent validations pass and match current result SHA-256 hashes")
    require(w["protocol"] == protocol, "Frozen protocol differs from saved run")
    require(w["protocol_sha256"] == digest(ROOT / "configs/completed_window_protocol.json"), "Protocol hash")
    require(protocol["inputs"]["results/model_comparison.json"] == digest(ROOT / "results/model_comparison.json"), "Historical B changed")
    require(w["experiment_b_reuse_validation"]["validation_passed"], "B reuse validation")
    for source in (w, a):
        for path, sha in source["code_sha256"].items():
            require(digest(ROOT / path) == sha, f"Measured implementation changed: {path}")
    for name in MODELS:
        require(protocol["experiment_b"]["models"][name] == m["configuration"][name]["parameters"], "B configuration mismatch")
    checks.append("Frozen protocol, model parameters and measured A/B/reference implementation hashes match")
    classes = m["classes"]
    for d in DURATIONS:
        run = w["experiment_a"][d]
        require(run["classes"] == classes, "Class order changed")
        pooled = check_metrics(run["pooled"], classes)
        fold_sum = sum(check_metrics(f["metrics"], classes) for f in run["folds"])
        require(np.array_equal(pooled, fold_sum), "A folds do not sum to pooled counts")
        close(run["mean_scenario_macro_f1"], np.mean([f["metrics"][F1] for f in run["folds"]]), "A scenario mean", 1e-12)
        scenarios = w["feature_audit"]["durations"][d]["scenarios"]
        require(sum(s["nonempty_by_eligibility"]["labeled"] for s in scenarios.values()) == run["pooled"]["n"], "Audit population mismatch")
        for c in classes:
            require(sum(s["class_support"].get(c, 0) for s in scenarios.values()) == run["pooled"]["per_class"][c]["support"], "Phase audit mismatch")
    for name in MODELS:
        run = m["models"][name]
        pooled = check_metrics(run["pooled"], classes)
        fold_sum = sum(check_metrics(f["models"][name]["metrics"], classes) for f in m["folds"])
        require(np.array_equal(pooled, fold_sum), "B folds do not sum to pooled counts")
        close(run["mean_scenario_macro_f1"], np.mean([f["models"][name]["metrics"][F1] for f in m["folds"]]), "B scenario mean", 1e-12)
        if name != MODELS[0]:
            close(run["delta_pooled_macro_f1_vs_logistic"], run["pooled"][F1] - m["models"][MODELS[0]]["pooled"][F1], "B pooled delta", 1e-12)
            for f in m["folds"]:
                close(run["delta_scenario_macro_f1_vs_logistic"][f["held_out_scenario"]],
                      f["models"][name]["metrics"][F1] - f["models"][MODELS[0]]["metrics"][F1], "Scenario delta", 1e-12)
    require(w["experiment_a"]["1"]["pooled"] == m["models"][MODELS[0]]["pooled"], "A/B 1s reference mismatch")
    checks.append("Every plotted pooled/fold metric independently recomputed from confusion counts; supports, means and differences reconcile")
    # Prediction-level verification is read-only and optional on clean checkouts.
    prediction_checks = {}
    path = ROOT / m["prediction_coverage"]["path"]
    if path.exists():
        require(digest(path) == m["prediction_coverage"]["sha256"], "B prediction hash")
        identities = {name: {} for name in MODELS}
        matrices = {name: np.zeros((len(classes), len(classes)), dtype=int) for name in MODELS}
        idx = {c: i for i, c in enumerate(classes)}
        with path.open() as handle:
            for line in handle:
                row = json.loads(line)
                name = row["model"]
                if name not in MODELS:
                    continue
                identity = (row["scenario"], row["window_start_epoch"])
                require(identity not in identities[name], "Duplicate prediction")
                identities[name][identity] = row["true_proxy_label"]
                matrices[name][idx[row["true_proxy_label"]], idx[row["predicted_label"]]] += 1
        for name in MODELS:
            require(identities[name] == identities[MODELS[0]], "B models have different examples or labels")
            require(np.array_equal(matrices[name], m["models"][name]["pooled"]["confusion_matrix"]), "B prediction matrix")
        prediction_checks["B"] = "Verified identical identities/labels and matrices from saved prediction JSONL"
    else:
        prediction_checks["B"] = "Local predictions absent; use hash-matched saved independent validation"
    for d in DURATIONS:
        run = w["experiment_a"][d]
        path = ROOT / run["predictions_path"]
        if path.exists():
            require(digest(path) == run["predictions_sha256"], "A prediction hash")
            prediction_checks[f"A_{d}s"] = "Saved prediction hash verified"
        else:
            prediction_checks[f"A_{d}s"] = "Local predictions absent; use saved independent validation"
    total = sum(s["cards"] for s in a["scenarios"].values())
    for s in a["scenarios"].values():
        require(sum(s["severity_counts"].values()) == s["cards"], "Severity totals")
        require(sum(s["coverage_counts"].values()) == s["cards"], "Coverage totals")
        for severity, counts in s["legacy_score_by_new_severity"].items():
            require(sum(counts.values()) == s["severity_counts"][severity], "Legacy distribution totals")
    require(total == read("results/reference_case_validation.json")["cases_checked"], "Case total validation")
    example = a["examples"]["high/partial"]
    severity = example["incident_severity"]
    require(sum(severity["severity_counts"].values()) == example["alert_count"], "Example alert total")
    require(severity["unknown_alerts"] == severity["severity_counts"].get("unknown", 0), "Example missingness")
    maximum = next(s for s in reversed(SEVERITIES[:-1]) if severity["severity_counts"].get(s))
    require(maximum == severity["severity"], "Example maximum rule")
    # Inspect the actual local export if available; the audit supplies portable traceability.
    case_path = ROOT / a["scenarios"]["fox_incidents"]["output"]
    case_verified = False
    if case_path.exists():
        with case_path.open() as handle:
            for line in handle:
                case = json.loads(line)
                if case["local_id"] == example["local_id"]:
                    require(case["incident_severity"] == severity, "Export/audit severity mismatch")
                    require(case["legacy_baseline"] == example["legacy_baseline"], "Export/audit legacy mismatch")
                    require(len(case["alerts"]) == example["alert_count"], "Export/audit links mismatch")
                    require(case["alerts"][:3] == example["first_three_alerts"], "Export/audit locator mismatch")
                    case_verified = True
                    break
        require(case_verified, "Example missing from local reference export")
    checks.append("Severity/coverage/legacy frequency totals reconcile; real case maximum and missingness reconcile")
    viewer = (ROOT / "src/triage/viewer.py").read_text()
    require('card.get("risk_score")' in viewer and '"Rule-based score / 100"' in viewer,
            "Viewer changed: review integration status before regenerating report")
    return {"checks": checks, "prediction_checks": prediction_checks,
            "real_case_checked_in_local_export": case_verified, "viewer_still_uses_legacy_score": True}


def table(name, fields, rows):
    with (TABLES / f"{name}.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def chart_data(w, m, a):
    windows = []
    phase_rows = []
    for d in DURATIONS:
        run = w["experiment_a"][d]
        scenarios = w["feature_audit"]["durations"][d]["scenarios"].values()
        alerts = sum(s["alerts_by_eligibility"]["labeled"] for s in scenarios)
        wait_sum = sum(s["labeled_alert_wait_seconds_sum"] for s in scenarios)
        windows.append(dict(window_seconds=int(d), scored_windows=run["pooled"]["n"],
                            supported_phases=sum(p["support"] > 0 for p in run["pooled"]["per_class"].values()),
                            pooled_macro_f1=run["pooled"][F1], mean_scenario_macro_f1=run["mean_scenario_macro_f1"],
                            labeled_alerts=alerts, alert_wait_seconds_sum=wait_sum,
                            observed_alert_weighted_wait_seconds=wait_sum / alerts,
                            training_seconds=run["training_seconds"], prediction_seconds=run["prediction_seconds"]))
        for c in m["classes"]:
            phase_rows.append(dict(phase=c, window_seconds=int(d), **run["pooled"]["per_class"][c]))
    model_rows = [dict(model=name, n=m["models"][name]["pooled"]["n"],
                       pooled_macro_f1=m["models"][name]["pooled"][F1],
                       accuracy=m["models"][name]["pooled"]["accuracy"],
                       delta_f1_vs_lr=m["models"][name]["pooled"][F1] - m["models"][MODELS[0]]["pooled"][F1],
                       historical_training_seconds=m["models"][name]["training_seconds"],
                       historical_prediction_seconds=m["models"][name]["prediction_seconds"]) for name in MODELS]
    scenario_rows = []
    for fold in m["folds"]:
        for name in MODELS[1:]:
            scenario_rows.append(dict(scenario=fold["held_out_scenario"], model=name, n=fold["test_windows"],
                                      lr_macro_f1=fold["models"][MODELS[0]]["metrics"][F1],
                                      alternative_macro_f1=fold["models"][name]["metrics"][F1],
                                      delta_f1=fold["models"][name]["metrics"][F1]-fold["models"][MODELS[0]]["metrics"][F1]))
    severity, coverage = Counter(), Counter()
    scores = {s: Counter() for s in SEVERITIES}
    for scenario in a["scenarios"].values():
        severity.update(scenario["severity_counts"])
        coverage.update(scenario["coverage_counts"])
        for s, frequencies in scenario["legacy_score_by_new_severity"].items():
            scores[s].update({int(k): v for k, v in frequencies.items()})
    for name, rows in (("windows", windows), ("phase_f1_support", phase_rows), ("models", model_rows), ("scenario_differences", scenario_rows)):
        table(name, list(rows[0]), rows)
    table("severity_counts", ["category", "cases"], [{"category": s, "cases": severity[s]} for s in SEVERITIES])
    table("severity_coverage", ["coverage", "cases"], [{"coverage": s, "cases": coverage[s]} for s in ("complete", "partial", "unavailable")])
    table("historical_score_distribution", ["category", "historical_score", "cases"],
          [dict(category=s, historical_score=value, cases=count) for s in SEVERITIES for value, count in sorted(scores[s].items())])
    (TABLES / "real_case_example.json").write_text(json.dumps(a["examples"]["high/partial"], indent=2) + "\n")
    return windows, model_rows, scenario_rows, severity, coverage, scores


def style():
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11, "axes.titlesize": 13,
                         "axes.labelsize": 11, "xtick.labelsize": 10, "ytick.labelsize": 10,
                         "text.color": "#25313A", "axes.labelcolor": "#25313A", "axes.edgecolor": "#B6BCC2",
                         "axes.spines.top": False, "axes.spines.right": False, "grid.color": "#E5E8EB",
                         "grid.linewidth": 0.7, "axes.axisbelow": True, "savefig.facecolor": "white",
                         "svg.fonttype": "none", "svg.hashsalt": "capston-visual-results-v1", "pdf.fonttype": 42})


def title(fig, heading, subtitle):
    fig.suptitle(heading, x=0.04, y=0.985, ha="left", fontsize=19, fontweight="bold")
    # A fixed physical gap works for both short slide figures and tall appendices.
    fig.text(0.04, 0.985 - 0.48 / fig.get_figheight(), subtitle, ha="left", va="top",
             fontsize=10.5, color="#56616B")


def footer(fig, text):
    fig.text(0.04, 0.025, text, fontsize=10, va="bottom", linespacing=1.45)


def save(fig, name, pdf, manifest):
    fig.canvas.draw()
    # Reject out-of-canvas text before saving; visual review additionally checks overlap.
    renderer = fig.canvas.get_renderer()
    bounds = fig.bbox
    outside = []
    # Locator objects can retain labels for ticks outside the visible limits;
    # Matplotlib does not draw those, so they are not clipping failures.
    undrawn_ticks = set()
    for ax in fig.axes:
        for container in ax.containers:
            if isinstance(container, matplotlib.container.BarContainer):
                for bar in container.patches:
                    low, high = sorted(ax.get_ylim() if container.orientation == "vertical" else ax.get_xlim())
                    start = bar.get_y() if container.orientation == "vertical" else bar.get_x()
                    end = start + (bar.get_height() if container.orientation == "vertical" else bar.get_width())
                    require(low <= min(start, end) and max(start, end) <= high,
                            f"Bar clipped by quantitative axis in {name}")
        for axis in (ax.xaxis, ax.yaxis):
            lower, upper = sorted(axis.get_view_interval())
            for tick in axis.get_major_ticks() + axis.get_minor_ticks():
                if not lower <= tick.get_loc() <= upper:
                    undrawn_ticks.update((tick.label1, tick.label2))
    for item in fig.findobj(matplotlib.text.Text):
        if item not in undrawn_ticks and item.get_visible() and item.get_text():
            b = item.get_window_extent(renderer)
            if b.x0 < -2 or b.y0 < -2 or b.x1 > bounds.x1 + 2 or b.y1 > bounds.y1 + 2:
                outside.append(item.get_text())
    require(not outside, f"Text outside {name}: {outside}")
    for extension in ("png", "svg"):
        fig.savefig(OUT / f"{name}.{extension}", dpi=300,
                    metadata={"Date": None} if extension == "svg" else None)
    pdf.savefig(fig)
    manifest.append({"name": name, "size_inches": list(fig.get_size_inches()),
                     "png_dpi": 300, "text_bounds_check": "passed"})
    plt.close(fig)


def window_overview(rows, pdf, manifest):
    fig, axes = plt.subplots(4, 1, figsize=(12, 12), sharex=True,
                             gridspec_kw={"height_ratios": [1.6, 1, 0.75, 1.15]})
    fig.subplots_adjust(left=0.13, right=0.96, top=0.86, bottom=0.14, hspace=0.55)
    title(fig, "What changes when the window changes?", DEV)
    x = np.arange(len(rows))
    ax = axes[0]
    for key, label, offset, color, hatch in (("pooled_macro_f1", "Pooled macro F1", -0.19, COLORS[MODELS[0]], None),
                                            ("mean_scenario_macro_f1", "Mean scenario macro F1", 0.19, "#8FBDD6", "//")):
        bars = ax.bar(x + offset, [r[key] for r in rows], width=0.34, color=color, hatch=hatch, label=label)
        ax.bar_label(bars, labels=[f"{r[key]:.6f}" for r in rows], padding=4, fontsize=10)
    ax.set_ylim(0, 1)
    ax.set_ylabel("Macro F1 (0–1)")
    ax.legend(loc="upper right", frameon=False, ncol=2, fontsize=10)
    ax.set_title("Fixed Logistic Regression procedure; eligible populations change", loc="left")
    for ax, key, label, ceiling in ((axes[1], "scored_windows", "Scored windows", max(r["scored_windows"] for r in rows)*1.3),
                                    (axes[2], "supported_phases", "Supported phases", 12)):
        bars = ax.bar(x, [r[key] for r in rows], color="#67869B", width=0.5)
        ax.bar_label(bars, labels=[f"{r[key]:,}" for r in rows], padding=4)
        ax.set_ylabel(label)
        ax.set_ylim(0, ceiling)
        ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    ax = axes[3]
    bars = ax.bar(x, [r["observed_alert_weighted_wait_seconds"] for r in rows], color="#94723B", width=0.5)
    ax.bar_label(bars, labels=[f"{r['observed_alert_weighted_wait_seconds']:.3f} s" for r in rows], padding=5)
    ax.set_ylabel("Mean observed wait (s)")
    ax.set_ylim(0, max(r["observed_alert_weighted_wait_seconds"] for r in rows)*1.3)
    ax.set_xlabel("Completed, non-overlapping window duration", labelpad=10)
    ax.set_xticks(x, [f"{d} second" if d == "1" else f"{d} seconds" for d in DURATIONS])
    for ax in axes:
        ax.grid(axis="y")
        ax.set_xlim(-0.6, 3.6)
        ax.tick_params(axis="x", labelbottom=True)
    footer(fig, "Model configuration is fixed; evaluated examples and supported-class sets change. This is not a matched-example comparison.\n"
                "Wait = alert-weighted time until scored windows close, using second-resolution timestamps; not model inference runtime.")
    save(fig, "01_window_overview", pdf, manifest)


def phase_heatmap(w, classes, pdf, manifest):
    fig, ax = plt.subplots(figsize=(11, 9))
    fig.subplots_adjust(left=0.26, right=0.86, top=0.85, bottom=0.15)
    title(fig, "Short phases disappear from wider-window evaluation", DEV)
    values = np.array([[w["experiment_a"][d]["pooled"]["per_class"][c]["f1"]
                        if w["experiment_a"][d]["pooled"]["per_class"][c]["support"] else np.nan for d in DURATIONS] for c in classes])
    cmap = plt.colormaps["cividis"].copy()
    cmap.set_bad("#DADDE0")
    im = ax.pcolormesh(np.arange(5) - .5, np.arange(len(classes) + 1) - .5,
                       np.ma.masked_invalid(values), vmin=0, vmax=1, cmap=cmap)
    ax.set_ylim(len(classes) - .5, -.5)
    for i, c in enumerate(classes):
        for j, d in enumerate(DURATIONS):
            support = w["experiment_a"][d]["pooled"]["per_class"][c]["support"]
            text = f"{values[i,j]:.3f}\nn={support:,}" if support else "N/A\nn=0"
            ax.text(j, i, text, ha="center", va="center", fontsize=11,
                    color="white" if support and values[i,j] < .5 else "#20272C")
    ax.set_xticks(range(4), [f"{d} s" for d in DURATIONS])
    ax.set_yticks(range(len(classes)), [c.replace("_", " ") for c in classes])
    ax.set_xlabel("Completed window duration")
    ax.set_xticks(np.arange(-.5, 4, 1), minor=True)
    ax.set_yticks(np.arange(-.5, len(classes), 1), minor=True)
    ax.grid(which="minor", color="white", linewidth=1.2)
    ax.tick_params(which="minor", length=0)
    colorbar = fig.colorbar(im, cax=fig.add_axes([0.9, 0.24, 0.02, 0.5]), label="Phase F1 (0–1)")
    colorbar.solids.set_rasterized(False)
    footer(fig, "Cells show F1 and true-phase support. Gray N/A means no eligible examples, not zero performance.\n"
                "At 60 seconds, four phases have no support; webshell has only one example. Populations differ across columns.")
    save(fig, "02_window_phase_heatmap", pdf, manifest)


def model_overview(rows, pdf, manifest):
    fig, axes = plt.subplots(1, 2, figsize=(13, 6.5))
    fig.subplots_adjust(left=0.08, right=0.97, top=0.8, bottom=0.25, wspace=0.23)
    title(fig, "Changing the model produces only a small pooled-F1 difference", DEV)
    labels = ["Logistic\nRegression", "Random\nForest", "Histogram gradient\nboosting"]
    for ax, key, heading in zip(axes, ("pooled_macro_f1", "accuracy"), ("Pooled macro F1", "Pooled accuracy")):
        bars = ax.bar(range(3), [r[key] for r in rows], width=0.6, color=[COLORS[r["model"]] for r in rows])
        texts = [f"{r[key]:.6f}\nΔ {r['delta_f1_vs_lr']:+.6f}" for r in rows] if key == "pooled_macro_f1" else [f"{r[key]:.2%}" for r in rows]
        ax.bar_label(bars, labels=texts, padding=7, fontsize=11)
        ax.set_ylim(0, 1)
        ax.set_xticks(range(3), labels)
        ax.set_title(heading, loc="left")
        ax.grid(axis="y")
        if key == "accuracy":
            ax.yaxis.set_major_formatter(PercentFormatter(1))
        else:
            ax.set_ylabel("Macro F1 (0–1)")
    footer(fig, f"Identical {rows[0]['n']:,} one-second examples, 21 counts and eight held-out scenario folds; each model uses its fixed configuration.\n"
                "Δ = F1 difference from Logistic Regression, in F1 units (not percent). Both absolute axes start at zero.\n"
                "Reused Experiment B measurements: October 15, 2026; independently validated October 24. No new fits.")
    save(fig, "03_model_overview", pdf, manifest)


def scenario_consistency(rows, m, pdf, manifest):
    fig, axes = plt.subplots(1, 2, figsize=(14, 7.5), sharey=True, sharex=True)
    fig.subplots_adjust(left=0.2, right=0.97, top=0.83, bottom=0.2, wspace=0.2)
    title(fig, "Both alternative models lose in Harrison and Santos", DEV)
    folds = m["folds"]
    all_deltas = [r["delta_f1"] for r in rows]
    extent = max(abs(v) for v in all_deltas) * 1.55
    for ax, name, marker in zip(axes, MODELS[1:], ("o", "D")):
        subset = [r for r in rows if r["model"] == name]
        values = [r["delta_f1"] for r in subset]
        y = np.arange(len(values))
        ax.axvline(0, color="#35434D", linewidth=1.3)
        ax.hlines(y, 0, values, color=COLORS[name], linewidth=2)
        ax.scatter(values, y, color=COLORS[name], marker=marker, s=60, zorder=3)
        for i, delta in enumerate(values):
            ax.annotate(f"{delta:+.6f}", (delta, i), xytext=(8 if delta >= 0 else -8, 0),
                        textcoords="offset points", va="center", ha="left" if delta >= 0 else "right", fontsize=10)
        ax.set_xlim(-extent, extent)
        ax.set_title(NAMES[name], color=COLORS[name], loc="left")
        ax.set_xlabel("Macro-F1 difference vs LR (F1 units)")
        ax.grid(axis="x")
    axes[0].set_yticks(range(len(folds)), [f"{f['held_out_scenario']}  (n={f['test_windows']:,})" for f in folds])
    axes[0].invert_yaxis()
    footer(fig, "Right of zero = higher macro F1 than Logistic Regression; left = lower. Shared, explicitly signed difference scale.\n"
                "Same examples within each scenario; supported-class sets differ across scenarios. These are eight reused scenario splits,\n"
                "not interchangeable independent replications. No confidence intervals or significance claims.")
    save(fig, "04_model_scenario_consistency", pdf, manifest)


def confusion_panels(runs, classes, filename, heading, pdf, manifest):
    # Square, generously sized panels; abbreviated axis names have a shared key.
    fig = plt.figure(figsize=(17, 15))
    gs = fig.add_gridspec(2, 2, left=0.15, right=0.91, top=0.87, bottom=0.18, hspace=0.62, wspace=0.55)
    title(fig, heading, DEV + " • pooled held-out predictions")
    short = ["cracking", "dirb", "dnsteal", "net scan", "priv esc", "rev shell", "svc scan", "svc stop", "webshell", "wpscan"]
    cmap = plt.colormaps["cividis"].copy()
    cmap.set_bad("#DADDE0")
    for panel, (label, metric, key, color) in enumerate(runs):
        ax = fig.add_subplot(gs[panel // 2, panel % 2])
        counts = np.asarray(metric["confusion_matrix"])
        support = counts.sum(axis=1)
        normalized = np.divide(counts, support[:, None], out=np.full(counts.shape, np.nan), where=support[:, None] > 0)
        im = ax.pcolormesh(np.arange(len(classes) + 1) - .5, np.arange(len(classes) + 1) - .5,
                           np.ma.masked_invalid(normalized), vmin=0, vmax=1, cmap=cmap)
        ax.set_ylim(len(classes) - .5, -.5)
        for i in range(len(classes)):
            for j in range(len(classes)):
                if support[i]:
                    value = normalized[i, j]
                    # One decimal percent prevents nonzero cells rounding to an apparent zero.
                    text = "0" if counts[i, j] == 0 else ("<0.1" if value < .001 else f"{100*value:.1f}")
                    ax.text(j, i, text, ha="center", va="center", fontsize=8.5,
                            color="white" if value < .5 else "#20272C")
            if not support[i]:
                ax.text(4.5, i, "N/A — no true-class support", ha="center", va="center", fontsize=10)
        ax.set_xticks(range(len(classes)), short, rotation=45, ha="right", rotation_mode="anchor")
        ax.set_yticks(range(len(classes)), [f"{s}  n={n:,}" for s, n in zip(short, support)])
        ax.set_xlabel("Predicted phase")
        ax.set_ylabel("True phase / support")
        ax.set_title(f"{label}  •  N={metric['n']:,}", loc="left", color=color, pad=10)
        table(f"confusion_{key}", ["true_phase", "support"] + classes,
              [{"true_phase": c, "support": int(support[i]), **{pred: int(counts[i, j]) for j, pred in enumerate(classes)}} for i, c in enumerate(classes)])
        table(f"confusion_{key}_row_normalized", ["true_phase", "support"] + classes,
              [{"true_phase": c, "support": int(support[i]), **{pred: float(normalized[i, j]) if support[i] else None for j, pred in enumerate(classes)}} for i, c in enumerate(classes)])
    if len(runs) == 3:
        ax = fig.add_subplot(gs[1, 1])
        ax.axis("off")
        ax.text(0, .85, "How to read these matrices", fontsize=16, fontweight="bold")
        ax.text(0, .73, "Each supported row sums to 100% before rounding.\n"
                "The diagonal shows recall for that true phase.\n"
                "Off-diagonal cells show where errors go.\n\n"
                "Identical 8,020 examples across all three models.\n"
                "All panels use the same ten-class order and scale.\n"
                "Exact integer counts are in companion CSV tables.", va="top", fontsize=13, linespacing=1.6)
    colorbar = fig.colorbar(im, cax=fig.add_axes([0.935, 0.3, 0.012, 0.46]), format=PercentFormatter(1), label="Share of true-class row (0–100%)")
    colorbar.solids.set_rasterized(False)
    footer(fig, "Cell annotations are percentages; zero means no predictions in that cell. Gray rows are unsupported, not failed performance.\n"
                "net scan = network_scans; priv esc = privilege_escalation; rev shell = reverse_shell; svc scan = service_scans; svc stop = service_stop.\n"
                "Common class order and 0–1 color mapping in both experiments. Full phase names and raw counts are in tables/confusion_*.csv.")
    save(fig, filename, pdf, manifest)


def severity_figure(severity, coverage, scores, pdf, manifest):
    fig = plt.figure(figsize=(15, 10))
    gs = fig.add_gridspec(2, 10, left=.08, right=.97, top=.84, bottom=.19, hspace=.65, wspace=1.1)
    title(fig, "Adopted case severity and the historical numeric score", "12,404 existing candidate groups • separate reference export • no analyst ranking ground truth")
    ax = fig.add_subplot(gs[0, :5])
    bars = ax.barh(range(5), [severity[s] for s in SEVERITIES], color=[SEVERITY_COLORS[s] for s in SEVERITIES])
    ax.bar_label(bars, labels=[f"{severity[s]:,}" for s in SEVERITIES], padding=5)
    ax.set_yticks(range(5), [SEVERITY_NAMES[s] for s in SEVERITIES])
    ax.invert_yaxis()
    ax.set_xlim(0, max(severity.values())*1.2)
    ax.set_xlabel("Candidate cases")
    ax.set_title("Maximum known linked-alert severity", loc="left")
    ax.grid(axis="x")
    ax.xaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    ax = fig.add_subplot(gs[0, 6:])
    statuses = ("complete", "partial", "unavailable")
    bars = ax.barh(range(3), [coverage[s] for s in statuses], color=["#0072B2", "#B98500", "#999999"])
    total = sum(coverage.values())
    ax.bar_label(bars, labels=[f"{coverage[s]:,} ({coverage[s]/total:.1%})" for s in statuses], padding=5)
    ax.set_yticks(range(3), [s.title() for s in statuses])
    ax.invert_yaxis()
    ax.set_xlim(0, max(coverage.values())*1.45)
    ax.set_title("Severity input coverage", loc="left")
    ax.set_xlabel("Candidate cases")
    ax.grid(axis="x")
    ax.xaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    for i, s in enumerate(SEVERITIES):
        ax = fig.add_subplot(gs[1, i*2:(i+1)*2])
        values = sorted(scores[s])
        if severity[s]:
            ax.bar(values, [scores[s][v]/severity[s] for v in values], width=1.8, color=SEVERITY_COLORS[s])
            range_label = f"Range {min(values)}–{max(values)}"
        else:
            range_label = "No distribution"
            ax.set_facecolor("#F2F3F4")
            ax.text(.5, .5, "No observed cases", transform=ax.transAxes, ha="center", fontsize=10)
        ax.set_title(f"{SEVERITY_NAMES[s]}\nn={severity[s]:,}\n{range_label}", fontsize=11)
        ax.set_xlim(0, 100)
        ax.set_ylim(0, 1)
        ax.set_xticks([0, 50, 100])
        ax.set_xlabel("Historical score")
        ax.yaxis.set_major_formatter(PercentFormatter(1, decimals=0))
        ax.grid(axis="y")
        if i == 0:
            ax.set_ylabel("Share within new category")
    footer(fig, "Bottom: exact historical score frequencies, normalized within each new category; shared scales. No new numeric score is calculated.\n"
                "Complete = all linked severities known; partial = maximum of known inputs only; unavailable = none known. Unknown never becomes Low.\n"
                "Changed ordering and ties do not establish better ranking. The current viewer still displays and sorts by the legacy numeric score.")
    save(fig, "07_incident_severity_legacy", pdf, manifest)


def case_figure(example, pdf, manifest):
    fig, axes = plt.subplots(1, 2, figsize=(13, 7), gridspec_kw={"width_ratios": [1, 1.35]})
    fig.subplots_adjust(left=.11, right=.96, top=.82, bottom=.24, wspace=.28)
    title(fig, f"Measured case: {example['local_id']}", "Actual saved reference case • 204 linked alerts • unconfirmed candidate • not an illustrative example")
    severity = example["incident_severity"]
    counts = severity["severity_counts"]
    bars = axes[0].barh(range(5), [counts.get(s, 0) for s in SEVERITIES], color=[SEVERITY_COLORS[s] for s in SEVERITIES])
    axes[0].bar_label(bars, padding=5)
    axes[0].set_yticks(range(5), [SEVERITY_NAMES[s] if s != "unknown" else "Unknown input" for s in SEVERITIES])
    axes[0].invert_yaxis()
    axes[0].set_xlim(0, max(counts.values())*1.2)
    axes[0].set_xlabel("Contributing linked alerts")
    axes[0].grid(axis="x")
    axes[1].axis("off")
    axes[1].text(0, .95, f"{severity['severity'].title()} / {severity['coverage']}", fontsize=24, weight="bold", color=SEVERITY_COLORS[severity["severity"]])
    axes[1].text(0, .8, f"Maximum of {severity['known_alerts']:,} known alert severities.\n{severity['unknown_alerts']:,} alerts have no severity; they remain missing.\n"
                  "An unknown alert could change the maximum.\n\n"
                  f"Historical score: {example['legacy_baseline']['risk_score']} / 100 (preserved)\n"
                  "No conversion from High to a numeric risk score.\n\n"
                  "Also missing: confirmed disposition, business impact,\n"
                  "asset criticality, confidence and analyst priority.", va="top", fontsize=12, linespacing=1.5)
    locator = example["first_three_alerts"][0]["evidence_locator"]
    footer(fig, f"Trace: {locator['card_file']} → {locator['incident_id']}\n"
                f"Evidence index {locator['evidence_index']} → {locator['source_file']}, source_record={locator['source_record']} (saved locator).\n"
                "Full evidence references, fingerprints and source hash: tables/real_case_example.json. Example selected by severity/coverage, not success.")
    save(fig, "08_traceable_case", pdf, manifest)


def professor_overview(windows, models, severity, coverage, pdf, manifest):
    fig = plt.figure(figsize=(16, 9))
    gs = fig.add_gridspec(2, 3, left=.06, right=.97, top=.82, bottom=.15, height_ratios=[1.3, 1], wspace=.3, hspace=.4)
    title(fig, "Capstone results: completed comparisons, unfinished viewer integration", DEV)
    ax = fig.add_subplot(gs[0, 0])
    bars = ax.bar(range(4), [r["pooled_macro_f1"] for r in windows], color=COLORS[MODELS[0]], width=.55)
    ax.bar_label(bars, labels=[f"{r['pooled_macro_f1']:.3f}" for r in windows], padding=4)
    ax.set_xticks(range(4), [f"{r['window_seconds']} s\nn={r['scored_windows']:,}" for r in windows])
    ax.set_ylim(0, 1)
    ax.set_ylabel("Pooled macro F1 (0–1)")
    ax.set_title("A · Change the observation window", loc="left")
    ax.grid(axis="y")
    ax = fig.add_subplot(gs[0, 1])
    bars = ax.bar(range(3), [r["pooled_macro_f1"] for r in models], color=[COLORS[r["model"]] for r in models], width=.55)
    ax.bar_label(bars, labels=[f"{r['pooled_macro_f1']:.6f}" for r in models], padding=4)
    ax.set_xticks(range(3), ["Logistic\nRegression", "Random\nForest", "Histogram\nboosting"])
    ax.set_ylim(0, 1)
    ax.set_title("B · Change the model", loc="left")
    ax.grid(axis="y")
    ax = fig.add_subplot(gs[0, 2])
    bars = ax.barh(range(5), [severity[s] for s in SEVERITIES], color=[SEVERITY_COLORS[s] for s in SEVERITIES])
    ax.bar_label(bars, labels=[f"{severity[s]:,}" for s in SEVERITIES], padding=4)
    ax.set_yticks(range(5), [SEVERITY_NAMES[s] for s in SEVERITIES])
    ax.invert_yaxis()
    ax.set_xlim(0, max(severity.values())*1.2)
    ax.set_title("Reference severity · Separate export", loc="left")
    ax.set_xlabel("Candidate cases")
    ax.grid(axis="x")
    notes = [
        ("Window duration changes the population", f"Supported phases: {' → '.join(str(r['supported_phases']) for r in windows)}.\n"
         f"Mean observed wait: {windows[0]['observed_alert_weighted_wait_seconds']:.2f} → {windows[-1]['observed_alert_weighted_wait_seconds']:.2f} seconds.\n"
         "Fixed LR configuration; different eligible windows.\nThis does not isolate a matched-example effect."),
        ("No consistent model winner", f"Identical {models[0]['n']:,} one-second examples.\n"
         f"RF pooled-F1 difference: {models[1]['delta_f1_vs_lr']:+.6f}.\n"
         "Both alternatives lose in Harrison and Santos.\nRetain one-second LR as the reference."),
        ("Rule adopted; UI replacement unfinished", "Severity = maximum known linked-alert category.\n"
         f"Coverage: {coverage['complete']:,} complete; {coverage['partial']:,} partial;\n{coverage['unavailable']:,} unavailable. No invented risk score.\n"
         "Viewer still uses the legacy numeric score."),
    ]
    for i, (heading, body) in enumerate(notes):
        ax = fig.add_subplot(gs[1, i])
        ax.axis("off")
        ax.text(0, .95, heading, weight="bold", fontsize=12, va="top")
        ax.text(0, .76, body, fontsize=11, va="top", linespacing=1.6)
    footer(fig, "Macro F1 gives each supported phase equal weight when summarizing precision and recall. Higher is better; 1 is perfect.\n"
                "These are development results with time-based proxy labels, not verified maliciousness, attack probability or validated incident ranking.")
    save(fig, "00_professor_overview", pdf, manifest)


def report(windows, models, severity, coverage, example, verification):
    window_table = "\n".join(f"| {r['window_seconds']} s | {r['scored_windows']:,} | {r['supported_phases']} | {r['pooled_macro_f1']:.6f} | {r['mean_scenario_macro_f1']:.6f} | {r['observed_alert_weighted_wait_seconds']:.3f} s |" for r in windows)
    model_table = "\n".join(f"| {NAMES[r['model']]} | {r['pooled_macro_f1']:.6f} | {r['delta_f1_vs_lr']:+.6f} | {r['accuracy']:.4%} | {r['historical_training_seconds']:.3f} s | {r['historical_prediction_seconds']:.6f} s |" for r in models)
    panels = [
        ("00_professor_overview", "Professor overview"), ("01_window_overview", "Window overview"),
        ("02_window_phase_heatmap", "Phase F1 and support"), ("03_model_overview", "Model overview"),
        ("04_model_scenario_consistency", "Model consistency"), ("07_incident_severity_legacy", "Severity and old scores"),
        ("08_traceable_case", "Actual case example"), ("05_window_confusion_matrices", "Window confusion matrices"),
        ("06_model_confusion_matrices", "Model confusion matrices"),
    ]
    def embed(name, alt):
        return f"![{alt}](visual_results/{name}.png)\n\n[Vector SVG](visual_results/{name}.svg)"
    images = {n: embed(n, label) for n, label in panels}
    locator = example["first_three_alerts"][0]["evidence_locator"]
    checks = "\n".join(f"- {c}." for c in verification["checks"])
    case_check = ("The matching local reference-export record was also inspected during this generation."
                  if verification["real_case_checked_in_local_export"] else
                  "The local reference export is absent; this generation relies on the hash-matched saved audit and independent validation.")
    text = f"""# Visual results: controlled ML comparisons and incident severity

Prepared from the saved results at Git `{verification['git_head'][:12]}`. **Development comparisons on eight previously used scenarios, using attack-time proxy labels.** No models were retrained, no configurations were changed, and no original experiment result was overwritten.

## Compact professor overview

{images['00_professor_overview']}

- **Window experiment completed:** the fixed Logistic Regression procedure scores progressively different populations at 1/10/30/60 seconds. Pooled macro F1 falls overall, short-phase coverage disappears, and observation waiting time rises. This is not a matched-example comparison.
- **Model experiment completed:** all three models use the same 8,020 one-second examples. Random Forest's pooled macro-F1 difference is **{models[1]['delta_f1_vs_lr']:+.6f}**; histogram boosting's is **{models[2]['delta_f1_vs_lr']:+.6f}**. Both alternatives regress on Harrison and Santos. The evidence supports retaining one-second LR as the reference, not a blanket model replacement.
- **Reference severity export completed; incident-card integration unfinished:** severity is the **maximum known linked-alert severity**. The separate export has {sum(severity.values()):,} cases. The current viewer still displays, filters and sorts using legacy `risk_score` / `risk_level`. The risk-score replacement is **not complete**, and improved incident ranking has not been demonstrated.

For presenting: the overview above is a single 16:9 figure. [Download the complete figure booklet (vector PDF)](visual_results/FIGURE_BOOKLET.pdf); its first page is the overview, followed by focused plots and the confusion-matrix appendix.

## Reading the metrics and controls

**Precision** asks how often a predicted phase is correct. **Recall** asks how much of a true phase is recovered. **F1** balances these two; **macro F1** gives each phase with positive true support equal weight, rather than letting the most common phase dominate. Its scale is 0–1, with 1 perfect. A class with no true examples has unknown performance and is excluded from this historical macro-F1 definition; it is never plotted as a measured zero. Pooled F1 is computed from all held-out predictions. Mean scenario F1 is the unweighted average of the eight scenario macro scores, which can involve different supported-class sets. Accuracy is the fraction of correctly classified examples and is sensitive to the class mix.

Both experiments hold out a whole scenario at a time, including both sources. The original 21 count features, training-only balancing, seed 0 and fixed configurations are preserved. LR uses log1p counts and a scaler fitted on training scenarios only (C=1, lbfgs, max_iter=5000). RF uses raw counts, 200 trees, depth 12 and minimum leaf size 2. Histogram boosting uses raw counts, 100 iterations, 15 leaves, learning rate 0.1, minimum leaf size 20, L2=1 and no early stopping. See the [frozen protocol](../configs/completed_window_protocol.json) for all parameters and input hashes. “Fixed” means fixed procedure/configuration, with a separate fit for each training fold and duration, not identical fitted coefficients.

Labels indicate containment in attack-time intervals, not independently verified alert maliciousness. Unmatched windows are excluded, never labeled benign. These reused scenarios are development evidence, not an untouched final evaluation. Neither phase F1 nor scenario differences establish attack probability, benign false-positive rates, analyst utility or incident-ranking quality. Nearby windows are dependent; the eight scenarios are not interchangeable independent replications. No confidence intervals or significance claims are invented.

## 1. What changes with the time window?

{images['01_window_overview']}

| Completed window | Scored windows | Supported phases | Pooled macro F1 | Mean scenario F1 | Observed mean wait |
| --- | ---: | ---: | ---: | ---: | ---: |
{window_table}

Only complete, nonempty windows wholly inside one labeled interval enter evaluation. Wider disjoint windows compress bursts and remove short/boundary-crossing phases. The 10-second mean scenario F1 rises while pooled F1 falls slightly; these summarize different weighting schemes. The original ten-class macro denominator shrinks to nine, nine and six supported classes. **The model/configuration is controlled, but the evaluated examples and supported-class sets change.** These differences cannot be interpreted as pure model gains on matched examples.

The bottom panel is **observation waiting time**, computed as the sum of alert-count-weighted `(window end − observed second)` over scored windows, divided by the number of alerts in those windows. It is not averaged equally across scenarios or windows. Second-resolution timestamps make the 1-second mean exactly 1 second. A window closes after its full duration from the left boundary; an alert waits up to that duration. Subsecond arrivals, ingestion lag and scheduling overhead were not measured. Model inference runtime is separate; saved batch prediction totals are retained in [windows.csv](visual_results/tables/windows.csv) and are not online latency estimates.

{images['02_window_phase_heatmap']}

Gray **N/A** cells expose missing evaluation support. `service_stop` disappears at 10 seconds; at 60 seconds, `privilege_escalation`, `reverse_shell` and `wpscan` also disappear. The 60-second `webshell` row has one example and measured F1=0. Small support makes seemingly strong cells fragile: 30-second `wpscan` has F1=1 on only two windows. These are descriptive results, not confidence estimates. [Exact phase values and support](visual_results/tables/phase_f1_support.csv).

This experiment is about completed disjoint observation windows. It is different from the earlier trailing-history experiment, which uses past counts to predict a one-second target; gains from that representation cannot be transferred to wider disjoint targets.

## 2. What changes with the model?

{images['03_model_overview']}

| Model | Pooled macro F1 | F1 difference from LR | Accuracy | Historical fit total | Historical predict total |
| --- | ---: | ---: | ---: | ---: | ---: |
{model_table}

Experiment B uses identical one-second examples, labels, feature columns and scenario folds. Both absolute metric panels start at zero. Differences are in **F1 units**, not relative percentages; RF's +0.003445 is 0.3445 percentage points if expressed on a percentage scale. RF's accuracy is lower than LR's by {(models[0]['accuracy']-models[1]['accuracy'])*100:.4f} percentage points. The tiny pooled-F1 difference alone does not support replacing LR.

**Historical timing source:** `results/model_comparison.json`, measured **October 15, 2026**, committed as `b183ecf` (`2026-10-15T06:18:34-04:00`), and reused after independent validation on October 24. The [controlled-experiment report](CONTROLLED_EXPERIMENTS.md#b-fixed-one-second-window-different-models) explicitly documents this reuse. Fit totals sum the eight folds, including model construction, training preprocessing and weights; prediction totals include test transformation and batch prediction. Loading, metric scoring and serialization are excluded. These were single wall-clock measurements on a shared host, not controlled speed benchmarks, and were not measured in the new A run. No timings above were rerun for plotting.

{images['04_model_scenario_consistency']}

Both alternative models improve scenario macro F1 in six scenarios and lose in **Harrison and Santos**. The zero line makes these reversals explicit; the axis is a signed difference scale. The scenarios have different supports and class mixes, so six wins out of eight is a descriptive count, not a significance test. [Full-precision scenario scores and differences](visual_results/tables/scenario_differences.csv).

## 3. What severity rule was actually adopted?

{images['07_incident_severity_legacy']}

The separate reference exporter implements an offline case/linked-alert/observable representation inspired by TheHive, with Kaspersky EDR Expert's **maximum linked-alert severity** aggregation. The project reuses its existing Wazuh normalization: levels 0–3 Low, 4–7 Medium, 8–11 High and 12–15 Critical. Those thresholds are a project convention, not a vendor equivalence claim. See [the recorded method and source documentation](REFERENCE_INCIDENT_METHODS.md).

The adopted order is `Low < Medium < High < Critical`. Repeated Low alerts cannot raise severity. There is **no invented 0–100 replacement score**, probability, volume bonus, technique bonus or inferred analyst priority. Missing inputs require an explicit adaptation: take the maximum of known categories, label it partial if some inputs are absent, and leave severity null if none are known. Partial severity is only an observed maximum; an unknown alert could change it.

There are **{coverage['complete']:,} complete**, **{coverage['partial']:,} partial**, and **{coverage['unavailable']:,} unavailable** assessments. Critical is retained in the chart with zero observed cases. All 54,973 missing-severity alerts are AMiner records in this saved export; their detector confidence is not substituted for severity. The lower panels show exact historical-score frequencies within each new category on common scales. The legacy score overlaps categories (for example, Medium reaches 68 and High starts at 42), and maximum aggregation creates ties. **Changed ordering is not evidence of better ranking.** Unavailable cases are unscored, not demonstrated low-priority cases.

The counts refer to 12,404 existing bounded 15-minute candidate groups and 2,655,236 retained alert links after historical exact deduplication. The reference projection preserves those groups and historical scores. It neither redefines the ML examples nor establishes that a candidate group is a confirmed incident. [Category counts](visual_results/tables/severity_counts.csv), [coverage counts](visual_results/tables/severity_coverage.csv), [historical-score frequencies](visual_results/tables/historical_score_distribution.csv).

## One real, traceable case

{images['08_traceable_case']}

`{example['local_id']}` has **137 Low + 46 Medium + 2 High + 19 unknown = 204 linked alerts**. Its maximum known category is **High**, with **partial** coverage (185 known, 19 unknown). Its historical score remains **70/100**. Disposition, business impact, asset criticality, confidence and analyst priority are null. It is an unconfirmed candidate, not a verified successful detection.

This measured case was saved in `reference_case_adoption.json → examples → high/partial`, selected deterministically by severity/coverage combination. It was not chosen to prove ranking success. {case_check} The three saved alert locators are examples of traceability, not an exhaustive account of the contributing severities.

- Original card: `{locator['card_file']}`, incident `{locator['incident_id']}`.
- Card-file SHA-256: `{locator['card_file_sha256']}`.
- First retained locator: evidence index `{locator['evidence_index']}`, `{locator['source_file']}`, saved `source_record={locator['source_record']}` (a record locator, not an asserted line number).
- Evidence reference: `{locator['evidence_ref']}`.
- Reference output: `outputs/reference_cases_reviewed/fox_cases.jsonl`, `local_id={example['local_id']}`.
- [Portable audit excerpt with full references and fingerprints](visual_results/tables/real_case_example.json). Full raw outputs are Git-ignored; the committed audit keeps this trace available in a clean checkout.

## Completed work versus unfinished integration

| Area | Current state | Remaining boundary |
| --- | --- | --- |
| Controlled window experiment A | Completed, saved, independently validated; figures read those results | Populations change; new untouched scenarios are needed for confirmatory evaluation |
| Controlled model experiment B | Completed historical measurements, independently validated for reuse | Small aggregate differences and scenario reversals do not establish a consistent winner |
| Reference case/severity export | Completed separately under `outputs/reference_cases_reviewed/*_cases.jsonl`; maximum-known rule and missingness validated | Offline projection, not a native TheHive deployment or full product integration |
| Incident-card viewer and normal scoring path | **Still legacy numeric scoring** | `viewer.py` loads legacy card arrays, sorts by `risk_score`, filters by `risk_level` and displays “Rule-based score / 100”; `summarize.py` still computes the historical formula |
| Ranking usefulness / calibrated risk | **Not established** | Needs analyst dispositions, priorities/outcomes and appropriate held-out evaluation; phase classification does not supply these labels |

The next integration task is to wire the reference categorical severity and complete/partial/unavailable coverage into the card/viewer data path, retaining historical scores only as an explicitly labeled comparator. Unknown cases must remain visible. That integration was not performed by this plotting task. **Do not describe the risk-score replacement as complete.** Current implementation: [reference adapter](../src/triage/reference_cases.py), [viewer](../src/triage/viewer.py), [legacy summarizer](../src/triage/summarize.py).

## Appendix: confusion matrices

{images['05_window_confusion_matrices']}

{images['06_model_confusion_matrices']}

Rows are true proxy phases and columns are predicted phases, in the same ten-class order throughout. Each supported row sums to 100% before display rounding. The diagonal is recall; off-diagonal cells identify confusions. Color always maps 0–1; annotations display percentages. A literal zero is a count of zero; a positive share smaller than 0.1% is labeled `<0.1`. Gray rows are N/A and remain present in the class order. True-class supports appear alongside every row. Window matrices compare changing populations; model matrices compare identical examples.

The most common phase (`dirb`) is classified well while several short/rare phases remain weak. Inspecting the rows prevents the strong common phase or an aggregate score from hiding those failures. Exact integer counts and unrounded row proportions are saved separately in [the tables directory](visual_results/tables/): `confusion_window_1s.csv`, `confusion_window_10s.csv`, `confusion_window_30s.csv`, `confusion_window_60s.csv`, and `confusion_model_*.csv`. Files ending `_row_normalized.csv` store proportions; unsupported entries are empty, never zeros.

## Reproduction, provenance and verification

Install plotting dependencies once into your chosen environment: `.venv/bin/python -m pip install -r requirements-visual.txt`. The existing project environment already supplies NumPy. Then, from the repository root, regenerate every figure, companion table, booklet and this document with **one command**:

```bash
.venv/bin/python scripts/plot_visual_results.py
```

On the current quota-limited host, Matplotlib dependencies were installed under `/tmp/capston-visual-deps`; the equivalent one-command invocation is:

```bash
PYTHONPATH=/tmp/capston-visual-deps .venv/bin/python scripts/plot_visual_results.py
```

The script reads committed machine-readable artifacts directly, computes display summaries from saved counts, and checks them before rendering. It does not import or invoke training code. It writes only `results/visual_results/` and `results/VISUAL_RESULTS.md`; rerunning replaces those derived presentation artifacts. Original results, predictions, frozen configurations, exports and experiment code are preserved. PNGs are 300 dpi; SVGs retain editable vector text; the booklet is vector PDF. No synthetic measurements or illustrative severity examples are used.

{checks}
- Available local B predictions were checked for identical example identities/labels across models and for agreement with plotted matrices; available A prediction hashes were checked. These optional checks are recorded explicitly if local Git-ignored files are absent.
- Every saved chart checks text bounds before export. See [visual review](visual_results/VISUAL_REVIEW.md) for the separate rendered inspection of every figure.
- [Machine-readable verification and provenance](visual_results/verification.json) records input SHA-256 hashes, current Git state, plotting versions, optional local checks and output dimensions. [Chart-ready CSV tables](visual_results/tables/) expose all plotted values, counts and differences.

Primary saved evidence: [controlled-experiment methods](CONTROLLED_EXPERIMENTS.md), [A results](completed_window_comparison.json), [A validation](completed_window_validation.json), [B results](model_comparison.json), [B validation](model_comparison_validation.json), [reference method](REFERENCE_INCIDENT_METHODS.md), [adoption audit](reference_case_adoption.json), [reference validation](reference_case_validation.json), and [frozen protocol](../configs/completed_window_protocol.json).
"""
    (ROOT / "results/VISUAL_RESULTS.md").write_text(text)


def main():
    w = read("results/completed_window_comparison.json")
    m = read("results/model_comparison.json")
    a = read("results/reference_case_adoption.json")
    protocol = read("configs/completed_window_protocol.json")
    source_paths = set(SOURCE_FILES) | set(w["code_sha256"]) | set(a["code_sha256"])
    before = {p: digest(ROOT / p) for p in sorted(source_paths)}
    verification = verify(w, m, a, protocol)
    verification.update(git_head=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                        git_status_before=subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
                        source_sha256=before, python=platform.python_version(), numpy=np.__version__,
                        matplotlib=matplotlib.__version__, script_sha256=digest(Path(__file__)))
    OUT.mkdir(exist_ok=True)
    TABLES.mkdir(exist_ok=True)
    windows, models, scenarios, severity, coverage, scores = chart_data(w, m, a)
    style()
    manifest = []
    with PdfPages(OUT / "FIGURE_BOOKLET.pdf", metadata={"Title": "Capstone visual results", "CreationDate": None, "ModDate": None}) as pdf:
        professor_overview(windows, models, severity, coverage, pdf, manifest)
        window_overview(windows, pdf, manifest)
        phase_heatmap(w, m["classes"], pdf, manifest)
        model_overview(models, pdf, manifest)
        scenario_consistency(scenarios, m, pdf, manifest)
        severity_figure(severity, coverage, scores, pdf, manifest)
        case_figure(a["examples"]["high/partial"], pdf, manifest)
        confusion_panels([(f"{d}-second windows", w["experiment_a"][d]["pooled"], f"window_{d}s", COLORS[MODELS[0]]) for d in DURATIONS],
                         m["classes"], "05_window_confusion_matrices", "Window experiment: where phase predictions go", pdf, manifest)
        confusion_panels([(NAMES[name], m["models"][name]["pooled"], f"model_{name}", COLORS[name]) for name in MODELS],
                         m["classes"], "06_model_confusion_matrices", "Model experiment: identical examples, different errors", pdf, manifest)
    verification["figures"] = manifest
    require(before == {p: digest(ROOT / p) for p in sorted(source_paths)}, "An original source changed during plotting")
    verification["original_sources_preserved"] = True
    verification["validation_passed"] = True
    report(windows, models, severity, coverage, a["examples"]["high/partial"], verification)
    (OUT / "verification.json").write_text(json.dumps(verification, indent=2) + "\n")
    print(f"Verified and rendered {len(manifest)} figures (PNG + SVG), PDF booklet, companion tables and results/VISUAL_RESULTS.md")


if __name__ == "__main__":
    main()
