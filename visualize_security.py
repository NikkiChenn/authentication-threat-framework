"""Create three investigation and evaluation figures from the bundled synthetic data."""
from pathlib import Path
import json
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import seaborn as sns

ROOT = Path(__file__).parent
OUTPUT = ROOT / "results" / "visualizations"

def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid", context="notebook")
    events = pd.read_csv(ROOT / "auth_logs.csv", dtype={"event_id": str})
    events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True, format="mixed")
    alerts = json.loads((ROOT / "alerts.json").read_text())
    evidence_ids = {event for alert in alerts for event in alert["event_ids"]}
    events["alert_evidence"] = events["event_id"].isin(evidence_ids)

    # 1. Timeline: a login is a point, not a continuous measurement.
    fig, ax = plt.subplots(figsize=(11, 4.7), layout="constrained")
    sns.scatterplot(data=events, x="timestamp", y="source_ip", hue="status",
                    style="status", palette={"SUCCESS": "#167D75", "FAILURE": "#C24B3F"},
                    markers={"SUCCESS": "o", "FAILURE": "X"}, s=42, ax=ax)
    evidence = events[events["alert_evidence"]]
    ax.scatter(evidence["timestamp"], evidence["source_ip"], s=90,
               facecolors="none", edgecolors="#243B53", linewidths=1.4, label="Alert evidence")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.set(xlabel="Time (UTC)", ylabel="Source IP",
           title="Authentication events and alert evidence")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, frameon=False)
    fig.suptitle("Investigation timeline | 12 synthetic records, 24 Nov 2026", fontsize=12)
    fig.savefig(OUTPUT / "01_authentication_timeline.png", dpi=180)
    plt.close(fig)

    # 2. Heatmap: compare the effects of changing both threshold and record loss.
    evaluation = pd.read_csv(ROOT / "results" / "evaluation.csv")
    selected = evaluation.query("method == 'consolidated' and rule == 'brute_force'").copy()
    selected["loss_percent"] = (selected["loss"] * 100).round().astype(int)
    selected["recall_percent"] = (selected["recall"] * 100).round(2)
    recall = selected.pivot(index="brute_threshold", columns="loss_percent",
                            values="recall_percent")
    fig, ax = plt.subplots(figsize=(7.3, 5.0), layout="constrained")
    sns.heatmap(recall, annot=True, fmt=".1f", cmap="YlGnBu", vmin=0, vmax=100,
                cbar_kws={"label": "Scenario recall (%)"}, linewidths=1, ax=ax)
    ax.set(title="Brute-force recall under record loss and threshold changes",
           xlabel="Simulated record-loss probability (%)", ylabel="Failures required in 60 seconds")
    fig.suptitle("Consolidated sliding windows | synthetic evaluation", fontsize=11)
    fig.savefig(OUTPUT / "02_threshold_loss_heatmap.png", dpi=180)
    plt.close(fig)

    # 3. Scenario-level errors: reveal benign behavior that generates alerts.
    cases = pd.read_csv(ROOT / "results" / "scenario_results.csv")
    base = cases.query("loss == 0 and brute_threshold == 5 and method == 'consolidated' and rule == 'brute_force'")
    family = base.groupby(["kind", "truth"], as_index=False).agg(
        scenarios=("scenario", "size"), flagged=("predicted", "sum"))
    family["flagged_percent"] = 100 * family["flagged"] / family["scenarios"]
    family["scenario_label"] = family["kind"].str.replace("_", " ").str.capitalize()
    family = family.sort_values(["truth", "flagged_percent", "kind"], ascending=[False, False, True])
    family["expected"] = family["truth"].map({0: "Negative for this rule", 1: "Positive for this rule"})
    fig, ax = plt.subplots(figsize=(9.5, 6), layout="constrained")
    bars = ax.barh(family["scenario_label"], family["flagged_percent"],
                   color=family["truth"].map({0: "#D18B4B", 1: "#287D8E"}))
    ax.bar_label(bars, fmt="%.0f%%", padding=3)
    ax.invert_yaxis()
    for tick, truth in zip(ax.get_yticklabels(), family["truth"]):
        tick.set_color("#287D8E" if truth else "#9C571F")
    ax.set(xlim=(0, 112), xlabel="Scenarios flagged by brute-force rule (%)", ylabel="",
           title="Rapid legitimate retries can resemble a real attack")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color="#287D8E", label="Positive for brute-force rule"),
                       Patch(color="#D18B4B", label="Negative for brute-force rule")],
              loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2, frameon=False)
    fig.suptitle("60 synthetic cases per family | no record loss | threshold 5", fontsize=11)
    fig.savefig(OUTPUT / "03_scenario_error_analysis.png", dpi=180)
    plt.close(fig)

    # Export the summaries so the reader can verify the charts without reading pixels.
    recall.to_csv(OUTPUT / "threshold_loss_recall.csv")
    family.drop(columns="scenario_label").to_csv(OUTPUT / "scenario_detection_rates.csv", index=False)
    print(f"Saved 3 figures and 2 summary CSV files in {OUTPUT}")


if __name__ == "__main__":
    main()
