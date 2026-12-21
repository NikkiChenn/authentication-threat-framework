"""Optional plotting step: pip install matplotlib."""
import csv
from pathlib import Path
import matplotlib.pyplot as plt

ROOT=Path(__file__).parent
rows=list(csv.DictReader((ROOT/"results/evaluation.csv").open()))
base=[r for r in rows if r["loss"]=="0" and r["brute_threshold"]=="5" and r["rule"]=="brute_force"]
labels=["Fixed","Sliding","Consolidated"]
fig, ax=plt.subplots(1,2,figsize=(10,4.5),layout="constrained")
bars=ax[0].bar(labels,[int(r["alerts"]) for r in base],color=["#708090","#2673a6","#168577"])
ax[0].bar_label(bars)
ax[0].set(title="Total brute-force alerts",ylabel="Alerts across 540 cases")
for name,color in [("brute_force","#2673a6"),("possible_spray","#168577"),("success_after_failures","#a85a24")]:
    selected=[r for r in rows if r["method"]=="consolidated" and r["brute_threshold"]=="5" and r["rule"]==name]
    ax[1].plot([float(r["loss"])*100 for r in selected],[float(r["recall"])*100 for r in selected],
               marker="o",label=name.replace("_"," "),color=color)
ax[1].set(title="Recall under simulated record loss",xlabel="Record-loss probability (%)",ylabel="Scenario recall (%)",ylim=(0,105),xticks=[0,10,30])
ax[1].legend(fontsize=8,loc="lower left")
fig.suptitle("Synthetic authentication detection pilot · seed 20271219",fontsize=13,fontweight="bold")
fig.savefig(ROOT/"results"/"comparison.png",dpi=160)
