# Authentication Threat Detection & Investigation

An offline, AI-assisted Python research prototype for detecting and investigating suspicious authentication behavior. It compares fixed windows, sliding windows, and evidence-overlap consolidation using reproducible synthetic data. Alerts are investigatory leads, **not confirmed attacks**.

## Quick start (Windows PowerShell or other terminal)

Requires Python 3.10+; detection, tests and simulation use only the standard library.

```powershell
python analyzer.py auth_logs.csv
python -m unittest discover -s tests -v
python evaluate.py
python benchmark.py
```

Inspect `alerts.json` for the original 12-event example. To reproduce the optional chart, run `python -m pip install -r requirements-plot.txt` then `python plot_results.py`. Use `python analyzer.py --help` for configurable thresholds and mode. All data included here is synthetic.

## Research results

540 synthetic scenarios, 9 families × 60 trials, with fixed seed 20271219. At the default brute-force threshold of five failures per minute, no simulated missing records:

| Method | Precision | Recall | Alerts |
|---|---:|---:|---:|
| Fixed | 50.25% | 56.67% | 212 |
| Sliding (unmerged) | 50.00% | 66.67% | 916 |
| Sliding (consolidated) | 50.00% | 66.67% | 240 |

Consolidation reduced brute-force alert count by **73.8%** versus unmerged sliding windows, with the same scenario-level precision and recall. This is not a measurement of analyst productivity or real-world performance.

**Read the precision column carefully:** ~50% is an artifact of the design. Each attack family is paired with a benign lookalike, so prevalence is imposed and every method lands near 50%. Compare methods against each other (recall, alert volume); do not read these as detection accuracy.

**Endpoint check:** fixed windows exclude the upper endpoint and sliding windows include it. `python matched_convention.py` reruns the comparison with sliding windows also excluding it (`results/matched_convention.csv`). Recall and precision are identical to the original sliding result (66.67% / 50.00%), so the fixed-vs-sliding gap is not an endpoint-convention artifact. See [research notes](RESEARCH.md) for methodology, failure modes and research questions.

![Synthetic experiment: alert counts and record-loss recall](results/comparison.png)

## Architecture

```mermaid
flowchart TD
    A[CSV authentication records] --> B[Validate and normalize]
    B --> C[Group failures by source/account and source]
    C --> D[Generate qualifying time windows]
    D --> E[Merge overlapping evidence]
    D --> F[Correlate subsequent successful logins]
    E --> G[Explainable JSON alerts]
    F --> G
```

- **Brute force:** five failed logins from one source targeting one account within 60 seconds.
- **Possible password spraying:** failures for three distinct usernames from one source within 60 seconds. No password information is observed.
- **Success correlation:** a success from the same source and account after a qualifying failure window (within 60 seconds of its last preceding failure). Future failures are excluded. Equal-timestamp successes are excluded because ordering is unknown.
- **Consolidation:** merge qualifying windows sharing event records, keeping their union. One merged alert may span more than 60 seconds.
- **Two pointers:** maintain left/right indices and a username counter rather than scanning all events repeatedly. Candidate scanning is O(n) after sorting; sorting is O(n log n). Correlation and evidence materialization can incur additional costs.
- **Reference baseline:** a nested-loop implementation compares candidate ranges in tests.
- **Traceability:** alert IDs, source/account, time range, event IDs, rule configuration, explanation and original evidence fields. IDs aid traceability, not evidence authentication.

## Files

| File | Purpose |
|---|---|
| analyzer.py | Input validation, detection, evidence, command-line interface |
| auth_logs.csv | Small demonstration dataset |
| tests/ | Automated unit tests and randomized reference agreement |
| evaluate.py | Seeded scenario generator and metric calculation |
| benchmark.py | Candidate-scan timing comparison (sanity check, not a speed claim) |
| matched_convention.py | Fixed vs sliding with matched endpoint conventions |
| results/ | Aggregate and per-scenario outputs, benchmark, chart |
| RESEARCH.md | Research design and limitations |
| WALKTHROUGH.md | Concepts and demonstration guide |
| JOURNAL.md | Actual development checkpoints |

## Input schema

`event_id,timestamp,username,source_ip,status`. Unique IDs, valid IP addresses, ISO datetime strings and SUCCESS/FAILURE statuses required. Timezone-naive timestamps are interpreted as UTC; production data should supply offsets. Original fields are preserved in alerts. The loader rejects malformed data rather than silently discarding it. Do not publish private or university logs.

## Scope and provenance

The initial learning exercises were developed interactively; the prototype, evaluation and tests were implemented with AI assistance. Review and reproduce them before presenting them. This is not a production SIEM, independently validated study, or claim of novelty. It does not detect distributed attacks reliably, collect live logs, infer passwords, or establish compromise. Synthetic assumptions dominate experimental results. Timing compares the two-pointer scan with a deliberately naive nested-loop reference that serves as a correctness oracle; it shows the scan is efficient, not a meaningful speedup factor, and varies by machine. An automated test workflow is included in `.github/workflows/tests.yml`; check the Actions tab for its status.

## Security analytics and visualization

Run after the sample analyzer and evaluation:

```powershell
python -m pip install -r requirements-plot.txt
python visualize_security.py
```

The standalone visualization module uses pandas, Seaborn and Matplotlib, separate from the standard-library detection engine. It creates three figures and two supporting summary tables under `results/visualizations/`.

- [Authentication timeline](results/visualizations/01_authentication_timeline.png): successful/failed logins by source IP, with circles marking alert evidence. The sample represents only 12 synthetic events.
- [Threshold and record-loss heatmap](results/visualizations/02_threshold_loss_heatmap.png): compare recall at three failure thresholds and three simulated record-loss probabilities. Lower thresholds can improve recall without necessarily improving precision.
- [Scenario error analysis](results/visualizations/03_scenario_error_analysis.png): how often the brute-force rule flags each scenario family. Targets are rule-specific: a multi-account attack negative for this rule may still be detected by the spray rule.

Every visualization answers a specific investigation or evaluation question. The synthetic experiment is not evidence of operational SOC accuracy. The plotting code was AI-assisted and should be reviewed and reproduced by the learner.

## License

MIT. See [LICENSE](LICENSE).
