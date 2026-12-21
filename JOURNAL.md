# Development journal

## Initial prototype — December 4, 2026
- Built from prior exercises on grouping by IP/account, sliding windows, sets and evidence lists.
- AI-assisted implementation: CSV validation, offline detectors, JSON alerts, and overlap consolidation.
- Executed eight unit tests and the 12-record sample; all eight passed and three alerts were produced.
- Added five illustrative labeled scenarios for a reproducible baseline comparison.
- Next: independently run the tests, inspect alerts, review the code, and document personal observations. Extend evaluation with independently labeled scenarios and compare a two-pointer implementation.

## December 19, 2026 — Portfolio release candidate
- Recovered the original archive rather than discarding the earlier learner exercises.
- Added validated ingestion, traceable alert metadata, two-pointer candidate selection and reference implementation.
- A test exposed that forward windows can include failures after a success, causing missed correlations. Fixed by clipping evidence at the success time and reran the tests.
- Expanded evaluation to 540 seeded cases with benign lookalikes, missing observations and threshold sensitivity. This exposed that the rules cannot distinguish intent from identical-looking events.
- Added benchmark, reproducible chart, research notes and explanation guide.
- Verified 18 unit tests, sample execution, evaluation and benchmark in Python 3.12.16. Windows/Python 3.13 and GitHub workflow still require a run.
- AI generated the implementation, tests and documentation. Learner should independently execute, inspect and explain the results.

## December 20, 2026 — Security analytics extension
- Added a deliberately separate visualization module using the learner's familiar pandas, Seaborn and Matplotlib libraries.
- Generated a sample investigation timeline, threshold/loss sensitivity heatmap and rule-specific scenario error chart, along with machine-readable summaries.
- Observed that synthetic rapid legitimate retries and retry-then-success scenarios were flagged as often as rapid guesses; this exposes the need for contextual data rather than a stronger claim about detection accuracy.
- Reran the 18 existing detector tests successfully. This change adds no detection behavior and uses the original synthetic results.

## December 20, 2026 — Review fixes
- Added exclusive_end option to sliding windows (default unchanged) and matched_convention.py; matched-endpoint results equal the original sliding results.
- Reworded README/RESEARCH: ~50% precision is imposed by the balanced design; benchmark baseline is a naive correctness oracle.
- Added MIT license and CI steps for the benchmark and visualization. CI still needs a first run on GitHub.
