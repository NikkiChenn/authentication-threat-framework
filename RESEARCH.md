# Research pilot: temporal detection and alert consolidation

## Question

How do temporal windows and overlapping-evidence consolidation affect detection coverage and alert volume, especially when authentication records are incomplete?

## Design

The generator contains 9 explicitly labeled scenario families: rapid guessing, slow guessing, legitimate retries, isolated failures, a multi-account attack, shared-source retries, success following guessing, legitimate retry followed by success, and normal success. Each family contains 60 randomly parameterized trials. Labels encode simulated intent, assigned before running detection. Synthetic attack and benign patterns intentionally overlap. Every scenario is evaluated individually with a single simulated source; no assumption that a source corresponds to one person.

The same scenarios and random loss mask are used for all methods. We vary brute-force thresholds 3, 5, 7 and independent record loss probabilities 0%, 10%, 30%. The spray threshold stays at 3 distinct accounts. The window is 60 seconds. Fixed windows are epoch-aligned with an exclusive upper endpoint; sliding windows include the upper endpoint. This convention can explain some differences and is a limitation of the comparison.

For each rule and scenario, at least one alert counts as a positive prediction. Precision = true positives / all predicted positives; recall = true positives / all labeled positives. Alert volume counts all rule-specific alerts. The evaluation writes all 43,740 scenario/method/threshold/loss/rule combinations (540 × 3 × 3 × 3 × 3) to scenario_results.csv and 81 aggregate rows. Per-scenario labels are not independent real-world ground truth.

## Findings (default threshold)

At zero simulated loss, brute-force recall rises from 56.67% (fixed) to 66.67% (sliding) at a slight precision cost (50.25% to 50.00%). Merging overlapping evidence reduces the latter's alert count from 916 to 240 without changing scenario-level predictions. This does not prove that each consolidated incident is a single real attack.

Brute-force recall under consolidated sliding windows drops from 66.67% to 60.56% and 45.56% at 10% and 30% simulated record loss. Slow guesses often escape a minute-long threshold. Shared-source benign behavior mimics possible spraying; legitimate retry followed by success mimics credential compromise. At zero loss both of those detectors have 50% precision on the deliberately balanced lookalike cases.

## Correctness and performance

18 automated test methods include 150 randomized datasets evaluated for both rule types against a nested-loop reference (300 comparisons), boundary handling, distinct usernames, source isolation, malformed input, and evidence/correlation regression tests. The benchmark uses sorted synthetic records and compares identical candidate ranges. At 2,000 records the measured median was about 451 ms for the nested reference versus 2.0 ms for two pointers on the author's Windows machine, these are illustrative local scan timings against a deliberately naive baseline, not end-to-end throughput or a speedup claim.

## Limitations and next research steps

- Labels and event distributions are constructed, not observed. Precision depends on the imposed prevalence and cannot be generalized to a SOC.
- Missingness is independent random deletion, not realistic collector outages, burst losses or biased retention.
- Synthetic scenario evaluation uses repeated variants of nine templates rather than an independently labeled dataset. No confidence intervals or holdout study.
- The fixed versus sliding endpoint conventions differ. `matched_convention.py` tested this: sliding windows with an exclusive endpoint give identical results to the inclusive version, so the recall gap is not caused by the convention.
- Shared sources and legitimate retries are indistinguishable in some logs. Investigate contextual signals (authorized device information, account history, MFA outcome) and their privacy implications.
- Correlation is offline and naive in the number of success/window pairs. No streaming latency or end-to-end throughput claims.
- Seek a supervisor's guidance on authorized, de-identified data or a controlled cyber range and on a defensible labeling protocol, realistic loss model and metric design.

The work is a starting point for supervised research, not a claim of a novel detection algorithm or publishable finding.
