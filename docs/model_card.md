# Model card

This card covers the two models shipped in `artifacts/models/`. Both are supporting signals inside a
triage system; neither is intended to make a final decision alone.

## Shared details

| Field | Value |
|---|---|
| Owner | Lemuel Fernandes |
| Version | `pe-xgb-20261205`, `mouse-xgb-20261205` |
| Algorithm | XGBoost, histogram tree method |
| Framework | `xgboost` with `scikit-learn` metrics and data utilities |
| Artifact format | XGBoost JSON plus a JSON metadata file with column order and threshold |
| Random seed | 42 |
| Training date | 2026-12-05 |
| License | MIT for the code; datasets retain their own terms |

Both models use a stratified 70% / 10% / 20% train/validation/test split. The decision threshold is
selected on the validation split by maximising F1, then applied once to the test split.

---

## Model 1: PE header triage

### Intended use

Rank a Windows PE file as more or less likely to be malicious using header and section-table
features that can be extracted without execution. The output is one signal in a report that also
contains static rules, signature metadata, optional reputation, and limitations.

### Not intended for

- Deciding whether to execute a file without human review.
- Detecting current malware families or fileless attacks.
- Analyzing documents, scripts, archives, ELF, Mach-O, or packed runtime payloads.
- Replacing antivirus, EDR, a sandbox, or an analyst.

### Data

ClaMP Integrated 5184: 5,207 unique PE samples after duplicate removal, 2,488 benign and 2,719
malicious. Sixty non-constant header features are used. See [data_card.md](data_card.md).

Split: 3,644 train, 521 validation, 1,042 test.

### Test metrics at the selected threshold (0.8022)

| Metric | Value |
|---|---:|
| Accuracy | 0.9885 |
| Balanced accuracy | 0.9888 |
| Precision | 0.9963 |
| Recall | 0.9816 |
| Specificity | 0.9960 |
| F1 | 0.9889 |
| MCC | 0.9771 |
| ROC-AUC | 0.9993 |
| Average precision | 0.9994 |
| Brier score | 0.0094 |
| Log loss | 0.0345 |

Confusion matrix: TN 496, FP 2, FN 10, TP 534.

Five-fold cross-validation on the training portion: ROC-AUC 0.9994 ± 0.0005, AP 0.9994 ± 0.0005,
F1 0.9884 ± 0.0042.

### Grouped packer stress test

Using `GroupShuffleSplit` by packer family, five folds:

| Metric | Mean |
|---|---:|
| ROC-AUC | 0.9839 |
| Minimum fold ROC-AUC | 0.9655 |
| Average precision | 0.9773 |
| F1 at 0.5 | 0.9084 |

This is the more realistic estimate because the model is tested on packer families it did not see
during training. It is still not a production guarantee.

### Calibration

Brier 0.0094 and log loss 0.0345 are low, but the calibration curve in
`artifacts/plots/pe_calibration.png` should be read with the dataset bias in mind. A model can be
well calibrated on a separable benchmark and poorly calibrated on a different population.

### Important features

The largest gain comes from `SizeOfStackReserve`, `OH_DLLchar2`, `FH_char12`, `Subsystem`, and
`CheckSum`. Raw header-character fields are often dataset artifacts rather than causal indicators.
Feature importance is reported to make the model inspectable, not to claim that those bytes cause
malware.

### Limitations

- Historical, header-only corpus.
- Random-split scores are inflated by near-linear separability and possible family leakage.
- The grouped stress test is better but still limited to this corpus.
- The model cannot observe runtime behavior, network traffic, or the file's actual code.
- A model score is supporting evidence, not a verdict. Rules and analyst review are required.

---

## Model 2: Human vs automation

### Intended use

Estimate whether a recorded pointer trajectory looks more like hand-driven movement or scripted
movement. The output supports a challenge, rate limit, or manual review decision in a web or fraud
workflow.

### Not intended for

- Identifying a person, authenticating a user, or biometric matching.
- Silently blocking an account with no appeal path.
- Treating a short recording as conclusive.
- Detecting all bots. A careful automation script can imitate human movement, and accessibility
  tools can look automated.

### Data

Public human/bot mouse-trajectory benchmark: 2,998 usable sessions, 2,598 human and 400 automated.
The automated trajectories were synthesised by the dataset authors. See [data_card.md](data_card.md).

Split: 2,098 train, 300 validation, 600 test.

### Test metrics at the selected threshold (0.2439)

| Metric | Value |
|---|---:|
| Accuracy | 0.9900 |
| Balanced accuracy | 0.9731 |
| Precision | 0.9744 |
| Recall | 0.9500 |
| Specificity | 0.9962 |
| F1 | 0.9620 |
| MCC | 0.9564 |
| ROC-AUC | 0.9997 |
| Average precision | 0.9980 |
| Brier score | 0.0694 |
| Log loss | 0.2428 |

Confusion matrix: TN 518, FP 2, FN 4, TP 76.

Five-fold cross-validation on the training portion: ROC-AUC 0.9999 ± 0.0001, AP 0.9994 ± 0.0007,
F1 0.9842 ± 0.0086.

### Geometry-only ablation

| Metric | Full features (34) | Geometry only (16) |
|---|---:|---:|
| ROC-AUC | 0.9997 | 0.9999 |
| Average precision | 0.9980 | 0.9991 |
| F1 | 0.9620 | 0.9814 |
| MCC | 0.9564 | 0.9785 |
| Brier | 0.0694 | 0.0031 |

Geometry alone is at least as strong as the full feature set. That means the benchmark can be solved
without subtle timing analysis, which is a warning about the dataset rather than a product feature.
The full model is retained because timing features are still interpretable and may matter on other
populations, but the claim that timing is essential would be false.

### Important features

`pause_ratio`, `pause_mean`, `dt_std`, `pause_count`, and `dt_mean` dominate gain in the full model.
Pauses and timing variability are plausible human signals. The ablation shows that geometry alone
also separates this benchmark, so feature importance should not be read as a universal law of human
movement.

### Limitations

- Synthetic automated trajectories.
- One collection context and a single public benchmark.
- Class imbalance (13.3% automated).
- Near-perfect scores are a dataset property, not production accuracy.
- Browsers, devices, display scaling, remote desktops, and accessibility tools shift the features.
- The output is a risk signal, not proof. Provide an appeal path.

---

## Ethical considerations

- **No identity claim.** The behavior model must not be used for surveillance, biometrics, or
  person-level scoring.
- **False positives have costs.** A person using assistive technology or a remote desktop should not
  be locked out permanently. Challenge first, explain, and allow recovery.
- **No malware execution.** The PE model is trained on static headers and does not require running a
  sample.
- **Data minimization.** VirusTotal receives only a SHA-256 hash. The AI narrative receives structured
  findings, never file bytes.
- **Transparency.** Every report shows the model probability, threshold, rule evidence, coverage, and
  limitations.

## Maintenance and monitoring

If this moved beyond a portfolio project, the minimum monitoring would be: score distribution drift,
false-positive review by file family and by audience, calibration on recent samples, and periodic
retraining with a time-based split. The current artifacts are a reproducible baseline, not a
monitored production model.
