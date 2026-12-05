# Evaluation

This document records how the shipped models were evaluated and how to read the numbers. The short
version: both benchmarks are highly separable, so the headline scores are not production accuracy.
The grouped stress test, calibration checks, and ablation are the parts that matter.

## Protocol

### PE model

1. Load the processed ClaMP table (5,207 rows after exact-duplicate removal).
2. Drop the label and the grouping column from the feature matrix; drop constant columns.
3. Stratified split: 70% train, 10% validation, 20% test.
4. Train XGBoost with early stopping on the validation set.
5. Select the F1-optimal threshold on validation.
6. Apply that threshold once to the test set.
7. Report accuracy, balanced accuracy, precision, recall, specificity, F1, MCC, ROC-AUC, average
   precision, Brier score, log loss, and the confusion matrix.
8. Run five-fold stratified cross-validation on the training portion.
9. Run five-fold `GroupShuffleSplit` by packer family across the full dataset as a stress test.
10. Plot ROC, precision-recall, calibration, confusion matrix, and the top 20 features.

### Behavior model

The protocol is the same, with two additions:

- A geometry-only ablation (16 of 34 features) to test whether timing is doing the work.
- Explicit handling of short recordings: fewer than 10 points or less than 0.3 seconds is reported as
  insufficient rather than classified.

## Test results

### PE model at threshold 0.8022

| Metric | Value |
|---|---:|
| n | 1,042 |
| Positive rate | 52.2% |
| Accuracy | 0.9885 |
| Balanced accuracy | 0.9888 |
| Precision | 0.9963 |
| Recall | 0.9816 |
| Specificity | 0.9960 |
| F1 | 0.9889 |
| MCC | 0.9771 |
| ROC-AUC | 0.9993 |
| Average precision | 0.9994 |
| Brier | 0.0094 |
| Log loss | 0.0345 |
| Confusion matrix | TN 496, FP 2, FN 10, TP 534 |

Cross-validation (5 folds, training portion): ROC-AUC 0.9994 ± 0.0005, AP 0.9994 ± 0.0005,
F1 0.9884 ± 0.0042, precision 0.9945 ± 0.0034, recall 0.9825 ± 0.0101.

Grouped packer stress test (5 folds): ROC-AUC 0.9839 (min 0.9655), AP 0.9773, F1 0.9084.

![PE ROC curve](../artifacts/plots/pe_roc_curve.png)

![PE calibration](../artifacts/plots/pe_calibration.png)

### Behavior model at threshold 0.2439

| Metric | Value |
|---|---:|
| n | 600 |
| Positive rate | 13.3% |
| Accuracy | 0.9900 |
| Balanced accuracy | 0.9731 |
| Precision | 0.9744 |
| Recall | 0.9500 |
| Specificity | 0.9962 |
| F1 | 0.9620 |
| MCC | 0.9564 |
| ROC-AUC | 0.9997 |
| Average precision | 0.9980 |
| Brier | 0.0694 |
| Log loss | 0.2428 |
| Confusion matrix | TN 518, FP 2, FN 4, TP 76 |

Geometry-only ablation: ROC-AUC 0.9999, AP 0.9991, F1 0.9814, MCC 0.9785, Brier 0.0031. Geometry
alone is at least as strong as the full feature set.

![Behavior ROC curve](../artifacts/plots/mouse_roc_curve.png)

![Behavior calibration](../artifacts/plots/mouse_calibration.png)

## Why the naive numbers are too good

### Dataset separability

Both datasets were assembled as benchmarks, not as samples of a production traffic distribution.
The PE headers separate benign and malicious samples almost linearly. The mouse dataset's automated
trajectories are synthetic and visibly different from the human examples. A high score is therefore
expected and is not evidence that the system will work on current, targeted, or adversarial inputs.

### Possible leakage in random splits

Random splits can put near-duplicate samples or samples from the same family in both training and
test. The PE grouped stress test addresses the packer-family version of this problem. It still does
not address every family or temporal relationship.

### Threshold sensitivity

The F1-optimal threshold is selected to balance precision and recall on the validation split. It is
not a universal operating point. A security team that cares more about false positives would choose
a higher threshold; a fraud team that cares more about recall would choose a lower one. The metrics
JSON includes alternative thresholds at target false-positive and recall levels for inspection.

### Probability calibration

Brier and log loss measure probability quality, and the calibration plots show observed positive
rate against predicted probability. The behavior model's Brier score is higher than the PE model's
because its test set is imbalanced and its probabilities are less sharply separated. Do not treat a
raw probability as a calibrated real-world risk without re-checking it on the deployment population.

## Interpretation for the product

- The PE model is a supporting signal. A high probability raises risk, but critical rules,
  signature metadata, and coverage remain visible.
- The behavior model is a supporting signal for a challenge or rate limit. It is not an
  authentication factor.
- The report communicates risk and confidence separately. A confident benign result is not the same
  as a low-confidence malicious result.
- Every report states that static analysis cannot see runtime behavior.

## What would make the evaluation stronger

1. A modern, time-split corpus with family labels and a temporal holdout.
2. Sandbox telemetry to corroborate static indicators.
3. Per-family and per-file-type error analysis.
4. Human false-positive review in the actual deployment context.
5. Drift monitoring and periodic recalibration.
6. A pre-registered threshold and decision policy before collecting test data.

These are listed as future work because they are not implemented. The current evaluation is a
reproducible baseline, not a production validation.

## Reproduce

```bash
python scripts/download_data.py
python scripts/train_models.py
```

Artifacts are written to `artifacts/models`, `artifacts/metrics`, and `artifacts/plots`. The training
script is deterministic for the recorded seed and library versions. Compare the resulting JSON with
the committed files if you change the environment.
