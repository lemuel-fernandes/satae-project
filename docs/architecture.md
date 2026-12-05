# Architecture

## Goals

SATAE is a local-first triage system with three interfaces over one analysis core. The design
priorities are, in order:

1. **Do not execute the sample.** All analysis is static and read-only.
2. **Make the evidence legible.** A score must be explainable by named findings and decomposed
   signals.
3. **Keep the interfaces consistent.** The UI, CLI, and API must return the same facts.
4. **Fail closed and offline.** Missing API keys, malformed files, and network errors must not break
   the report.
5. **Be honest about evaluation.** Benchmark artifacts and limitations are part of the product.

Non-goals: dynamic detonation, sandbox orchestration, user identification, and multi-tenant SaaS
authorization.

## Component view

```mermaid
flowchart LR
    subgraph Interfaces
        UI[Streamlit app]
        CLI[argparse CLI]
        API[FastAPI service]
    end

    subgraph Core
        A[analysis.py]
        S[scoring.py]
        R[reporting]
        DB[(SQLite)]
    end

    subgraph Static
        PE[pe.py]
        STR[strings.py]
        ENT[entropy.py]
        RULES[rules.py]
    end

    subgraph Behavior
        FEAT[features.py]
    end

    subgraph ML
        DATA[datasets.py]
        TRAIN[training.py]
        REG[registry.py]
    end

    subgraph Intelligence
        VT[virustotal.py]
        AI[ai.py]
    end

    UI --> A
    CLI --> A
    API --> A
    A --> PE
    A --> RULES
    A --> FEAT
    A --> REG
    A --> VT
    A --> AI
    A --> S
    A --> R
    A --> DB
    R --> DB
    TRAIN --> DATA
    TRAIN --> REG
```

## File analysis flow

1. **Input validation.** The UI and API enforce extension and size limits. The CLI accepts any path
   but still records the extension. The file is copied to a temporary path only when the upload
   arrives over HTTP; the temporary file is deleted in a `finally` block.
2. **Hashing and type identification.** SHA-256, SHA-1, and MD5 are computed in one streaming pass.
   The first bytes are compared with common magic numbers so a renamed file is still described.
3. **PE parsing.** `pefile` extracts headers, sections, imports, overlay, resources, and the
   Authenticode certificate block. The parser is defensive: malformed files return a partial
   `PEInfo` with `parse_error` rather than raising. The overlay calculation subtracts the certificate
   table, because a signature is not packed payload.
4. **Feature construction.** Header fields are mapped to the ClaMP-compatible vector. Constant
   columns are dropped at training time; inference fills missing columns with zero and respects the
   stored column order.
5. **Rules.** PE, document, archive, script, filename, and type-mismatch rules add `Finding` objects.
   Each finding has a rule ID, severity, category, evidence, weight, optional MITRE mapping, and a
   critical flag.
6. **Reputation.** If `VIRUSTOTAL_API_KEY` is present and the user opted in, the SHA-256 is looked up.
   Only the hash leaves the machine. Results become an intel finding and an intel score.
7. **Scoring.** The rule weights are summed and capped. The model probability and reputation are
   blended with fixed weights, renormalised when a signal is missing. Critical findings raise
   severity and act as a risk floor.
8. **Confidence and coverage.** Evidence coverage is the fraction of applicable checks that returned
   usable evidence. Decision confidence combines coverage, model/rule agreement, and the distance
   from the model threshold. It is explicitly not a probability of correctness.
9. **Recommendations.** The same facts are turned into audience-specific actions. A home user gets
   containment and password advice; IT gets isolation, evidence preservation, hunting, and
   credential-reset steps; an analyst gets detections and ATT&CK mapping.
10. **Presentation and storage.** Markdown, HTML, and PDF renderers consume the same
    `AnalysisResult`. The result is stored as a JSON payload with indexed summary columns.

## Behavior flow

1. Points arrive from the browser component, a public dataset sample, a pasted JSON payload, or the
   API.
2. `clean_points` converts timestamps to seconds when they look like milliseconds, sorts the
   timeline, removes duplicate timestamps, and drops non-finite points.
3. `extract_behavior_features` computes 34 features: geometry, speed, acceleration, jerk, turn
   angles, timing intervals, pauses, step length, and jitter.
4. The same function is used for training and inference, which avoids train/serve skew.
5. Conservative heuristics add explanatory findings. A model probability is added when the recording
   is long enough.
6. Short or empty recordings are reported as insufficient rather than classified.
7. The risk blend and confidence logic are shared with file analysis. Because the behavior model is
   the primary signal and its threshold is selected on imbalanced data, a threshold-crossing
   probability sets a risk floor. A model-only result is capped below high severity unless
   heuristics agree.

## Module responsibilities

| Module | Responsibility | Notable decisions |
|---|---|---|
| `satae/analysis.py` | Orchestration, hashing, type detection, result assembly | Single entry point for all interfaces |
| `satae/scoring.py` | Rule sum, risk blend, severity, verdict, confidence, coverage | Pure functions, easy to test |
| `satae/storage.py` | SQLite schema, save/get/list/delete/stats | JSON payload plus indexed summary columns |
| `satae/static/pe.py` | PE parsing, feature vector, strings, signature metadata | Partial results on malformed files |
| `satae/static/rules.py` | Weighted rules with evidence and ATT&CK | Capability-only findings are tempered by trusted signature metadata |
| `satae/behavior/features.py` | Kinematic and timing features, heuristics | Shared by training and live inference |
| `satae/ml/datasets.py` | Download, hash manifest, preprocessing | Raw data not committed; manifest records SHA-256 |
| `satae/ml/training.py` | Training, metrics, plots, grouped stress test | Deterministic seed; XGBoost JSON artifacts |
| `satae/ml/registry.py` | Lazy model loading and prediction | Cached bundles; training fallback if artifacts are missing |
| `satae/intel/virustotal.py` | Hash reputation | Timeouts, status objects, no exceptions to the caller |
| `satae/intel/ai.py` | Optional narrative | Strict JSON prompt, fact-only payload, graceful failure |
| `satae/reporting/actions.py` | Audience-aware next steps | Same evidence, different audience |
| `satae/reporting/render.py` | Markdown, HTML, PDF | One result object, three renderers |
| `satae/ui/*` | Streamlit pages and recorder component | Thin presentation over the core |

## Scoring pseudocode

```text
rule_score = min(100, sum(f.weight for f in findings))

# Map the probability around the model's own threshold. A threshold of 0.24
# on imbalanced data is a real decision boundary, not a low risk score.
if p >= threshold: model_signal = 50 + 50 * (p - threshold) / (1 - threshold)
else:              model_signal = 50 * p / threshold

reputation = 100 * detections / engines          if VirusTotal shares exist

model_weight = 0.35 if reputation else 0.40
weights = [rules: 0.55, model_signal: model_weight]
if reputation: weights += [reputation: 0.10]
risk = weighted_mean(weights)  # weights are renormalised to sum to 1

if any(finding.critical): severity = CRITICAL
else: severity = threshold(risk)
if model is very confident and rule evidence exists: risk = max(risk, floor)
verdict = f(risk, severity, model_probability, threshold)

coverage = usable_checks / applicable_checks
confidence = g(coverage, model_rule_agreement, distance_from_threshold)
```

The exact constants live in `satae/scoring.py` and are covered by tests.

## Storage schema

```sql
CREATE TABLE analyses (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,              -- file | behavior
    created_at TEXT NOT NULL,
    title TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score REAL NOT NULL,
    model_probability REAL,
    critical_flags TEXT NOT NULL,    -- JSON array
    payload TEXT NOT NULL            -- full AnalysisResult JSON
);
CREATE INDEX idx_analyses_created_at ON analyses(created_at DESC);
CREATE INDEX idx_analyses_kind ON analyses(kind);
```

The full payload keeps historical reports reproducible even if scoring constants change later.
Summary columns avoid deserialising every row for filters and dashboards.

## Failure handling

| Failure | Behavior |
|---|---|
| Malformed PE | Partial parse, `PE001`, lower coverage, report still generated |
| Unsupported extension | UI/API reject before analysis; CLI analyzes and describes the type |
| Oversized upload | Rejected with the configured limit |
| Missing model artifact | Registry trains it from local data if available, otherwise the model signal is skipped |
| VirusTotal key missing | Intel status `unavailable`; report notes the skip |
| VirusTotal timeout or rate limit | Intel status `error`; deterministic report continues |
| AI key missing or invalid | Narrative is omitted; deterministic report continues |
| SQLite write failure | The analysis result is still returned; the UI surfaces the error |
| Reportlab failure | Markdown and HTML remain available; PDF button is hidden |

## Deployment topology

```text
Browser ──TLS/reverse proxy──> Streamlit (8501) ──> SQLite volume
Analyst ──API key────────────> FastAPI (8000)   ──> SQLite volume
                                      │
                                      ├──> VirusTotal (hash only, optional)
                                      └──> OpenAI-compatible API (findings only, optional)
```

Both services can share the same SQLite volume for a single-node deployment. For multiple API
replicas, replace SQLite with a network database before scaling horizontally.

## Extension points

- Add a rule in `satae/static/rules.py` and a regression test in `tests/test_rules.py`.
- Add a document type in `evaluate_non_pe` and a realistic fixture test.
- Add a feature to `FEATURE_COLUMNS` and retrain; the registry stores column order in metadata.
- Add an integration behind a `Settings` flag and a status object, with a deterministic fallback.
- Add a report format in `satae/reporting/render.py` without changing the analysis core.

## Trade-offs

- **SQLite vs PostgreSQL.** SQLite is perfect for a local-first demo and a single-node deployment.
  It is not the right choice for a multi-tenant service.
- **XGBoost vs a larger model.** XGBoost trains in seconds, is inspectable, and runs on CPU. A
  larger model would not fix the dataset bias and would make the demo heavier.
- **Rules plus model vs end-to-end ML.** Rules are easier to challenge and update. The model adds a
  statistical signal without hiding the evidence.
- **Static analysis vs sandbox.** Static analysis is safe and fast, but cannot observe runtime
  behavior. The limitations are part of every report instead of being hidden in documentation.
