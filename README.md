# SATAE

**Static and behavioral threat triage.** A local-first platform that inspects a suspicious file
without running it, explains the evidence in plain language, and gives the reader a concrete next
step. A second model checks whether pointer movement looks human or automated.

SATAE is built as a triage aid, not a malware oracle. Every report separates risk from confidence,
shows the evidence behind the score, and states what static analysis cannot see.

`Python 3.10+` · `MIT` · `Streamlit` · `FastAPI` · `XGBoost` · `SQLite`

---

## The problem

A normal user receives a file they did not expect and has to decide whether to open it. A security
team receives a queue of files with too little context. Most tools answer with a single number.
That number is hard to act on and easy to over-trust.

SATAE answers three separate questions:

1. **What does this file look like?** PE structure, imports, entropy, signatures, strings, document
   actions, archive contents, and file-type mismatches.
2. **How strong is the evidence?** Rule score, model probability, optional reputation, evidence
   coverage, critical flags, and a confidence label that is not a restatement of risk.
3. **What should this reader do next?** Different actions for a home user, an IT team, and a malware
   analyst, written without jargon and without pretending the file was detonated.

The behavioral page applies the same idea to a mouse trajectory: it reports kinematic and timing
evidence, shows the model probability, and recommends a challenge or rate limit rather than a
silent block.

## What it is not

- Not a dynamic sandbox. The file is never executed, imported, or rendered.
- Not a production malware verdict. Public benchmark scores are not production accuracy.
- Not biometrics. The behavior model does not identify a person.
- Not a replacement for endpoint protection, an incident-response process, or a human analyst.

---

## Features

| Area | What is implemented |
|---|---|
| Static PE analysis | Real `pefile` parsing, sections, entropy, imports, overlay (certificate-aware), compile timestamp, packer heuristics, Authenticode certificate metadata, strings, URLs, IPs, registry keys, commands, imphash |
| Document and archive rules | PDF actions and JavaScript, macro-enabled Office files, ZIP/JAR contents, double extensions, path traversal, compression-ratio abuse |
| Transparent scoring | Weighted findings with MITRE ATT&CK mappings, critical flags, separate rule/model/reputation scores, evidence coverage, decision confidence |
| ML | XGBoost models for PE header triage and human-vs-automation pointer movement; 60 non-constant PE features from the 69-column ClaMP table; training, cross-validation, grouped stress test, calibration, ablation, feature importance, and diagnostic plots |
| Reporting | Markdown, print-friendly HTML, and PDF from the same result object; audience-specific next steps; limitations; method section |
| Integrations | Optional VirusTotal hash reputation and optional OpenAI-compatible narrative, both with deterministic offline fallbacks |
| Interfaces | Streamlit UI, command-line interface, FastAPI service, SQLite history and statistics |
| Engineering | Pytest suite, Ruff, GitHub Actions CI, Dockerfile, Compose, `.env.example`, pinned runtime and dev requirements |
| Reproducibility | Dataset download script with SHA-256 manifest, deterministic training, committed model and metric artifacts |

---

## Evaluation summary

Both public datasets are highly separable. The numbers below are real test-set results from the
committed artifacts, but they are **not** a production accuracy claim.

| Model | Test ROC-AUC | Test AP | F1 | MCC | Important caveat |
|---|---:|---:|---:|---:|---|
| PE header triage | 0.9993 | 0.9994 | 0.9889 | 0.9771 | Random split; grouped packer-family stress test drops to ROC-AUC 0.9839 and F1 0.9084 |
| Human vs automation | 0.9997 | 0.9980 | 0.9620 | 0.9564 | Automated trajectories were synthesised; geometry-only ablation is at least as strong as the full feature set |

What the project does to keep the evaluation honest:

- **Grouped stress test.** The PE model is retrained and evaluated with packer families held out,
  rather than only using a random split.
- **Calibration.** Brier score, log loss, and a calibration curve are reported.
- **Ablation.** The behavior model is retrained on geometry only to test whether timing features are
  doing the work. They are not.
- **Threshold selection.** The F1 threshold is chosen on a validation split, then applied once to
  the test split.
- **Explicit limitations** in every report and on the model page.
- **Dataset bias documented** in [docs/data_card.md](docs/data_card.md) and
  [docs/evaluation.md](docs/evaluation.md).

The full tables, plots, and per-fold numbers are on the **Model performance** page and in
`artifacts/metrics/`.

---

## Architecture

```mermaid
flowchart TD
    A[Upload or path] --> B[Hashes and type identification]
    B --> C[PE parser and static rules]
    B --> D[Document, archive, script rules]
    C --> E[PE model: 60 ClaMP-compatible features]
    B --> F[Optional VirusTotal hash lookup]
    C --> G[Weighted findings and critical flags]
    D --> G
    E --> H[Risk blend and decision confidence]
    F --> H
    G --> H
    H --> I[Audience-aware recommendations]
    I --> J[Markdown / HTML / PDF]
    H --> K[(SQLite history)]
    L[Mouse trajectory] --> M[34 kinematic and timing features]
    M --> N[Behavior model + heuristics]
    N --> H
```

The orchestration layer (`satae/analysis.py`) is shared by the Streamlit app, the CLI, and the API.
That means a report generated in the UI and a report generated by `curl` use the same scoring,
recommendations, and limitations.

See [docs/architecture.md](docs/architecture.md) for module boundaries, design decisions, the
storage schema, and deployment topology.

---

## Quick start

### Windows (PowerShell)

```powershell
git clone https://github.com/lemuel-fernandes/satae-project.git
cd satae-project
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
streamlit run app.py
```

### macOS / Linux

```bash
git clone https://github.com/lemuel-fernandes/satae-project.git
cd satae-project
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

The app opens at `http://localhost:8501`. The committed model artifacts mean you do **not** need
the datasets or a training run for the first demo.

### Optional: rebuild data and models

```bash
python scripts/download_data.py
python scripts/train_models.py
```

The download script fetches the public ClaMP CSV and mouse-trajectory text file, records SHA-256
hashes in `data/raw/manifest.json`, and writes processed feature tables to `data/processed/`.
Raw and processed data are intentionally not committed. Model artifacts, metrics, and plots are.

---

## A five-minute demo

1. Start the app and open **File triage**.
2. Upload a Windows system binary from `C:\Windows\System32` (for example `notepad.exe`) with the
   **Home user** context and VirusTotal/AI disabled. You should see a benign result, a low rule
   score, and a signature-metadata observation rather than a fake malware claim.
3. Upload a PDF or script you own that contains a JavaScript action or an encoded command. The report
   should show the specific rule, the evidence, MITRE mapping, and concrete next steps.
4. Open **Behavior check** and load a real human and a real automated example from the public
   dataset. Compare the risk decomposition and read the limitation panel.
5. Download the same result as Markdown, HTML, and PDF. Open **History** and confirm the analysis was
   stored locally in SQLite.
6. Open **Model performance** and read the grouped stress test, calibration curve, and ablation.

---

## Usage

### Streamlit UI

| Page | Purpose |
|---|---|
| Overview | Saved-analysis counts, risk trend, top signals, model snapshot, quick actions |
| File triage | Upload, choose audience, optional VirusTotal/AI, full report and downloads |
| Behavior check | Live pointer recording, real dataset examples, pasted trajectories |
| History | Filter, reopen, export, or delete saved analyses |
| Model performance | Test metrics, cross-validation, stress test, calibration, feature importance, dataset notes |
| Method | Problem statement, pipeline, score decomposition, privacy, non-goals |

The live recorder is a small bidirectional Streamlit component with no Node build step. It records
coordinates in the browser and sends them to Python only when the user presses **Stop and send**.

### CLI

```bash
# Analyze a file and print the evidence
satae analyze suspicious.pdf --context home

# Machine-readable output, no database write, write an HTML report
satae analyze suspicious.pdf --json --no-save --report reports/suspicious.html --format html

# Behavioral analysis from a JSON trajectory
satae behavior --points trajectory.json --context website --report reports/behavior.pdf --format pdf

# History and aggregate statistics
satae history --limit 20
satae stats --json

# Maintenance
satae download
satae train --force
satae serve --host 127.0.0.1 --port 8000
```

`python -m satae ...` works if the package is not installed as a console script.

### FastAPI

```bash
uvicorn api:app --reload
```

Interactive docs: `http://localhost:8000/docs`.

```bash
curl -X POST http://localhost:8000/v1/files/analyze \
  -F "file=@invoice.pdf" \
  -F "context=home" \
  -F "use_intel=false" \
  -F "use_ai=false"

curl http://localhost:8000/v1/analyses/<analysis-id>
curl -o report.pdf "http://localhost:8000/v1/analyses/<analysis-id>/report?format=pdf"
curl http://localhost:8000/v1/stats
```

Set `SATAE_API_KEY` to require the `x-api-key` header on all `/v1` routes. The service rejects
uploads above the configured size limit and only accepts the documented extensions. It writes the
upload to a temporary file, analyzes it read-only, and deletes it immediately.

---

## How the score is built

| Signal | Range | Meaning |
|---|---|---|
| Rule score | 0-100 | Sum of finding weights, capped at 100. Each finding states its evidence. |
| Model probability | 0-1 | XGBoost probability from PE-header or behavior features. |
| Model signal | 0-100 | The probability mapped around its own decision threshold, so a low threshold on imbalanced data is not read as a low risk. |
| Intel score | 0-100 | VirusTotal detections divided by engines that returned a verdict. |
| Risk score | 0-100 | Weighted blend: rules 55%, model signal 35%, reputation 10%, renormalised when a signal is missing. |
| Evidence coverage | 0-100% | Share of applicable checks that produced usable evidence. |
| Decision confidence | Low / Medium / High | Coverage plus model/rule agreement. Not the probability that the verdict is correct. |

For behavior results, the model is the primary signal: a threshold-crossing probability sets a risk
floor, but a model-only result is capped below high severity unless heuristics agree. That keeps the
class-imbalance threshold useful without letting one number accuse a user on its own.

Critical findings set a severity floor: cross-process injection chains, credential or browser-secret
access, ransomware-style encryption plus file traversal or ransom notes, keylogging hooks,
security-control tampering, and documents that launch external programs.

Capability-only findings are tempered when a binary carries signature metadata from a well-known
publisher. SATAE reads the certificate metadata but does **not** validate the full chain against the
Windows trust store, so this never clears a file and never removes a document/behavior critical flag.

Reports always show the decomposed scores, so a reader can see whether a result is driven by rules,
the model, reputation, or a combination.

---

## Configuration

Copy `.env.example` to `.env`. Every integration is optional and fails closed.

| Variable | Default | Purpose |
|---|---|---|
| `SATAE_DB_PATH` | `data/satae.db` | SQLite database location |
| `SATAE_MAX_UPLOAD_MB` | `32` | Upload limit |
| `SATAE_API_KEY` | empty | Require `x-api-key` for the API |
| `SATAE_CORS_ORIGINS` | empty | Comma-separated allowed browser origins |
| `VIRUSTOTAL_API_KEY` | empty | Enable hash reputation lookups |
| `SATAE_VIRUSTOTAL_ENABLED` | `true` | Disable reputation even if a key exists |
| `OPENAI_API_KEY` | empty | Enable the optional narrative |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Any compatible `/chat/completions` endpoint |
| `OPENAI_MODEL` | `gpt-4o-mini` | Narrative model name |

When a key is absent, the UI disables the corresponding control, the API reports the integration as
offline, and the deterministic report is still complete.

---

## Repository layout

```text
satae/
  analysis.py        orchestration shared by UI, CLI, API
  scoring.py         risk blend, severity, verdict, confidence
  storage.py         SQLite persistence and statistics
  static/            PE parser, strings, entropy, weighted rules
  behavior/          mouse feature extraction and heuristics
  ml/                datasets, training/evaluation, model registry
  intel/             VirusTotal and optional AI narrative
  reporting/         next steps, summaries, Markdown/HTML/PDF
  ui/                Streamlit pages and mouse component
app.py               Streamlit entry point
api.py               ASGI entry point
scripts/             dataset download, training, helpers
tests/               pytest suite
docs/                architecture, data card, model card, usage, security, evaluation
artifacts/           committed models, metrics, and diagnostic plots
```

---

## Data

| Dataset | Source | Size | Label | Use |
|---|---|---|---|---|
| ClaMP Integrated 5184 | `urwithajit9/ClaMP` | 5,207 unique PE samples, 2,488 benign / 2,719 malicious | `class=1` malicious | PE header triage |
| Human-Bot mouse movement | `buy22/Human-Bot-Classifier-based-on-mouse-movement` | 2,998 usable trajectories (2,598 human / 400 automated) | `1=human`, `0=automated` | Pointer-movement model |

Both are public and downloaded on demand. The downloader writes a SHA-256 manifest so an upstream
change is visible. Licensing and known biases are documented in [docs/data_card.md](docs/data_card.md).

---

## Reproducibility

- Dataset download and preprocessing: `python scripts/download_data.py`
- Deterministic training and evaluation: `python scripts/train_models.py`
- Random seed: `42`
- Model format: XGBoost JSON, not a pickle, so artifacts are portable and inspectable
- Metrics: `artifacts/metrics/pe_metrics.json`, `artifacts/metrics/mouse_metrics.json`
- Plots: `artifacts/plots/`
- Tests: `pytest`

The committed artifacts were produced with the versions in `requirements.txt`. To verify a clean
rebuild, run the two scripts above and compare the metrics JSON.

---

## Testing and CI

```bash
python -m pip install -r requirements-dev.txt
ruff check .
pytest --cov=satae --cov-report=term-missing
```

The suite covers scoring invariants, rule behavior on generated PDFs/scripts/archives/macro
documents, PE false-positive regression on a real Windows binary, analysis and storage round-trips,
report rendering, VirusTotal parsing with mocked responses, the CLI, and the FastAPI endpoints. Tests
never download datasets, call external APIs, or execute uploaded files.

GitHub Actions runs Ruff and pytest on Python 3.10, 3.11, and 3.12 for every push and pull request.

---

## Deployment

### Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

- UI: `http://localhost:8501`
- API: `http://localhost:8000`
- Shared SQLite volume: `satae-data`

The container runs as a non-root user and needs `libgomp1` for XGBoost.

### Production notes

The Streamlit UI is intended for a trusted local or internal network. Put authentication, TLS, and
network controls in front of it before exposing it to the internet. The API supports a shared key and
CORS allow-listing, but it is not a multi-tenant identity system. See
[docs/security.md](docs/security.md).

---

## Design decisions

- **No execution.** Static analysis avoids the operational risk of detonating unknown files on the
  analyst's machine. The trade-off is documented in every report.
- **Evidence before score.** Rules are small, named, weighted, and mapped to ATT&CK. A reader can
  challenge a finding instead of arguing with a black box.
- **Separate risk and confidence.** A confident benign result and a low-confidence malicious result
  are different situations. Collapsing them into one number hides the decision.
- **Model as a supporting signal.** The model contributes to risk, but capability-only findings,
  critical flags, evidence coverage, and limitations remain visible.
- **Public data, honest evaluation.** The project reports the grouped stress test and ablation that
  make the headline numbers less impressive, because a recruiter or reviewer should see the
  difference between benchmark performance and production readiness.
- **Deterministic fallbacks.** VirusTotal and AI are optional. The report never depends on a network
  call to be useful.

## Known limitations

- ClaMP is historical and header-only. It cannot represent current malware or runtime behavior.
- The automated mouse trajectories are synthetic. Real automation, accessibility tools, remote
  desktops, and device sampling can shift the features.
- Static rules can produce false positives on debuggers, security tools, installers, and signed
  system libraries.
- Authenticode metadata is read but the full certificate chain is not validated against the Windows
  trust store.
- The AI narrative is constrained to the structured payload, but it is optional and never treated as
  authoritative.

## Next steps

If this were taken beyond a portfolio project, the next work would be: a modern, time-split malware
corpus; sandbox telemetry for runtime corroboration; probability calibration and drift monitoring;
per-family evaluation; and a proper identity/authorization layer for the API. Those are deliberately
listed as future work rather than implied by the current benchmark scores.

---

## License

MIT. See [LICENSE](LICENSE).

Built by [Lemuel Fernandes](https://github.com/lemuel-fernandes). Issues and pull requests are welcome.
