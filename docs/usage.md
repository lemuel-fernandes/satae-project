# Usage guide

This guide covers the Streamlit UI, the CLI, the HTTP API, and the most common triage workflows.
For installation and a quick demo, see the [README](../README.md).

SATAE never executes an uploaded file. It reads the bytes, extracts static structure, applies rules,
optionally queries reputation, and produces a report. The behavior page is separate: it analyses a
recorded pointer trajectory, not a file.

## Before you start

```bash
python -m pip install -r requirements.txt
cp .env.example .env        # macOS/Linux
Copy-Item .env.example .env # Windows PowerShell
```

The repository ships trained model artifacts, so the first run does not need the datasets. To load
the public behavior examples or retrain, download the data first:

```bash
python scripts/download_data.py
python scripts/train_models.py
```

Both scripts are described in [data/README.md](../data/README.md).

## Streamlit UI

```bash
streamlit run app.py
```

Open `http://localhost:8501`.

### File triage

1. Choose the audience: **Home user**, **IT / helpdesk**, or **Malware analyst**. The verdict and
   score are identical; only the written next steps change.
2. Upload a file. The default limit is 32 MB and the accepted extensions are listed in
   `satae/config.py`.
3. Leave **Check VirusTotal reputation** and **Generate an AI narrative** off if you have no keys or
   do not want network calls.
4. Press **Analyze file**.
5. Read the report from top to bottom:
   - verdict, severity, risk score, and decision confidence;
   - critical flags, if any;
   - the score breakdown (rules, model, reputation, coverage);
   - evidence-backed findings with MITRE ATT&CK mappings;
   - what static analysis could not see;
   - audience-specific next steps.
6. Download the same result as Markdown, HTML, or PDF. Open **History** to reopen or delete it.

The upload is written to a temporary file only for the duration of the analysis. The database stores
the result, not the file.

### What the numbers mean

| Number | Read it as |
|---|---|
| Risk score | How much evidence points toward harm, from 0 to 100. It is not a probability. |
| Rule score | The capped sum of weighted findings. Each finding lists the exact evidence. |
| Model probability | The XGBoost estimate from static or behavior features. It is one signal, not a verdict. |
| Model signal | The probability mapped around its own decision threshold. A threshold selected for class imbalance is not read as a low absolute risk. |
| Intel score | The share of VirusTotal engines that flagged the hash, when reputation is enabled. |
| Evidence coverage | The share of applicable checks that produced usable evidence. Low coverage means the report is incomplete, not that the file is safe. |
| Decision confidence | How much the available evidence agrees. It is **not** the probability that the verdict is correct. |

A low risk score with low coverage means "not enough evidence", not "clean". A high risk score with
critical flags means the specific behavior was observed even if the model disagrees.

### Behavior check

The page has three input methods:

- **Record your own.** Start, move the pointer across the pad for several seconds, stop, then analyze.
  The recording stays in the browser until the user sends it to Python.
- **Public dataset example.** Load a real human or automated trajectory from the benchmark used for
  training. This requires `python scripts/download_data.py`.
- **Paste a trajectory.** Accepts `[[x, y, t], ...]` or `{"points": [[x, y, t], ...]}`. Timestamps can
  be milliseconds or seconds; the cleaner detects the scale.

Read the output as a risk signal for a challenge, rate limit, or manual review. It is not a CAPTCHA,
not proof of automation, and not a biometric identity check. Accessibility tools and remote desktops
can look automated, so always provide an appeal path.

### History and dashboard

**History** lists saved analyses with filters. It can reopen a report, download it, or delete it.
**Overview** shows counts, risk distribution, top findings, and model versions. Everything is stored
in the SQLite file at `SATAE_DB_PATH`.

### Model performance

This page reads the committed metrics JSON. It shows the test metrics, cross-validation folds, the
grouped packer stress test, calibration, feature importance, and the behavior ablation. Use it to see
why the headline numbers are optimistic. See [evaluation.md](evaluation.md).

## CLI

Install the console script with `python -m pip install -e .`, or run `python -m satae`.

### Analyze a file

```bash
satae analyze suspicious.pdf --context home
```

Text output includes the verdict, risk, confidence reason, findings, and next steps. Add flags:

```bash
satae analyze invoice.pdf --context it --report reports/invoice.md --format md
satae analyze invoice.pdf --json --no-save
satae analyze sample.exe --no-intel --no-save --report reports/sample.pdf --format pdf
```

| Flag | Effect |
|---|---|
| `--context home\|it\|analyst` | Selects the audience for recommendations |
| `--json` | Prints the complete result object as JSON |
| `--report PATH` | Writes a report to disk |
| `--format md\|html\|pdf` | Report format (default `md`) |
| `--no-intel` | Skips VirusTotal even when a key is configured |
| `--ai` | Requests the optional narrative (requires a key) |
| `--no-save` | Does not write the result to SQLite |

The `--json` output is the same schema returned by the API. It includes every finding, score,
limitation, recommendation, and the model/dataset version.

### Analyze a trajectory

Create a JSON file:

```json
[[12, 40, 0], [18, 44, 16], [25, 51, 33], [31, 62, 49]]
```

Then:

```bash
satae behavior --points trajectory.json --context website
satae behavior --points trajectory.json --json --no-save
satae behavior --points trajectory.json --report reports/behavior.pdf --format pdf
```

Recordings shorter than 10 points or 0.3 seconds are reported as insufficient rather than classified.

### History, statistics, and maintenance

```bash
satae history --limit 20
satae history --json
satae stats
satae stats --json
satae download --force
satae train --force
satae serve --host 127.0.0.1 --port 8000
```

`satae train` is deterministic for the recorded seed and library versions. It overwrites the model and
metric artifacts, so review the diff before committing a retrain.

## HTTP API

```bash
uvicorn api:app --reload
```

Interactive documentation: `http://localhost:8000/docs`.

### Authentication

Set `SATAE_API_KEY` in `.env` to require the `x-api-key` header on every `/v1` route. Leave it empty
for local use. `/` and `/health` stay public so a health check can run without a secret.

```bash
curl -H "x-api-key: $SATAE_API_KEY" http://localhost:8000/v1/stats
```

### Analyze a file

```bash
curl -X POST http://localhost:8000/v1/files/analyze \
  -H "x-api-key: $SATAE_API_KEY" \
  -F "file=@invoice.pdf" \
  -F "context=home" \
  -F "use_intel=false" \
  -F "use_ai=false"
```

The response is the full result object. The server writes the upload to a temporary file, analyzes it,
saves the result to SQLite, and deletes the file in a `finally` block.

Errors:

| Status | Meaning |
|---|---|
| 401 | API key required or invalid |
| 413 | Upload exceeds `SATAE_MAX_UPLOAD_MB` |
| 415 | Extension not in the allowed list |
| 422 | Invalid behavior payload |
| 404 | Analysis ID not found |

### Analyze a trajectory

```bash
curl -X POST http://localhost:8000/v1/behavior/analyze \
  -H "Content-Type: application/json" \
  -H "x-api-key: $SATAE_API_KEY" \
  -d '{"points": [[0,0,0],[4,2,16],[9,5,33]], "context": "website", "use_ai": false}'
```

### Read, report, delete, and aggregate

```bash
curl -H "x-api-key: $SATAE_API_KEY" http://localhost:8000/v1/analyses
curl -H "x-api-key: $SATAE_API_KEY" http://localhost:8000/v1/analyses/<id>
curl -H "x-api-key: $SATAE_API_KEY" -o report.pdf \
  "http://localhost:8000/v1/analyses/<id>/report?format=pdf"
curl -X DELETE -H "x-api-key: $SATAE_API_KEY" http://localhost:8000/v1/analyses/<id>
curl -H "x-api-key: $SATAE_API_KEY" http://localhost:8000/v1/stats
```

`GET /v1/analyses` accepts `limit` (1-500), `kind` (`file` or `behavior`), and `verdict`.

### Python client example

```python
import requests

with open("invoice.pdf", "rb") as handle:
    response = requests.post(
        "http://localhost:8000/v1/files/analyze",
        files={"file": ("invoice.pdf", handle, "application/pdf")},
        data={"context": "it", "use_intel": "false", "use_ai": "false"},
        timeout=120,
    )
response.raise_for_status()
result = response.json()
print(result["verdict"], result["risk_score"], result["decision_confidence"])
for finding in result["findings"]:
    print(finding["rule_id"], finding["title"], finding["evidence"])
```

## Workflows

### A home user receives an unexpected invoice

1. Do not open it. Save it instead.
2. Run `satae analyze invoice.pdf --context home`.
3. If the verdict is malicious or suspicious, follow the containment steps and change any password
   entered on the same device.
4. Use the report's file name and SHA-256 when reporting it to IT or the sender's real support channel.
5. Delete the file only after preserving the hash or report if an investigation is likely.

### An IT team triages a helpdesk ticket

1. Ask the user where the file came from and whether it was opened.
2. Analyze with `--context it` and reputation enabled if policy allows.
3. Preserve the SHA-256, report, and original file according to the incident process.
4. Isolate the endpoint if the report has critical flags or the user already executed the file.
5. Hunt for the indicators in the report: file names, URLs, registry keys, and commands.
6. Reset credentials only if there is evidence of credential access or the user entered them after
   opening the file.

### An analyst reviews the evidence

1. Use `--context analyst --json` to get the structured result.
2. Start with critical flags, then the highest-weight findings.
3. Check coverage and confidence before trusting a low score.
4. Compare the SHA-256 with internal telemetry. A static report cannot prove execution.
5. Corroborate with a sandbox or EDR if available; SATAE deliberately does not execute samples.

### A website team evaluates pointer behavior

1. Collect a trajectory over a meaningful interaction, not a single click.
2. Analyze it alongside account age, request rate, IP reputation, and business rules.
3. Respond with a challenge or rate limit before a block.
4. Log the model version and threshold used for the decision.
5. Review false positives, especially accessibility and remote-desktop users.

## Configuration

All settings are environment variables. Copy `.env.example` and fill only what you need.

| Variable | Default | Purpose |
|---|---|---|
| `SATAE_DB_PATH` | `data/satae.db` | SQLite database |
| `SATAE_MAX_UPLOAD_MB` | `32` | Upload limit |
| `SATAE_ANALYSIS_TIMEOUT_SECONDS` | `45` | Documented analysis budget |
| `SATAE_API_KEY` | empty | Require `x-api-key` on `/v1` routes |
| `SATAE_CORS_ORIGINS` | empty | Comma-separated allowed browser origins |
| `VIRUSTOTAL_API_KEY` | empty | Enable hash reputation |
| `SATAE_VIRUSTOTAL_ENABLED` | `true` | Disable reputation even with a key |
| `SATAE_VIRUSTOTAL_TIMEOUT_SECONDS` | `20` | Reputation request timeout |
| `OPENAI_API_KEY` | empty | Enable the optional narrative |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Any compatible endpoint |
| `OPENAI_MODEL` | `gpt-4o-mini` | Narrative model name |
| `SATAE_AI_ENABLED` | `true` | Disable the narrative even with a key |
| `SATAE_AI_TIMEOUT_SECONDS` | `30` | Narrative request timeout |
| `SATAE_LOG_LEVEL` | `INFO` | CLI error verbosity |

Secrets are read at runtime. They are never written to the database, reports, or logs by SATAE.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ModuleNotFoundError: satae` | Package not installed and `PYTHONPATH` not set | Run from the repository root or `python -m pip install -e .` |
| XGBoost DLL load error on Windows | Application Control blocks a dependency | Allow `libgomp`/XGBoost or run in Docker/WSL |
| `Model artifact not found` | Artifacts were deleted | `python scripts/train_models.py` after downloading data |
| Behavior examples are unavailable | Raw dataset missing | `python scripts/download_data.py` |
| VirusTotal control is disabled | No key or integration disabled | Set `VIRUSTOTAL_API_KEY` and `SATAE_VIRUSTOTAL_ENABLED=true` |
| AI narrative is absent | No key or request failed | Check `.env`; the deterministic report still works |
| PDF download fails | Reportlab issue | Markdown and HTML remain available; check the CLI error |
| API returns 401 | Key configured | Send `x-api-key` |
| API returns 415 | Unsupported extension | Use a listed extension; the CLI can still inspect it |
| Streamlit port already in use | Another process | `streamlit run app.py --server.port 8502` |
| History is empty after a clean clone | Database is gitignored | Expected; analyses are local state |

## Reporting a false positive

A false positive is useful evidence. Capture:

- the report (Markdown or JSON) and the SHA-256;
- the rule IDs that fired;
- why the file or user is legitimate;
- the model version and threshold shown in the report.

Add a regression test with a representative, non-confidential fixture where possible, then adjust the
rule weight or signature-tempering logic. Do not simply lower a global threshold to hide one case.
