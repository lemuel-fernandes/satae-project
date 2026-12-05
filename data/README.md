# Data

This directory holds datasets, generated feature tables, and local state. Nothing here is required
for the first demo because the trained model artifacts are committed under `artifacts/`.

## Layout

```text
data/
  raw/                  downloaded source files (gitignored)
    manifest.json       SHA-256, size, URL, and timestamp for each download
  processed/            generated feature tables and metadata (gitignored)
  samples/              place your own non-confidential test files here (gitignored)
  satae.db              local SQLite history (gitignored)
```

## Download

```bash
python scripts/download_data.py
```

The script:

1. Downloads the public ClaMP CSV and the public mouse-trajectory text file.
2. Writes `data/raw/manifest.json` with the URL, size, SHA-256, and download time.
3. Removes exact duplicate rows from ClaMP.
4. Writes `data/processed/clamp_pe_features.csv` and `clamp_metadata.json`.
5. Parses trajectories, drops malformed samples, extracts features, and writes
   `data/processed/mouse_features.csv` and `mouse_metadata.json`.

Use `--force` to re-download and overwrite.

## Train

```bash
python scripts/train_models.py
```

The script trains both XGBoost models, evaluates them, and writes:

- `artifacts/models/pe_model.json`, `pe_model_metadata.json`
- `artifacts/models/mouse_model.json`, `mouse_model_metadata.json`
- `artifacts/metrics/pe_metrics.json`, `mouse_metrics.json`
- `artifacts/plots/pe_*.png`, `mouse_*.png`

Training is deterministic for the recorded seed and library versions. Use `--force` to overwrite
existing artifacts. Review the metric diff before committing a retrain.

## Sources and hashes

| Dataset | Raw URL | SHA-256 | Usable rows |
|---|---|---|---|
| ClaMP Integrated 5184 | `https://raw.githubusercontent.com/urwithajit9/ClaMP/master/dataset/ClaMP_Integrated-5184.csv` | `41332e79aa7a1fcafac479fb636028e2a0dd647f2ea92efcf51bcfa959c5d90a` | 5,207 |
| Human-Bot mouse movement | `https://raw.githubusercontent.com/buy22/Human-Bot-Classifier-based-on-mouse-movement/main/data/dsjtzs_txfz_training.txt` | `6a8d2103d6fbf8284e4e56ba77327545b6896595e705322fef045206c8b2ec7a` | 2,998 |

These hashes are also written to `data/raw/manifest.json` at download time. If upstream changes, the
manifest records the new hash; review the change, retrain, and update
[docs/data_card.md](../docs/data_card.md) before accepting it.

## Why the data is not committed

- The raw files are several megabytes and are not needed to run the shipped model.
- Licensing is controlled by the upstream repositories, not by this project.
- Processed tables can be regenerated deterministically.
- Committing data would make the repository look like it redistributes a third-party corpus.

The model artifacts, metrics, and plots **are** committed so a reviewer can clone the repository and
run the app immediately.

## Licenses and citation

- **ClaMP**: CC BY 4.0 as stated by the source repository. Cite the ClaMP authors if you use it.
- **Human-Bot mouse movement**: no explicit license file was observed at the time of writing. Treat
  it as a research benchmark, cite the repository, and do not redistribute the raw file.

See [docs/data_card.md](../docs/data_card.md) for feature descriptions, preprocessing, bias, and
threats to validity.

## Sample files

Do not commit malware or confidential files, including under `data/samples/`. Use:

- files you created and can share;
- public, non-destructive test fixtures;
- generated text, PDF, script, or archive fixtures in tests.

The test suite generates its own fixtures and never downloads datasets or calls external services.
