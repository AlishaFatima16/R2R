# R2R (Raw to Real): PyPI Supply-Chain Risk Observatory

An ETL and EDA pipeline for Python supply-chain risk. It pulls package, release, dependency and advisory data from public APIs, validates it with Pydantic and transforms it with pandas. For the Project 1 demo, it writes CSV files for EDA. The PostgreSQL workflow supplies the web dashboard. The output is designed to be reused as an ML-ready dataset in later projects.

**Live dashboard:** https://alishafatima16.github.io/R2R/

## What it answers

For about 120 popular PyPI packages (tier A: most downloaded; tier B: extra packages with many advisories): which releases were affected by a published vulnerability, for how long, how fast fixes arrived, and how deep the dependency trees reach. Prevalence statistics use tier A only, because tier B was picked for having many advisories.

## Data sources

- PyPI JSON API (project and per-release)
- OSV.dev advisories
- deps.dev v3 (resolved dependency graphs)

## Pipeline

```text
APIs -> source adapters -> raw files (data/raw, never committed) -> Pydantic validation
     -> quarantine (bad records with a reason) / pandas transform
     -> CSV files -> pandas EDA -> plots and findings
     -> PostgreSQL -> SQL views -> dashboard export (JSON) -> static web app
```

Stage contracts are in [`docs/interfaces.md`](docs/interfaces.md); the data dictionary is in [`docs/data_dictionary.md`](docs/data_dictionary.md); the ER diagram is in [`docs/er_diagram.md`](docs/er_diagram.md).

## Repository layout

| Path | Purpose |
|---|---|
| `src/pipeline/` | extract, validate, transform, load, orchestrate |
| `config/` | settings and the seed package list (`seed.txt`) |
| `migrations/` | database schema |
| `sql/` | analytical views and functions |
| `fixtures/` | saved API payloads for tests, including invalid ones |
| `tests/` | unit and database tests |
| `scripts/` | dashboard export and fixture tools |
| `dashboard/` | static web app and its exported data |
| `docs/` | design docs, interfaces, data dictionary |

## Quickstart

Requires Python 3.11 or newer. PostgreSQL 16 is optional for CSV runs. Commands are for Windows PowerShell; on Linux or macOS use `source .venv/bin/activate` and `export` instead of `$env:`.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
copy .env.example .env
```

1. **Create a database.** Use a local PostgreSQL install, or Docker:
   `docker compose up -d db` (uses the `POSTGRES_*` values in `.env`, copied from `.env.example`)
2. **Point the project at it** (never commit `.env`):
   `$env:DATABASE_URL = "postgresql://postgres:<password>@localhost:5432/r2r"`
3. **Create the schema and views:**
   ```powershell
   python -m pipeline.load.migrate
   Get-ChildItem sql\functions\*.sql, sql\views\*.sql | ForEach-Object { psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f $_.FullName }
   ```
4. **Run the pipeline** (fetches live data; the full seed list takes about an hour and is resumable with the same `--run-label`):
   ```powershell
   python -m pipeline.orchestrate --seed-file config\seed.txt --run-label full1
   ```
   A quick test with two packages: `python -m pipeline.orchestrate --packages six:A flask:B --release-limit 5`
5. **Export the dashboard data and preview it:**
   ```powershell
   python scripts\export_dashboard_data.py
   cd dashboard; python -m http.server 8000
   ```
   Then open http://localhost:8000. See [`dashboard/README.md`](dashboard/README.md).

Run the tests with `python -m pytest tests -ra`. For all 24 database tests, create a separate
empty test database, set `$env:TEST_DATABASE_URL` to its connection URL, and set
`$env:DATABASE_URL = $env:TEST_DATABASE_URL` in that test terminal before running
`python -m pipeline.load.migrate`. Then run the tests. With only `DATABASE_URL` the database
tests are skipped. CI sets both URLs to its temporary PostgreSQL service, applies migrations
twice and tests Python 3.12 and 3.14.

## Run it without a database (CSV output)

```powershell
$study = "study-" + (Get-Date -Format yyyyMMddHHmmss)
$env:CSV_DIR = "exports/$study/csv"
python -m pipeline.orchestrate --seed-file config\seed.txt --run-label $study --projects-only --output csv
if ($LASTEXITCODE -eq 0) { python -m pipeline.eda --out "exports/$study/eda" }
```

The extraction command calls the live PyPI and OSV APIs (about 5 minutes), validates every record with
Pydantic, transforms it with pandas and writes one CSV per table to the selected CSV folder.
After a successful run, EDA reads those CSVs and saves the plots and findings beside that folder.

- **Rerunning adds no duplicates.** Rows are matched on the same natural keys as the database.
- **Row counts** are in `row_counts.csv` in the CSV folder. Received = rejected + duplicates + saved.
- **Inspect a rejected record with** `python -m pipeline.validate.check fixtures/bad/missing_field.json`
- `--projects-only` skips the per-release requests, so `dependency.csv` stays empty.

Settings come from `.env` through `pydantic-settings` ([settings.py](src/pipeline/settings.py)). PyPI
and OSV accept these requests without an API key. Keep actual database credentials in `.env`. `requirements.txt` holds the
exact library versions of the last run.

### Five-minute Windows check

From the repository root in a fresh PowerShell terminal, activate the installed environment.
For an offline rehearsal run `python -m pipeline.viva`. It wraps the three bundled fixture
pairs locally, timestamps the import and prints a fresh folder under `exports/`.
These are fixture results. For a live run, give each new selection a fresh label and folder.

```powershell
.\.venv\Scripts\Activate.ps1
$label = "viva-" + (Get-Date -Format yyyyMMddHHmmss)
$env:CSV_DIR = "exports/$label/csv"
$demo = @("--packages","requests:A","urllib3:A","flask:B","--run-label",$label,"--projects-only","--output","csv")
python -m pipeline.orchestrate @demo
python -m pipeline.validate.check fixtures/pypi_json/requests.json
python -m pipeline.validate.check fixtures/bad/missing_field.json
python -m pipeline.orchestrate @demo --skip-fetch
python -c "import os,pandas as pd; d=pd.read_csv(os.environ['CSV_DIR']+'/release.csv', dtype=str, keep_default_na=False); print(d[['canonical_name','version']].head()); print(d.groupby('canonical_name').size())"
python -m pipeline.eda --out "exports/$label/eda"
```

The missing name intentionally exits 1. A fetch failure also exits 1 and requires a retry
with the same label before interpreting the results. Replay reads the whole label.
CSV upserts retain older keys absent from a later batch. Row counts describe the current
batch, including repeated advisory IDs across packages. Validation errors can outnumber
rejected records. Malformed pages and HTTP failures are reported separately.
The three demonstration tiers are illustrative. Use the seed file and a fresh CSV directory
for the study. The checked-in charts describe the dated study below.


## Which release count should I quote?

| Saved result | Source date (UTC) | Version | All 120 packages | 80 Tier A packages |
|---|---|---|---:|---:|
| [Dashboard](dashboard/data/overview.json) | 15 Nov 2026 | [Pipeline run 11](dashboard/data/pipeline.json) | 20,384 | 13,765 |
| [CSV study](reports/eda/findings.md) | 28 Dec 2026 | `5fcce618c83c` | 20,773 | 13,992 |

Quote the date, source and tier with each count. The dashboard uses its saved database export.
The December study used the seed file with `--projects-only`. It received 2,572 advisory
records, rejected 0 and removed 22 duplicates, leaving 2,550 records before EDA groups aliases.
The earlier [20,770 figure](https://github.com/AlishaFatima16/R2R/blob/c03959afcfcbfb47dc3f51e70cbff34dfe25529b/reports/eda/findings.md)
has no recorded extraction date.

The pipeline records the latest batch's original fetch date and a fingerprint of the eight
EDA CSV inputs in `snapshot.json`. The report and plots show the first 12 characters of
that fingerprint. A replay uses the original response dates. Use a new CSV directory for
each study because a reused folder can retain rows from earlier batches. Fixture imports
and CSVs without matching metadata are labelled explicitly.

## How the data is kept honest

- Every fetched response is saved raw, with a hash, and registered in the database (`raw_object`).
- Invalid records are never loaded and never silently dropped: they go to `quarantine` with a reason code and the field.
- Loads are idempotent (`content_hash` plus `ON CONFLICT`) and transactional.
- One advisory can affect many packages, so duplicates are removed by natural key before loading.

## Known limits

- The resolved dependency graph (deps.dev) is the **current** state and is not a historical feature.
- Some deps.dev graphs lack a root node and are quarantined.
- GIT-type advisory ranges are stored but cannot be matched to release versions.
- `data_quality_result` checks are defined but were not loaded in the reference run.

## Working rules

- Work on a branch and open a pull request into `main`. Every pull request needs one review from another team member.
- Never commit secrets, raw data or generated exports.
- Record design decisions in `docs/decisions.md`.

## Team

Alisha Fatima (database, integration, CI, fetchers and validation), Talha (sources, seed list, dashboard hosting), Subhan (validation and transform), Iza (analytics and SQL views).
