<<<<<<< HEAD
# DOC_summary
=======
# PKCERT Cybersecurity Assessment Report Automation System

A deterministic, 100% locally operated Python application that converts expert-reviewed cybersecurity vulnerability CSV files into structured, confidential PKCERT Security Assessment Reports in Microsoft Word (`.docx`) and PDF (`.pdf`) formats.

---

## Features

- **100% Local & Confidential Processing**: Operates entirely offline without transmitting CSV records, URLs, IP addresses, payloads, source code, or report contents to external APIs or cloud services.
- **Deterministic Data Integrity**: Preserves all original scanner findings, identifiers (`check_id`, `track_id`, `ignore_id`, CSV row index), severities, and CVSS v3 data without altering technical meaning or silently dropping duplicates or malformed rows.
- **Strict PKCERT Report Structure**:
  1. Front Page with supplied `logo.png`, institutional header, document metadata table, and Important Note.
  2. Executive Summary with deterministic statistics, highest-severity findings, and optional local Matplotlib severity chart.
  3. Section 1: Summary of Findings (Basic Information, Consolidated Application Summary, Technology Footprint).
  4. Section 2: Vulnerability Assessment Findings (consolidated, severity-ordered table with repeating headers).
  5. Section 3: Detailed Analysis (`3.1`, `3.2`, ... per finding, including Impact, Remediation, CVSS v3, CWE/CVE, and formatted Technical Evidence).
  6. Section 4: Recommendations (prioritized timeline mapping and exact-match consolidation retaining all affected endpoints and finding numbers).
  7. Technical Support & End of Document marker.
- **End-to-End Completeness Verification**: Reconciles CSV records read, accepted, empty, and malformed against summary table rows, detailed analysis entries, recommendation mappings, finding identifiers, and severity distributions.

---

## Project Structure

```text
├── assets/
│   └── logo.png                  # Unmodified copy of supplied PKCERT crest
├── config/
│   ├── settings.json             # Organization defaults, PDF backend, privacy gates
│   └── metadata_template.json    # Sample assessment metadata template
├── input/                        # Local input directory (CSV files excluded from Git)
├── output/                       # Local output directory (DOCX/PDF excluded from Git)
├── src/
│   ├── analyzer.py               # Deterministic severity sorting and Pandas statistics
│   ├── chart_generator.py        # Local Matplotlib severity bar chart
│   ├── csv_reader.py             # Resilient UTF-8/BOM/cp1252 CSV reader & anomaly detector
│   ├── data_models.py            # Pydantic internal finding, metadata, and validation models
│   ├── docx_generator.py         # Modular python-docx report builder (WPS Writer & Word compatible)
│   ├── groq_narrator.py          # Optional privacy-scoped Groq LLM narrative writer
│   ├── integrity_checker.py      # Full identifier/count/severity completeness verifier
│   ├── main.py                   # CLI entrypoint and pipeline orchestrator
│   ├── pdf_generator.py          # Local ReportLab (or optional LibreOffice) PDF generator
│   ├── privacy_guard.py          # Local-only enforcement, redaction, and consent disclosure
│   ├── recommendation_engine.py  # Exact-text remediation grouping & priority mapping
│   ├── report_content.py         # Deterministic PKCERT report model builder
│   ├── ui.py                     # Lightweight Tkinter desktop application
│   └── validator.py              # Schema validation, gap detection, duplicate flagging
├── tests/
│   ├── fixtures/                 # Synthetic non-confidential test CSV & metadata fixtures
│   ├── test_analyzer.py
│   ├── test_csv_reader.py
│   ├── test_groq_integration.py
│   ├── test_integrity.py
│   ├── test_report_generation.py
│   ├── test_ui.py
│   └── test_validator.py
├── .env.example
├── .gitignore
├── logo.png                      # Original supplied PKCERT logo (untouched)
├── requirements.txt
└── README.md
```

---

## Installation

1. Create and activate a Python virtual environment (Python 3.11+ recommended):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. No office suite (neither Microsoft Office nor LibreOffice) is required. Editable `.docx` files are generated via `python-docx` (compatible with **WPS Writer** and Microsoft Word) and `.pdf` files are generated locally via **ReportLab**.

---

## Optional Groq API Configuration

The application operates 100% locally by default. When explicitly enabled by the user, Groq assists **only** with drafting the high-level **Executive Summary** from strictly aggregate, non-identifying statistics:

1. Copy `.env.example` to `.env` in the project root:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Set your Groq API key inside `.env`:
   ```text
   GROQ_API_KEY=your_api_key_here
   ```
3. Configure the Groq model name (default: `openai/gpt-oss-20b`, with `fallback_models`) in `config/settings.json` under `privacy.groq.model`.

> **Privacy Disclosure:** Raw assessment data remains on the local machine. When you enable Groq-assisted Executive Summary generation and grant explicit consent, **only the approved aggregate statistics** (`total_findings`, `severity_distribution`, `severity_percentages`, and generic `vulnerability_categories` counts) are transmitted to the Groq API. No organization names, personal data, IP addresses, URLs, endpoints, payloads, source code, finding descriptions, remediation text, CVSS vectors, or tracking IDs are ever transmitted.

---

## Privacy & Processing Architecture

**Local Python Processing**
- Reads and validates assessment data.
- Performs all calculations and technical analysis.
- Maintains original findings and identifiers internally for reconciliation.
- Generates factual tables and report sections.
- Creates DOCX and PDF files locally.

**Groq LLM (Optional, Aggregate-Only)**
- Receives only approved aggregate statistics (`total_findings`, `severity_distribution`, `severity_percentages`, `vulnerability_categories`).
- Generates the high-level Executive Summary text.
- Does not receive raw vulnerability findings, assessment metadata, or personal information.
- Does not control technical calculations, factual tables, or report integrity; responses failing local numerical/factual validation automatically fall back to the deterministic local Executive Summary.

```text
CSV + Assessment Metadata
        |
        v
Local Python Processing
        |
        +----> Validation and Analysis
        |
        +----> Statistics and Integrity Checks
        |
        +----> Sanitized Aggregate Data
                    |
                    v
                 Groq API
                    |
                    v
          Executive Summary Text
                    |
                    v
           Local Validation
                    |
                    v
            Report Generation
                    |
             +------+------+
             |             |
             v             v
            DOCX          PDF
```

---

## Usage

### Option A: Desktop User Interface (Tkinter)

Launch the lightweight Windows desktop application:
```powershell
.\.venv\Scripts\python -m src.ui
```
Or via the CLI launcher:
```powershell
.\.venv\Scripts\python -m src.main --gui
```

From the desktop interface you can:
1. Browse and select the findings CSV, optional metadata JSON (or edit fields directly in the **Assessment Metadata** tab), and output directory.
2. Specify a **Custom Output Name** and collision handling (**Auto-increment `_v2/_v3`**, **Overwrite**, or **Fail if exists**).
3. View live Groq API configuration status (`.env` path & model) and choose Local-Only or Groq-Assisted Executive Summary mode (with explicit privacy consent dialog).
4. Monitor non-blocking 7-stage progress and open the generated DOCX (e.g. in WPS Writer), PDF, or output folder directly upon completion.

### Option B: Command-Line Interface

Using CLI flags (local-only):
```powershell
.\.venv\Scripts\python -m src.main `
  --csv path\to\assessment.csv `
  --metadata config\target_meta.local.json `
  --output-dir output
```

With optional Groq narrative writing:
```powershell
.\.venv\Scripts\python -m src.main `
  --csv path\to\assessment.csv `
  --metadata config\target_meta.local.json `
  --output-dir output `
  --use-groq
```

Or interactively:
```powershell
.\.venv\Scripts\python -m src.main --interactive
```

### CLI Options

| Flag | Description |
|---|---|
| `--csv` | Path to the expert-reviewed vulnerability CSV file |
| `--metadata` | Path to target & document metadata JSON |
| `--output-dir` | Output directory (default: `output`) |
| `--output-name` | Optional custom base filename (without extension) |
| `--collision-policy` | `fail`, `overwrite`, or `auto_increment` (`_v2`, `_v3`, ...) |
| `--settings` | Path to settings JSON (default: `config/settings.json`) |
| `--pdf-backend` | `reportlab` (default), `auto`, `libreoffice`, or `none` |
| `--use-groq` | Enable optional Groq-assisted narrative writing (requires `GROQ_API_KEY` in `.env` and privacy consent) |
| `--groq-consent` | Confirm Groq privacy disclosure non-interactively |
| `--gui` | Launch the Tkinter desktop interface |
| `--allow-incomplete-draft` | Allow generating a clearly marked `INCOMPLETE DRAFT` when malformed CSV rows are present |
| `--overwrite` | Allow replacing existing output files with the same filename |
| `--interactive` | Prompt interactively for CSV path and assessment metadata |

---

## CSV Input Schema

The validator expects the 22 standard columns:
`check_name`, `severity`, `location`, `location_appsource`, `affected_params`, `vulnerable_lines`, `injected_data`, `matched_signature`, `check_id`, `ignore_id`, `track_id`, `description`, `solution`, `vulnerable_code`, `user_notes`, `severity_4step`, `cvss3_vector`, `cvss3_score`, `cvss3_base_score`, `cvss3_severity`, `ref_cwe`, `ref_cve`.

- Missing expected columns and unexpected additional columns are detected and reported distinctly from empty cells.
- UTF-8, UTF-8 with BOM, `cp1252`, and `latin-1` encodings are supported cleanly.
- Duplicate-looking findings are flagged in the validation summary and **retained** in full.
- Structurally malformed rows are blocked by default unless `--allow-incomplete-draft` is explicitly passed.

---

## Privacy & Security Controls

- **Default Local-Only Mode**: Zero network calls during CSV parsing, analysis, charting, DOCX generation, PDF generation, or validation.
- **No Sensitive Logging**: Validation warnings, error messages, and `_validation_summary.json` exclude URLs, IPs, payloads, descriptions, matched signatures, and vulnerable code.
- **Optional External LLM Gate**: `config/settings.json` sets `privacy.groq.enabled = false` and requires explicit user consent before transmitting approved aggregate statistics. `privacy_guard.py` enforces an explicit strict allowlist (`OutboundGroqPayload` + `validate_outbound_groq_payload`) and raises `PrivacyViolationError` if any restricted field or unexpected key is present. Raw assessment findings, metadata, URLs, IPs, payloads, and source code never leave the local workstation.
- **Git Exclusions**: `.gitignore` excludes `input/*`, `output/*`, `*.docx`, `*.pdf`, `.env`, and `config/*.local.json`.

---

## Testing

Run the full automated test suite using `pytest`:
```powershell
.\.venv\Scripts\python -m pytest -v
```

---

## Known Limitations

- **DOCX-to-PDF Fidelity**: When LibreOffice (`soffice`) is not installed on the workstation, PDF output is rendered locally via ReportLab from the same `ReportDocumentModel` rather than converting the `.docx` directly. Page numbering and exact pagination may therefore differ slightly between `.docx` (opened in Word) and the ReportLab-rendered `.pdf`.
- **Single-File CSV Input**: Assumes one CSV file per target report; multi-CSV merging is not enabled unless pre-combined.
- **No Independent Row-Loss Oracle**: Completeness checks reconcile every record present in the supplied CSV file; detecting records omitted *before* the CSV was exported requires an external manifest.
- **No Official Certification Claim**: Generated documents follow PKCERT structural conventions for operational efficiency and do not imply official PKCERT sign-off unless formally issued by PKCERT.
>>>>>>> 1098011 (Initial commit)
