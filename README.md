# PKCERT Cybersecurity Assessment Report Automation System

A reliable, locally operated Python application that converts expert-reviewed cybersecurity vulnerability CSV files into structured, confidential PKCERT Security Assessment Reports in editable Microsoft Word / WPS Writer (`.docx`) and local PDF (`.pdf`) formats.

It supports three interchangeable report-generation modes through a provider-independent AI layer (`src/ai/`):

1. **Deterministic Python (Default, No AI)**: 100% local rule- and template-based generation with zero AI models or network calls.
2. **Ollama (Local AI)**: Local AI inference via Ollama's loopback HTTP API (`http://127.0.0.1:11434`)—assessment findings stay strictly on your local machine.
3. **Groq (Cloud AI, Aggregate-Only)**: Hosted Groq Executive Summary generation using **only** approved aggregate statistics (`total_findings`, `severity_distribution`, `severity_percentages`, and generic `vulnerability_categories`) after explicit user consent.

---

## Architecture Overview

**Local Python Processing (Source of Truth)**
- Reads and validates 22-column vulnerability CSVs and optional assessment metadata.
- Performs all severity classifications, CVSS extraction, statistical calculations, endpoint preservation, and remediation grouping.
- Generates editable `.docx` reports (`python-docx`, compatible with WPS Writer and Microsoft Word) and local `.pdf` reports (`ReportLab`, no LibreOffice or MS Office required).
- Runs both record-level completeness checks and post-generation document verification (`verify_generated_documents`) on the saved DOCX and PDF files.

**Provider-Independent AI Layer (`src/ai/`)**
- `ProviderManager` routes requests to `DeterministicProvider`, `OllamaProvider`, or `GroqProvider` via a common `BaseAIProvider` contract—never switching providers silently on error.
- `content_validator.py` enforces strict section contracts (max paragraphs, max words, rejecting markdown fences/headings/duplicate paragraphs/hallucinated specifics) and falls back deterministically if an AI response fails validation.

```text
CSV + Assessment Metadata
        |
        v
Local Python Processing
        |
        +----> Validation, Analysis & Statistics
        |
        +----> ProviderManager (Deterministic | Ollama Local | Groq Aggregate-Only)
        |             |                               |
        |             +--> Local Loopback Ollama      +--> Sanitized Aggregate JSON -> Groq API
        |                                                       (explicit consent required)
        v
Local Contract & Factual Validation
        |
        v
DOCX (python-docx) & Local PDF (ReportLab)
        |
        v
Post-Generation Document & Integrity Verification
```

---

## Project Structure

```text
├── assets/
│   └── logo.png                  # Unmodified copy of supplied PKCERT crest
├── config/
│   ├── settings.json             # Organization defaults, PDF backend, Ollama/Groq config
│   └── metadata_template.json    # Sample assessment metadata template
├── input/                        # Local input directory (CSV files excluded from Git)
├── output/                       # Local output directory (DOCX/PDF excluded from Git)
├── src/
│   ├── ai/
│   │   ├── base_provider.py      # Common provider ABC, status models, normalized errors
│   │   ├── content_validator.py  # Per-section output contracts & factual checks
│   │   ├── deterministic_provider.py
│   │   ├── groq_provider.py      # Aggregate-only Groq Cloud adapter
│   │   ├── ollama_provider.py    # Loopback-only local Ollama HTTP adapter
│   │   ├── privacy_policy.py     # Outbound allowlists, loopback checks, consent text
│   │   └── provider_manager.py   # Provider routing without silent fallback
│   ├── analyzer.py
│   ├── chart_generator.py
│   ├── csv_reader.py
│   ├── data_models.py
│   ├── docx_generator.py         # 1-inch margins, justified prose, fixed WPS-safe tables
│   ├── groq_narrator.py          # Compatibility wrapper around src.ai.groq_provider
│   ├── integrity_checker.py      # Completeness + saved DOCX/PDF document verification
│   ├── main.py                   # CLI entrypoint and pipeline orchestrator
│   ├── paths.py                  # Source-tree & PyInstaller frozen executable path resolver
│   ├── pdf_generator.py          # Local ReportLab PDF generator
│   ├── privacy_guard.py          # Compatibility re-export of src.ai.privacy_policy
│   ├── recommendation_engine.py
│   ├── report_content.py
│   ├── text_sanitizer.py         # XML control char, mojibake, gibberish & symbol filtering
│   ├── ui.py                     # 4-stage Tkinter desktop UI
│   └── validator.py
├── tests/
│   ├── fixtures/                 # Synthetic non-confidential test CSV & metadata fixtures
│   └── test_*.py
├── .env.example
├── .gitignore
├── build_exe.ps1                 # Build standalone Windows .exe via PyInstaller
├── install.bat                   # One-click Windows installer (double-click after git clone)
├── install.ps1                   # PowerShell installer (builds & creates Desktop/Start Menu shortcuts)
├── logo.png
├── PKCERT_Report_Generator.spec  # PyInstaller bundle specification
├── requirements.txt
├── uninstall.bat                 # Cleanly removes installed app & shortcuts
├── uninstall.ps1
└── README.md
```

---

## Installation

### Option A: One-Click Windows Install (Recommended after `git clone`)

1. Ensure Python 3.11+ (e.g., Python 3.12) is installed.
2. Double-click **`install.bat`** (or run `.\install.ps1` in PowerShell).
   This automatically creates `.venv`, installs dependencies, builds **`PKCERT Report Generator.exe`** in the repository root, installs the application to `%LOCALAPPDATA%\Programs\PKCERT Report Generator\`, and adds **Desktop** and **Start Menu** shortcuts named **PKCERT Report Generator**.
3. Launch **PKCERT Report Generator** from your Desktop, Start Menu, or directly via `PKCERT Report Generator.exe` in this folder. *(Run `uninstall.bat` anytime to remove the installed copy and shortcuts.)*

### Option B: Manual Virtual Environment Setup

1. Create and activate a Python virtual environment (Python 3.11+ recommended):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
4. No office suite (neither Microsoft Office nor LibreOffice) is required. Generated `.docx` files open cleanly in **WPS Writer** and Microsoft Word, and `.pdf` files are generated locally via **ReportLab**.

---

## Local AI Setup (Ollama)

To enable local AI-assisted Executive Summary and contextual note generation, install Ollama and pull any supported model on the target workstation:

1. **Install Ollama** from https://ollama.com/download and verify `ollama --version`.
2. **Pull your chosen model** locally (for example `llama3.1:8b` or `llama3.2`):
   ```powershell
   ollama pull llama3.1:8b
   ```
3. **Configure `.env`** (or `config/settings.json` under `ai.ollama`) — default is `auto`, which detects installed models on the target machine:
   ```text
   OLLAMA_BASE_URL=http://127.0.0.1:11434
   OLLAMA_MODEL=auto
   ```
   *(You can also pick any installed tag directly from the **Ollama Model** dropdown + **Refresh Models** button in Stage 2 of the Desktop UI, or pass `--ollama-model llama3.1:8b` in CLI. Loopback hosts `127.0.0.1` / `localhost` / `::1` are enforced by default.)*
4. **Start the local Ollama service**:
   ```powershell
   ollama serve
   ```
5. **Test the connection** in the Desktop UI (select **Ollama (Local AI)** in Stage 2 and click **Test Connection**) or run via CLI:
   ```powershell
   .\.venv\Scripts\python -m src.main --csv tests\fixtures\synthetic_sample_assessment.csv --metadata tests\fixtures\synthetic_metadata.json --provider ollama
   ```

---

## Optional Groq Setup (Cloud Aggregate-Only)

1. Set your API key in `.env`:
   ```text
   GROQ_API_KEY=your_api_key_here
   ```
2. Model selection is configurable in `config/settings.json` under `privacy.groq.model` (default: `openai/gpt-oss-20b` with `fallback_models`).
3. Explicit user confirmation is required before every Groq assessment run. **Never** enable Groq without reviewing the disclosure: approved aggregate counts (`total_findings`, `severity_distribution`, `severity_percentages`, and generic `vulnerability_categories`) are sent to Groq's external API, while all raw findings, descriptions, endpoints, URLs, IPs, payloads, source code, CVSS vectors, and metadata stay strictly on your machine.

---

## Running the Application

### Desktop UI (Recommended)

```powershell
.\.venv\Scripts\python -m src.ui
```
*(Or `.\.venv\Scripts\python src\ui.py` / `.\.venv\Scripts\python -m src.main --gui`)*

Follow the 4 stages in the window:
1. **Stage 1: Assessment Input** — Browse for the findings CSV, optional metadata JSON (or fill in the **Assessment Metadata** tab), and output folder.
2. **Stage 2: AI Provider** — Choose **Deterministic Python**, **Ollama (Local AI)**, or **Groq (Cloud AI)**, select or refresh your local Ollama model (`auto`, `llama3.1:8b`, `llama3.2`, etc.), and click **Test Connection** to verify readiness.
3. **Stage 3: Report Configuration** — Optionally set a custom output filename, collision policy (`Auto-increment _v2/_v3`, `Overwrite`, or `Fail`), and toggle **Editable DOCX (Word / WPS)** and/or **Local PDF (ReportLab)** outputs.
4. **Stage 4: Generation and Results** — Click **Generate Report** to run in a non-blocking background thread with 7-stage progress, then click **Open DOCX**, **Open PDF**, or **Open Output Folder**.

### Standalone Windows Executable (`.exe`)

Double-click **`PKCERT Report Generator.exe`** in the repository root (or launch **PKCERT Report Generator** from your Desktop / Start Menu after running `install.bat`). No Python installation is needed once built. Generated reports default to an `output\` folder alongside the executable (or any output directory chosen in Stage 1), and optional `.env` / `config\settings.json` overrides placed next to the `.exe` are picked up automatically.

To rebuild `PKCERT Report Generator.exe`:
```powershell
.\build_exe.ps1
```

### Command-Line Interface (CLI)

- **Deterministic (No AI, DOCX + PDF)**:
  ```powershell
  .\.venv\Scripts\python -m src.main --csv path\to\assessment.csv --metadata path\to\metadata.json --provider deterministic --format both
  ```
- **DOCX Only**:
  ```powershell
  .\.venv\Scripts\python -m src.main --csv path\to\assessment.csv --metadata path\to\metadata.json --format docx
  ```
- **Ollama (Local AI, auto-detected or explicit tag like `llama3.1:8b`)**:
  ```powershell
  .\.venv\Scripts\python -m src.main --csv path\to\assessment.csv --metadata path\to\metadata.json --provider ollama --ollama-model llama3.1:8b
  ```
- **Groq (Cloud Aggregate-Only)**:
  ```powershell
  .\.venv\Scripts\python -m src.main --csv path\to\assessment.csv --metadata path\to\metadata.json --provider groq
  ```

---

## Testing

All automated tests run cleanly offline using synthetic data and mocked Ollama/Groq responses—no Ollama installation or live Groq key is required:

```powershell
.\.venv\Scripts\python -m pytest -v
```

---

## Troubleshooting

- **"Ollama service is not reachable at http://127.0.0.1:11434"**: Ensure Ollama is installed and running (`ollama serve`).
- **"Model '<tag>' is not installed"**: Run `ollama pull <tag>` or update `OLLAMA_MODEL` in `.env` / `Advanced & Ollama Settings` tab to match an installed tag (`ollama list`).
- **"Remote Ollama host '...' is blocked"**: Keep `OLLAMA_BASE_URL` on loopback (`127.0.0.1` or `localhost`).
- **"Groq authentication failed" / "HTTP 404"**: Verify `GROQ_API_KEY` in `.env` and ensure `privacy.groq.model` in `config/settings.json` lists an enabled model on your Groq account.
- **"Cannot write '...' because it is currently open"**: Close the file in WPS Writer / PDF viewer or keep collision handling on **Auto-increment (`_v2`, `_v3`)**.

---

## Git & Security Hygiene

`.gitignore` excludes `.env`, `.env.*` (except `.env.example`), `.venv/`, `input/*`, `output/*`, `*.docx`, `*.pdf`, `config/*.local.json`, and model weight files (`*.gguf`, `*.bin`, `*.safetensors`, `models/`). Always verify `git status` before committing so no confidential CSVs, reports, or keys are staged.
