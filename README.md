# WEIS — Windows Endpoint Investigation System

Educational, local, read-only endpoint snapshot and investigation review application.

## Features
- Read-only collection of endpoint details, process metadata, network connection metadata and available Windows event records.
- Explainable review rules with High / Medium / Low / Informational review-priority labels.
- Case storage with SHA-256 integrity verification.
- Case detail, event timeline, case comparison and PDF reports.
- Cross-case dashboard analytics.
- JSON case export and CSV findings export.
- Separate local verification audit history.

## Setup (Windows PowerShell)
Run from this project folder:

```powershell
py -m venv venv
.\\venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Existing data
The `data` directory is created automatically. To preserve existing investigations, copy your old `data` folder into this project before starting it. Do not overwrite or edit original case JSON files manually.

## Important limitations
- Severity labels are review priorities, not proof of malicious activity or compromise.
- A Windows error or critical event requires surrounding context.
- The application is not a certified forensic acquisition tool and does not collect full disk or memory images.
- Use only on systems you own or are authorized to examine.
- Keep exported reports and case files private; they may contain host and user information.
