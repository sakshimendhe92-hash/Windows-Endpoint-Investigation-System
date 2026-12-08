from pathlib import Path
import os

ROOT_DIR = Path(__file__).resolve().parent

class Config:
    APP_NAME = "Windows Endpoint Investigation System"
    SECRET_KEY = os.environ.get("WEIS_SECRET_KEY", "local-development-key-change-before-use")
    DATA_DIR = ROOT_DIR / "data"
    CASES_DIR = DATA_DIR / "cases"
    REPORTS_DIR = DATA_DIR / "reports"
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024
