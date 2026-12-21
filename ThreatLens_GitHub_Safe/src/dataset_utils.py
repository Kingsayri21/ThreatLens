

from pathlib import Path
import pandas as pd

from .train import KNOWN_CLASSES

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = ROOT / "data" / "uploads"
ACTIVE_DATASET_PATH = ROOT / "data" / "active_dataset.txt"
DEFAULT_DATASET = UPLOAD_DIR / "sample_urls.csv"


def validate_csv(path) -> tuple[bool, str]:
    try:
        df = pd.read_csv(path, nrows=200)
    except Exception as e:
        return False, f"Couldn't read that as a CSV: {e}"

    cols = {c.lower() for c in df.columns}
    if "url" not in cols or "type" not in cols:
        return False, "Expected a 'url' column and a 'type' column (benign/defacement/phishing/malware)."

    type_col = [c for c in df.columns if c.lower() == "type"][0]
    found_labels = set(df[type_col].astype(str).str.strip().str.lower().unique())
    if not (found_labels & KNOWN_CLASSES):
        return False, f"The 'type' column doesn't contain any recognized labels. Expected some of: {sorted(KNOWN_CLASSES)}"

    return True, "ok"


def set_active_dataset(path):
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with open(ACTIVE_DATASET_PATH, "w") as f:
        f.write(str(path))


def get_active_dataset() -> str:
    if ACTIVE_DATASET_PATH.exists():
        stored = ACTIVE_DATASET_PATH.read_text().strip()
        if stored and Path(stored).exists():
            return stored
    return str(DEFAULT_DATASET)


def preview_dataset(path, n_rows: int = 150) -> dict:
    df = pd.read_csv(path)
    cols = {c.lower(): c for c in df.columns}
    url_col = cols.get("url", df.columns[0])
    type_col = cols.get("type", df.columns[-1])

    preview = df.head(n_rows)
    return {
        "columns": [url_col, type_col],
        "rows": preview[[url_col, type_col]].to_dict(orient="records"),
        "url_col": url_col,
        "type_col": type_col,
        "total_rows": len(df),
        "shown_rows": len(preview),
        "class_balance": df[type_col].astype(str).str.strip().str.lower().value_counts().to_dict(),
    }
