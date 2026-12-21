"""
Trains the three classifiers on the Kaggle "Malicious URLs" dataset
(columns: url, type - type is one of benign/defacement/phishing/malware).

The dataset itself doesn't come with features, just raw URLs and a
label, so this pulls in extract_features() from features.py to turn
every URL into a row of numbers before anything gets trained.

A couple of practical calls made here, worth knowing about:

- The full dataset is 651k rows and badly imbalanced (428k benign vs
  32k malware). Training on all of it works but takes a genuinely long
  time for not much accuracy gain, so by default we cap training to
  ROWS_PER_CLASS rows per class, sampled at random. Bump the constant
  below if you've got the patience and hardware for the full set.
- XGBoost is optional. If it's not installed the app still works fine,
  Performance just marks it unavailable.
"""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder, label_binarize
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_curve, auc, classification_report,
)

try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False

from .features import extract_features, FEATURE_COLUMNS

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
METRICS_PATH = MODELS_DIR / "metrics.json"

ROWS_PER_CLASS = 5000  # raise this if you have time to spare and want to use more data
KNOWN_CLASSES = {"benign", "defacement", "phishing", "malware"}

MODEL_SPECS = {
    "gradient_boosting": {
        "label": "Gradient Boosting Classifier",
        "build": lambda: GradientBoostingClassifier(
            n_estimators=180, max_depth=4, learning_rate=0.1, random_state=42
        ),
    },
    "mlp": {
        "label": "Multi-Layer Perceptron",
        "build": lambda: MLPClassifier(
            hidden_layer_sizes=(64, 32), max_iter=500, random_state=42, early_stopping=True
        ),
    },
    "xgboost": {
        "label": "XGBoost Classifier",
        "build": lambda: XGBClassifier(
            n_estimators=250, max_depth=5, learning_rate=0.1,
            eval_metric="mlogloss", random_state=42
        ) if XGBOOST_AVAILABLE else None,
    },
}


def load_dataset(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    cols = {c.lower(): c for c in df.columns}
    if "url" not in cols or "type" not in cols:
        raise ValueError("CSV needs a 'url' column and a 'type' column (benign/defacement/phishing/malware).")

    df = df.rename(columns={cols["url"]: "url", cols["type"]: "type"})
    df["type"] = df["type"].astype(str).str.strip().str.lower()
    df = df[df["type"].isin(KNOWN_CLASSES)]
    df = df.dropna(subset=["url"]).drop_duplicates(subset=["url"])

    if df.empty:
        raise ValueError("No rows left after cleaning - check the 'type' column has benign/defacement/phishing/malware values.")

    return df


def sample_for_training(df: pd.DataFrame) -> pd.DataFrame:
    parts = []
    for cls, group in df.groupby("type"):
        n = min(ROWS_PER_CLASS, len(group))
        parts.append(group.sample(n=n, random_state=42))
    return pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)


def build_features(urls) -> pd.DataFrame:
    rows = []
    for u in urls:
        try:
            rows.append(extract_features(u))
        except Exception:
            rows.append({c: 0 for c in FEATURE_COLUMNS})
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def train_all(csv_path: str) -> dict:
    df = load_dataset(csv_path)
    full_class_counts = df["type"].value_counts().to_dict()

    df = sample_for_training(df)

    X = build_features(df["url"].tolist()).values.astype(float)

    le = LabelEncoder()
    y = le.fit_transform(df["type"].values)
    class_names = list(le.classes_)  # alphabetical, e.g. benign/defacement/malware/phishing

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    y_test_bin = label_binarize(y_test, classes=list(range(len(class_names))))

    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    results = {}
    for key, spec in MODEL_SPECS.items():
        model = spec["build"]()
        if model is None:
            results[key] = {"label": spec["label"], "available": False}
            continue

        t0 = time.time()
        model.fit(X_train_s, y_train)
        train_seconds = round(time.time() - t0, 2)

        y_pred = model.predict(X_test_s)
        y_score = model.predict_proba(X_test_s)

        report = classification_report(y_test, y_pred, target_names=class_names, output_dict=True, zero_division=0)
        per_class = {
            cname: {
                "precision": round(report[cname]["precision"], 4),
                "recall": round(report[cname]["recall"], 4),
                "f1": round(report[cname]["f1-score"], 4),
                "support": int(report[cname]["support"]),
            }
            for cname in class_names
        }

        cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_names)))).tolist()

        # micro-average ROC across all classes (one-vs-rest, aggregated)
        fpr, tpr, _ = roc_curve(y_test_bin.ravel(), y_score.ravel())
        micro_auc = auc(fpr, tpr)
        idx = np.linspace(0, len(fpr) - 1, min(30, len(fpr))).astype(int)

        # per-class AUC too, since "one blended number" hides a lot on an imbalanced set
        per_class_auc = {}
        for i, cname in enumerate(class_names):
            try:
                f_i, t_i, _ = roc_curve(y_test_bin[:, i], y_score[:, i])
                per_class_auc[cname] = round(float(auc(f_i, t_i)), 4)
            except Exception:
                per_class_auc[cname] = None

        results[key] = {
            "label": spec["label"],
            "available": True,
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision_macro": round(float(precision_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "recall_macro": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "f1_macro": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "train_seconds": train_seconds,
            "per_class": per_class,
            "confusion_matrix": {"labels": class_names, "matrix": cm},
            "roc": {
                "fpr": [round(float(x), 4) for x in fpr[idx]],
                "tpr": [round(float(x), 4) for x in tpr[idx]],
                "auc": round(float(micro_auc), 4),
                "per_class_auc": per_class_auc,
            },
        }

        joblib.dump(
            {"model": model, "scaler": scaler, "features": FEATURE_COLUMNS, "classes": class_names},
            MODELS_DIR / f"{key}.joblib",
        )

    feature_importance = []
    if results.get("gradient_boosting", {}).get("available"):
        gb_bundle = joblib.load(MODELS_DIR / "gradient_boosting.joblib")
        importances = gb_bundle["model"].feature_importances_
        feature_importance = sorted(
            [{"feature": f, "importance": round(float(i), 4)} for f, i in zip(FEATURE_COLUMNS, importances)],
            key=lambda x: -x["importance"],
        )[:12]

    metrics = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "dataset_rows_total": int(sum(full_class_counts.values())),
        "dataset_rows_used": int(len(df)),
        "class_names": class_names,
        "class_balance_full": full_class_counts,
        "class_balance_used": df["type"].value_counts().to_dict(),
        "models": results,
        "feature_importance": feature_importance,
        "xgboost_available": XGBOOST_AVAILABLE,
    }

    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    return metrics


def get_metrics() -> dict:
    if not METRICS_PATH.exists():
        return {}
    with open(METRICS_PATH) as f:
        return json.load(f)


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "data/uploads/sample_urls.csv")
    m = train_all(path)
    print(json.dumps({k: v for k, v in m.items() if k != "feature_importance"}, indent=2)[:3000])
