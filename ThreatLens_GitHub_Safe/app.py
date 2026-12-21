
import os
import sys
import json
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash, jsonify
)
from werkzeug.utils import secure_filename
import joblib
import numpy as np

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.db import init_db, create_user, verify_user, login_required, admin_required, record_login, log_scan, get_all_users, get_recent_scans
from src.dataset_utils import (
    validate_csv, set_active_dataset, get_active_dataset, preview_dataset, UPLOAD_DIR
)
from src.train import train_all, get_metrics, FEATURE_COLUMNS, MODELS_DIR
from src.features import extract_features, explain_features, is_known_safe

app = Flask(__name__)
# Set THREATLENS_SECRET_KEY in your environment for a stable deployment secret.
# A random key is used for local development when the environment variable is absent.
app.secret_key = os.environ.get("THREATLENS_SECRET_KEY") or os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024  # 15 MB upload cap


def ensure_bootstrapped():
    """First-run setup: init the user DB and train models on the bundled
    sample dataset if no models exist yet, so every page works immediately."""
    init_db()
    if not (MODELS_DIR / "metrics.json").exists():
        try:
            train_all(get_active_dataset())
        except Exception as e:
            print(f"[startup] Initial training failed: {e}", file=sys.stderr)


def load_model_bundle(key: str):
    path = MODELS_DIR / f"{key}.joblib"
    if not path.exists():
        return None
    return joblib.load(path)


#public

@app.route("/")
def home():
    metrics = get_metrics()
    best_accuracy = 0
    if metrics.get("models"):
        accs = [m["accuracy"] for m in metrics["models"].values() if m.get("available")]
        best_accuracy = round(max(accs) * 100, 1) if accs else 0
    return render_template("home.html", best_accuracy=best_accuracy, metrics=metrics)




#auth

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if verify_user(username, password):
            session["username"] = username.strip()
            record_login(username)
            flash("Logged in successfully.", "success")
            if username.strip() == "admin":
                return redirect(url_for("admin_console"))
            return redirect(url_for("scanner"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if password != confirm:
            flash("Passwords do not match.", "error")
        else:
            ok, message = create_user(username, password)
            flash(message, "success" if ok else "error")
            if ok:
                return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "success")
    return redirect(url_for("home"))


#protected pages

@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        file = request.files.get("dataset")
        if not file or file.filename == "":
            flash("Choose a CSV file first.", "error")
            return redirect(url_for("upload"))

        filename = secure_filename(file.filename)
        if not filename.lower().endswith(".csv"):
            flash("Only .csv files are accepted.", "error")
            return redirect(url_for("upload"))

        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        save_path = UPLOAD_DIR / filename
        file.save(save_path)

        valid, message = validate_csv(save_path)
        if not valid:
            save_path.unlink(missing_ok=True)
            flash(f"Upload rejected: {message}", "error")
            return redirect(url_for("upload"))

        set_active_dataset(str(save_path))
        flash("Dataset uploaded successfully! Review it, then train the models.", "success")
        return redirect(url_for("dataset"))

    return render_template("upload.html", active_dataset=Path(get_active_dataset()).name)


@app.route("/dataset")
@login_required
def dataset():
    active = get_active_dataset()
    try:
        preview = preview_dataset(active)
    except Exception as e:
        flash(f"Could not read the active dataset: {e}", "error")
        preview = {"columns": [], "rows": [], "url_col": "url", "type_col": "type", "total_rows": 0, "shown_rows": 0, "class_balance": {}}
    return render_template("dataset.html", preview=preview, active_dataset=Path(active).name)


@app.route("/train", methods=["POST"])
@login_required
def train():
    try:
        train_all(get_active_dataset())
        flash("Models trained successfully on the active dataset.", "success")
    except Exception as e:
        flash(f"Training failed: {e}", "error")
    return redirect(url_for("performance"))


@app.route("/scanner")
@login_required
def scanner():
    metrics = get_metrics()
    available_models = [
        {"key": k, "label": m["label"]}
        for k, m in metrics.get("models", {}).items()
        if m.get("available")
    ]
    return render_template("scanner.html", available_models=available_models, is_admin=(session.get("username") == "admin"))


@app.route("/api/scan", methods=["POST"])
@login_required
def api_scan():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    model_key = data.get("model") or "gradient_boosting"

    if not url:
        return jsonify({"error": "Please enter a URL."}), 400

    bundle = load_model_bundle(model_key)
    if bundle is None:
        return jsonify({"error": f"Model '{model_key}' is not available. Train the models first."}), 400

    feats = extract_features(url)
    X = np.array([[feats[c] for c in bundle["features"]]], dtype=float)
    X_scaled = bundle["scaler"].transform(X)

    model = bundle["model"]
    classes = bundle["classes"]  # e.g. ['benign', 'defacement', 'malware', 'phishing']

    pred_idx = int(model.predict(X_scaled)[0])
    label = classes[pred_idx]
    proba = model.predict_proba(X_scaled)[0]
    confidence = float(proba[pred_idx])
    class_probabilities = {c: round(float(p), 4) for c, p in zip(classes, proba)}

    override_note = None
    if is_known_safe(url):
        override_note = "Recognized as a well-known domain — overriding the model's raw output."
        label = "benign"
        confidence = 0.99
       
        class_probabilities = {c: (0.99 if c == "benign" else round(0.01 / (len(classes) - 1), 4)) for c in classes}

    log_scan(session["username"], url, label, confidence, bundle["model"].__class__.__name__)

    return jsonify({
        "url": url,
        "prediction": label,
        "confidence": round(confidence, 4),
        "class_probabilities": class_probabilities,
        "model_used": bundle["model"].__class__.__name__,
        "features": feats,
        "flagged_signals": explain_features(feats),
        "override_note": override_note,
    })


@app.route("/admin")
@admin_required
def admin_console():
    metrics = get_metrics()
    users = get_all_users()
    scans = get_recent_scans(1000)

    best_accuracy = 0
    if metrics.get("models"):
        accs = [m["accuracy"] for m in metrics["models"].values() if m.get("available")]
        best_accuracy = round(max(accs) * 100, 1) if accs else 0

    stats = {
        "user_count": len(users),
        "scan_count": len(scans),
        "best_accuracy": best_accuracy,
        "dataset_rows": metrics.get("dataset_rows_used", 0),
        "models_trained": sum(1 for m in metrics.get("models", {}).values() if m.get("available")),
    }
    return render_template("admin.html", stats=stats, recent_scans=scans[:8])


@app.route("/monitor")
@admin_required
def monitor():
    users = get_all_users()
    scans = get_recent_scans(200)
    return render_template("monitor.html", users=users, scans=scans)


@app.route("/performance")
@login_required
def performance():
    metrics = get_metrics()
    return render_template("performance.html", metrics=metrics)


@app.route("/graphs")
@login_required
def graphs():
    metrics = get_metrics()
    return render_template("graphs.html", metrics=metrics)


@app.route("/api/metrics")
@admin_required
def api_metrics():
    return jsonify(get_metrics())


ensure_bootstrapped()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
