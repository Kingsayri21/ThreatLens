# ThreatLens — Machine Learning-Based Suspicious URL Detection

ThreatLens is an educational web application that uses machine-learning models to classify a URL string into one of four categories: **benign**, **defacement**, **phishing**, or **malware**.

The application provides a browser-based interface for uploading a labelled URL dataset, previewing it, training classifiers, scanning a URL, and reviewing model performance. It is built with Python and Flask, with a frontend made from HTML, CSS, and JavaScript.

> **Important:** ThreatLens is an academic prototype, not a production-grade security product. A prediction is not proof that a URL is safe or harmful. Do not rely on it as the only security check before opening a link.

## Project at a glance

| Item | Description |
|---|---|
| Application | Flask web application |
| Main purpose | URL-string classification |
| Prediction labels | `benign`, `defacement`, `phishing`, `malware` |
| Machine-learning models | Gradient Boosting, Multi-Layer Perceptron (MLP), XGBoost |
| Feature extraction | 23 numerical URL features |
| Data format | CSV with `url` and `type` columns |
| Local database | SQLite for user accounts and scan history |

## How it works

1. **Prepare a labelled dataset.** The training CSV must contain a `url` column and a `type` column. The `type` values must use the supported labels listed above.
2. **Extract URL features.** ThreatLens converts each URL string into numerical signals, including URL and hostname lengths, path and query lengths, punctuation and digit counts, subdomain information, IP-address and port indicators, shortened-link indicators, suspicious-word counts, and character entropy.
3. **Train the classifiers.** The training pipeline cleans the dataset, samples up to 5,000 rows per class, splits the data into training and test sets, scales the features, and trains the available classifiers.
4. **Evaluate the models.** The application records metrics such as accuracy, macro precision, macro recall, macro F1-score, confusion matrix, and ROC/AUC information where available.
5. **Scan a URL.** A signed-in user selects an available model and submits a URL string. The app extracts the same feature set and returns a predicted label, confidence score, class scores, and explanatory signals.

ThreatLens analyses the **text of the URL**. It does not visit the submitted website or retrieve its page content, DNS records, WHOIS information, or live threat-intelligence reputation. The application also has a small allowlist of well-known domains that can be marked as benign by a separate rule; this is a heuristic, not a live safety verification.

## Main features

- User registration, login, and logout.
- CSV dataset upload and validation.
- Dataset preview and class-balance overview.
- Training of Gradient Boosting, MLP, and XGBoost classifiers.
- URL scanning with the available trained models.
- Prediction confidence and class-score display.
- Model performance metrics and visualisations.
- Admin-only console and monitoring pages when an admin account is configured.

## Technology stack

- **Backend:** Python, Flask
- **Machine learning and data processing:** pandas, NumPy, scikit-learn, XGBoost, joblib
- **Frontend:** HTML, CSS, JavaScript
- **Local persistence:** SQLite

## Repository structure

```text
ThreatLens/
├── app.py                    # Flask application and routes
├── requirements.txt          # Python dependencies
├── .env.example              # Example environment-variable names
├── .gitignore                # Excludes local/private/generated files
├── data/
│   └── uploads/
│       └── sample_urls.csv   # Synthetic demonstration data only
├── models/
│   └── .gitkeep              # Trained model files are generated locally
├── src/
│   ├── dataset_utils.py      # CSV validation and dataset selection
│   ├── db.py                 # SQLite users and scan-history functions
│   ├── features.py           # URL feature extraction and explanations
│   └── train.py              # Model training and evaluation pipeline
├── static/
│   ├── css/style.css
│   └── js/                   # Browser-side scripts
├── templates/                # Flask HTML templates
└── tools/
    └── make_sample.py        # Sample-data helper
```

## Getting started

### 1. Requirements

- Python installed and available from the terminal.
- Git (optional, if you are cloning the repository).
- A supported web browser.

### 2. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/ThreatLens.git
cd ThreatLens
```

Alternatively, download the repository ZIP from GitHub and open a terminal in the extracted project folder.

### 3. Create a virtual environment

**Windows PowerShell**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 5. Configure the application secret

Set a private secret key before starting the app. In Windows PowerShell, you can generate one with:

```powershell
$env:THREATLENS_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
```

Keep this value private. Do not commit it, paste it into screenshots, or publish it in the repository. The application can start without this variable for local testing, but a generated development key may change between runs and invalidate existing sessions.

### 6. Start the application

```bash
python app.py
```

Open this address in your browser:

```text
http://127.0.0.1:5000
```

On first startup, the application creates its local SQLite database. If there are no saved model metrics, it attempts to train the models using the bundled synthetic sample CSV. The model files and metrics are generated locally in the `models/` directory and are not included in this repository.

## Using the application

1. Open the local application in your browser.
2. Create an account using the registration page, then log in.
3. Review the bundled demonstration dataset, or upload your own labelled CSV from the Upload page.
4. Check the dataset preview and label distribution.
5. Start model training from the application.
6. Open the Scanner page, enter a URL string, and choose an available model.
7. Review the predicted category, confidence score, class scores, and explanatory signals.
8. Visit Performance and Graphs to inspect the evaluation results.

### Dataset format

The CSV must contain these two columns. Column names are case-insensitive, but use the names below for clarity.

| Column | Required content |
|---|---|
| `url` | The URL string to classify |
| `type` | One supported label: `benign`, `defacement`, `phishing`, or `malware` |

Example format only:

```csv
url,type
https://example.com/sample-page,benign
https://sample.invalid/record-a,phishing
https://sample.invalid/record-b,malware
https://sample.invalid/record-c,defacement
```

The example rows above are illustrative placeholders, not verified threat intelligence. For meaningful experiments, use a reputable dataset that you are permitted to use and whose labels have been checked. Keep private or restricted datasets outside the public repository.

## Demo data and evaluation notice

`data/uploads/sample_urls.csv` contains **120 synthetic demonstration rows** (30 rows for each of the four labels). The sample uses placeholder-style URLs to demonstrate the required CSV format and let a viewer try the workflow.

Because these rows are synthetic and deliberately small, model metrics produced from them are **not evidence of real-world detection accuracy**. Do not quote demo metrics as a benchmark. Evaluate the models on a suitable, independently labelled dataset before drawing conclusions.

## Security, privacy, and responsible use

- Do not commit `.env` files, passwords, secret keys, databases, uploaded private datasets, logs, or generated model files.
- The repository's `.gitignore` is configured to exclude common local and generated files. Review `git status` before every public push.
- The SQLite database stores account records and URL scan history locally. Avoid submitting URLs that contain private tokens, session identifiers, or other confidential query parameters.
- Use a strong, unique password for every account.
- Admin access currently depends on the username being exactly `admin`; this prototype does not have a separate role-management system. Set `THREATLENS_ADMIN_PASSWORD` before the first startup to provision the intended admin account. The registration flow must not be exposed to untrusted users: a public deployment should first reserve the admin username and implement proper role-based access control.
- The built-in Flask server is intended for local development. Do not expose it directly to the public internet or treat this configuration as a production deployment.
- Only upload datasets you are authorised to use, and follow their licences and privacy requirements.
- Use predictions as an educational signal only. Confirm suspicious links with appropriate, trusted security tools and established procedures.

## Known limitations

- Classification is based on URL-string features, not page content or live reputation data.
- Short, unusual, newly created, or obfuscated URLs may be misclassified.
- The allowlist can override a model prediction for listed domains; a listed domain is not guaranteed to be safe in every context.
- Training results depend on the quality, balance, and provenance of the uploaded dataset.
- XGBoost is handled as an optional model in the training code. If it is unavailable in the Python environment, the other supported classifiers can still be used.
- This repository is an educational prototype and has not been presented as a production security service.

## Troubleshooting

**`ModuleNotFoundError` when starting the app**  
Activate the virtual environment and run `python -m pip install -r requirements.txt` again.

**No model is available in the Scanner**  
Check that a valid CSV is selected and run model training from the application. Review the terminal output if training fails.

**CSV upload is rejected**  
Confirm that the file is a readable CSV and includes `url` and `type` columns with at least one supported label.

**XGBoost is unavailable**  
Check the installation output for XGBoost. The application can mark this model unavailable while retaining the other classifiers.

## License

No open-source licence is currently specified in this repository. Unless a licence is added, do not assume that the code is licensed for reuse, redistribution, or commercial use.
