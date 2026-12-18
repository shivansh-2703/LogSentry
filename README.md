# 🛡️ LogSentry — Security Log Analyzer

**LogSentry** is a local, privacy-friendly web dashboard that turns HTTP server logs into readable security insights. Upload a CSV, inspect traffic patterns, review heuristic alerts, investigate noisy IPs, and export reports.

> This is a defensive learning and portfolio project. Detection rules are transparent heuristics, not proof of compromise. The included dataset is synthetic.

## Features

- Interactive dashboard with request volume, HTTP status distribution, and key metrics.
- CSV upload with schema validation and helpful error messages.
- Detection rules for repeated authentication failures, sensitive-path probing, high request bursts, and repeated server errors.
- Severity labels (Critical / High / Medium) with investigation recommendations.
- IP-level alert summary, status/IP filters, and CSV exports.
- Synthetic demo dataset — works without API keys, accounts, or external services.
- Unit tests for core parsing and detection logic.

## Quick start

### 1. Requirements

- Python 3.10 or newer
- pip

### 2. Create an environment and install packages

**Windows (PowerShell)**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Run the dashboard

```bash
streamlit run app.py
```

Streamlit will print a local URL (usually `http://localhost:8501`). The demo dataset is enabled by default.

## CSV format

Required columns:

| Column | Example | Description |
|---|---|---|
| `timestamp` | `2026-12-18T08:30:00Z` | Date/time parseable by pandas |
| `ip` | `203.0.113.10` | Client IP address |
| `method` | `GET` | HTTP method |
| `path` | `/login` | Requested path |
| `status` | `401` | HTTP response status |

Optional columns: `user_agent`, `response_bytes`. Missing optional columns are filled automatically. The app expects CSV, not raw Apache/Nginx text logs; export or transform your logs to this schema first.

## Detection logic

| Rule | Trigger | Default severity |
|---|---|---|
| Repeated authentication failures | 5 or more 401/403 responses from one IP | High |
| Sensitive-path probing | Requests for common sensitive/admin paths | High; Critical at 5+ matches |
| High request burst | 30 or more requests from one IP in a rolling 5-minute window | High |
| Repeated server errors | 5 or more 5xx responses from one IP | Medium |

Thresholds are intentionally simple and visible in `src/logsentry.py` so they can be tuned for a test environment. A legitimate monitoring tool should add allowlists, baselines, configurable thresholds, and context-aware correlation before operational use.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
LogSentry/
├── app.py                 # Streamlit dashboard
├── src/
│   └── logsentry.py       # CSV normalization and detection engine
├── tests/
│   └── test_logsentry.py  # Unit tests
├── data/
│   └── sample_logs.csv    # Synthetic demo data
├── .streamlit/config.toml # Dashboard theme
├── requirements.txt
├── .gitignore
└── README.md
```

## GitHub upload

1. Extract the ZIP.
2. Open the extracted `LogSentry` folder.
3. Create a new GitHub repository named `LogSentry`.
4. Upload the folder contents (not the ZIP itself), or run:

```bash
git init
git add .
git commit -m "Initial commit: LogSentry security log analyzer"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/LogSentry.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your GitHub username.

## Resume description

**LogSentry | Python, Streamlit, Pandas, Plotly**  
Built a privacy-friendly security log analysis dashboard that parses HTTP event data, detects suspicious traffic patterns using explainable heuristics, visualizes request trends, and exports investigation reports. Added schema validation and unit tests for the detection engine.

## Roadmap ideas

- Add Apache/Nginx combined-log parser.
- Add configurable thresholds and trusted-IP allowlists.
- Add time-range comparisons and alert acknowledgement.
- Add Docker support and CI with GitHub Actions.

## License

MIT — see [LICENSE](LICENSE).
