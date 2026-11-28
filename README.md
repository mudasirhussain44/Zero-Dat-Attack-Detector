# Zero-Dat-Attack-Detector

# 🛡️ Zero-Day Attack Detector

A defensive, academic cybersecurity project that detects **potential unknown-threat behavior** in security events using rule-based scoring, machine-learning anomaly detection, and AI-written analyst reports, all presented in an interactive Streamlit dashboard.

> **Important:** This system analyses behavioral patterns only. A "Potential Unknown Threat Behavior" label means the activity is unusual and risky. It does **not** confirm a zero-day attack, exploitation, or malware.

---

## ✨ Features

- **Synthetic security-event generator** (70 normal + 30 suspicious events)
- **Rule-based behavioral detection** with a 0–100 risk score
- **Anomaly detection** using Isolation Forest
- **Unified risk engine** that combines rule score and anomaly result
- **Security analysis layer** with indicators, interpretation, and recommendations
- **AI reports** per event using Groq (`openai/gpt-oss-120b`) with strict anti-hallucination prompting
- **SQLite storage** of the final results
- **Streamlit dashboard** with Plotly charts and customizable colors

---

## 🧭 How It Works

```
data_generator.py  →  security_events.csv
        ↓
detector.py        →  detected_events.csv      (rule-based risk score)
        ↓
anomaly_detector.py→  anomaly_results.csv      (Isolation Forest)
        ↓
risk_engine.py     →  final_risk_results.csv   (unified score + level)
        ↓
analyzer.py        →  security_analysis.csv    (indicators + recommendations)
        ↓
ai_analyzer.py     →  ai_analysis.csv          (Groq AI reports)
        ↓
import_database.py →  security_database.db     (SQLite)
        ↓
app.py             →  Streamlit dashboard
```

All CSV files are stored in the `source_data/` folder.

### Scoring logic

**Rule-based score (`detector.py`)**

| Indicator | Points |
|---|---|
| Unknown process | +20 |
| Suspicious command | +20 |
| Privilege change | +20 |
| 5+ failed logins | +20 (1–4 failed: +5) |
| Unusual port | +15 |
| File modification | +10 |
| Network connection | +5 |
| 4+ suspicious behaviors together | +10 |

Score is capped at 100.

**Anomaly detection (`anomaly_detector.py`)**
Isolation Forest (`n_estimators=100`, `contamination=0.30`, `random_state=42`) on seven features: network connection, file modification, failed logins, privilege change, suspicious command, unusual port, and risk score.

**Final risk (`risk_engine.py`)**
The anomaly bonus (+8 / +12 / +15 depending on the base score) and a combined-behavior bonus (+5) are added to the rule score.

| Final score | Level |
|---|---|
| 80–100 | CRITICAL |
| 60–79 | HIGH |
| 40–59 | MEDIUM |
| 20–39 | LOW |
| 0–19 | MINIMAL |

---

## 📁 Project Structure

```
zero-day-attack-detector/
├── app.py                  # Streamlit dashboard
├── data_generator.py       # Creates synthetic security events
├── detector.py             # Rule-based behavioral detection
├── anomaly_detector.py     # Isolation Forest anomaly detection
├── risk_engine.py          # Unified risk score and classification
├── analyzer.py             # Indicators, interpretation, recommendations
├── ai_analyzer.py          # Groq AI security reports
├── database.py             # Creates SQLite schema
├── import_database.py      # Loads analysis CSV into SQLite
├── security_database.db    # SQLite database
├── source_data/            # Generated CSV files
└── .streamlit/
    └── secrets.toml        # Groq API key (do NOT commit)
```

---

## ⚙️ Installation

**1. Clone the repository**

```bash
git clone <your-repo-url>
cd zero-day-attack-detector
```

**2. Create a virtual environment (recommended)**

```bash
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # macOS / Linux
```

**3. Install dependencies**

```bash
pip install pandas scikit-learn streamlit plotly groq
```

**4. Add your Groq API key**

Create `.streamlit/secrets.toml`:

```toml
GROQ_API_KEY = "YOUR_GROQ_API_KEY"
```

Or set it as an environment variable:

```bash
export GROQ_API_KEY="YOUR_GROQ_API_KEY"      # macOS / Linux
setx GROQ_API_KEY "YOUR_GROQ_API_KEY"        # Windows
```

> ⚠️ Add `.streamlit/secrets.toml` to `.gitignore`. Never push API keys to GitHub.

---

## ▶️ Usage

Run the pipeline **in this order**:

```bash
python data_generator.py
python detector.py
python anomaly_detector.py
python risk_engine.py
python analyzer.py
python ai_analyzer.py        # requires Groq API key
python database.py
python import_database.py
```

Then launch the dashboard:

```bash
streamlit run app.py
```

---

## 📊 Dashboard Pages

| Page | Purpose |
|---|---|
| **Dashboard** | Overview of risk levels, anomalies, and top events |
| **Color Control** | Explains risk colors used across the app |
| **Mitigation** | Recommended defensive actions |
| **Use Cases** | Real-world scenarios such as SOC operations |
| **Event Log** | Browse and filter all security events |
| **Threat Hunting** | Investigate suspicious events |
| **AI Intel** | Groq-generated report per event |
| **System** | Status of pipeline files and data |

The sidebar also lets you change the dashboard background and card colors (visual only, data is unaffected).

---

## 🤖 AI Analysis Design

The AI prompt enforces strict rules so reports stay evidence-based:

- Never claim a confirmed zero-day, exploit, malware, or compromise
- Never invent processes, commands, or network activity
- Separate *observed indicators* from *confirmed activity*
- Always end with an **Accuracy Note**

Each report follows six sections: Risk Summary, Observed Indicators, Anomaly Interpretation, Potential Unknown-Threat Assessment, Recommended Defensive Actions, Accuracy Note. Requests use `temperature=0.2`, with 3 retries on failure.

---

## 🗄️ Database

SQLite file `security_database.db` with:

- `security_events`: schema created by `database.py`
- `security_analysis`: full analysis results imported by `import_database.py`

---

## ⚠️ Limitations

- Uses **synthetic data**, not real network or endpoint logs
- Isolation Forest assumes a fixed 30% contamination rate
- Behavioral detection cannot confirm a true zero-day
- AI reports depend only on the supplied event fields

## 🚀 Future Improvements

- Real log ingestion (Windows Event Logs, Sysmon, Zeek)
- Model comparison (One-Class SVM, Autoencoder, LOF)
- Real-time streaming and alerting
- Source/destination IP and user-level analysis
- Dashboard authentication

---

## 👤 Author

**Mudasir**
Data Science Student | Data Analyst | Content Creator

---

## 📄 License

This project is for educational and academic purposes.
