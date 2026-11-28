import pandas as pd
import os

from sklearn.ensemble import IsolationForest


# ============================================================
# ZERO-DAY ATTACK DETECTOR
# Anomaly Detection Engine
# ============================================================

INPUT_FILE = os.path.join(
    "source_data",
    "detected_events.csv"
)

OUTPUT_FILE = os.path.join(
    "source_data",
    "anomaly_results.csv"
)


# ============================================================
# LOAD DETECTED EVENTS
# ============================================================

if not os.path.exists(INPUT_FILE):

    print("=" * 65)
    print("ERROR")
    print("=" * 65)
    print(f"File not found: {INPUT_FILE}")
    print("Please run detector.py first.")
    print("=" * 65)

    exit()


df = pd.read_csv(INPUT_FILE)


# ============================================================
# SELECT BEHAVIORAL FEATURES
# ============================================================

features = [
    "network_connection",
    "file_modification",
    "failed_logins",
    "privilege_change",
    "suspicious_command",
    "unusual_port",
    "risk_score"
]


X = df[features].copy()


# ============================================================
# ISOLATION FOREST
# ============================================================

model = IsolationForest(
    n_estimators=100,
    contamination=0.30,
    random_state=42
)


model.fit(X)


# ============================================================
# PREDICT ANOMALIES
# ============================================================

df["anomaly_prediction"] = model.predict(X)

df["anomaly_score"] = model.decision_function(X)


# ============================================================
# CONVERT PREDICTION
# ============================================================

df["anomaly_status"] = df["anomaly_prediction"].apply(
    lambda x: "ANOMALY" if x == -1 else "NORMAL"
)


# ============================================================
# ANOMALY INTERPRETATION
# ============================================================

def classify_anomaly(row):

    if row["anomaly_status"] == "ANOMALY":

        if row["risk_score"] >= 70:
            return "High-Risk Anomalous Behavior"

        elif row["risk_score"] >= 40:
            return "Suspicious Anomalous Behavior"

        else:
            return "Unusual Behavior"

    return "Normal Behavioral Pattern"


df["anomaly_classification"] = df.apply(
    classify_anomaly,
    axis=1
)


# ============================================================
# FINAL UNKNOWN-THREAT INDICATOR
# ============================================================

def unknown_threat_indicator(row):

    if (
        row["anomaly_status"] == "ANOMALY"
        and row["risk_score"] >= 40
    ):
        return "Potential Unknown Threat Behavior"

    return "No Strong Unknown-Threat Pattern"


df["unknown_threat_indicator"] = df.apply(
    unknown_threat_indicator,
    axis=1
)


# ============================================================
# SAVE RESULTS
# ============================================================

df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# DISPLAY RESULTS
# ============================================================

print("=" * 70)
print("           ZERO-DAY ATTACK DETECTOR")
print("           ANOMALY DETECTION ENGINE")
print("=" * 70)

print(f"Input file  : {INPUT_FILE}")
print(f"Output file : {OUTPUT_FILE}")

print("-" * 70)

print(f"Total events analyzed: {len(df)}")

print("\nAnomaly Summary:")
print(
    df["anomaly_status"]
    .value_counts()
    .to_string()
)

print("\nAnomaly Classification:")
print(
    df["anomaly_classification"]
    .value_counts()
    .to_string()
)

print("\nUnknown-Threat Indicator:")
print(
    df["unknown_threat_indicator"]
    .value_counts()
    .to_string()
)

print("-" * 70)

print("Most anomalous events:")

anomalies = df[
    df["anomaly_status"] == "ANOMALY"
].sort_values(
    by="anomaly_score"
).head(10)


print(
    anomalies[
        [
            "event_id",
            "process_name",
            "risk_score",
            "risk_level",
            "anomaly_score",
            "anomaly_status",
            "unknown_threat_indicator"
        ]
    ].to_string(index=False)
)

print("=" * 70)
print("Anomaly detection completed successfully!")
print("=" * 70)