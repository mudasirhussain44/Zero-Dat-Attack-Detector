import pandas as pd
import os


# ============================================================
# ZERO-DAY ATTACK DETECTOR
# UNIFIED RISK ENGINE
# ============================================================

INPUT_FILE = os.path.join(
    "source_data",
    "anomaly_results.csv"
)

OUTPUT_FILE = os.path.join(
    "source_data",
    "final_risk_results.csv"
)


# ============================================================
# LOAD ANOMALY RESULTS
# ============================================================

if not os.path.exists(INPUT_FILE):

    print("=" * 70)
    print("ERROR")
    print("=" * 70)
    print(f"File not found: {INPUT_FILE}")
    print("Please run anomaly_detector.py first.")
    print("=" * 70)

    exit()


df = pd.read_csv(INPUT_FILE)


# ============================================================
# UNIFIED RISK SCORE
# ============================================================

def calculate_final_score(row):

    # Start with the rule-based detector score
    score = float(row["risk_score"])

    # Add anomaly contribution
    #
    # A detected anomaly increases the final risk score.
    # The anomaly score itself is NOT directly converted
    # into risk points because Isolation Forest scores are
    # model-dependent.
    if row["anomaly_status"] == "ANOMALY":

        if row["risk_score"] >= 70:
            score += 15

        elif row["risk_score"] >= 40:
            score += 12

        else:
            score += 8

    # Additional combined behavioral evidence
    suspicious_count = 0

    indicators = [
        "network_connection",
        "file_modification",
        "privilege_change",
        "suspicious_command",
        "unusual_port"
    ]

    for indicator in indicators:

        if str(row[indicator]).lower() == "true":
            suspicious_count += 1

    # Multiple suspicious behaviors + anomaly
    if (
        row["anomaly_status"] == "ANOMALY"
        and suspicious_count >= 3
    ):
        score += 5

    # Keep score within 0-100
    return min(round(score), 100)


df["final_risk_score"] = df.apply(
    calculate_final_score,
    axis=1
)


# ============================================================
# FINAL RISK LEVEL
# ============================================================

def determine_risk_level(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 60:
        return "HIGH"

    elif score >= 40:
        return "MEDIUM"

    elif score >= 20:
        return "LOW"

    else:
        return "MINIMAL"


df["final_risk_level"] = df["final_risk_score"].apply(
    determine_risk_level
)


# ============================================================
# FINAL THREAT CLASSIFICATION
# ============================================================

def classify_threat(row):

    score = row["final_risk_score"]

    anomaly = row["anomaly_status"]

    original_classification = row[
        "threat_classification"
    ]

    # High-confidence behavioral combination
    if (
        score >= 60
        and anomaly == "ANOMALY"
    ):
        return "Potential Unknown Threat Behavior"

    # Existing rule-based suspicious behavior
    elif (
        original_classification
        == "Potential Unknown Threat Behavior"
    ):
        return "Potential Unknown Threat Behavior"

    # Anomaly with moderate risk
    elif (
        anomaly == "ANOMALY"
        and score >= 40
    ):
        return "Suspicious Anomalous Behavior"

    return "No Strong Unknown-Threat Pattern"


df["final_threat_classification"] = df.apply(
    classify_threat,
    axis=1
)


# ============================================================
# RECOMMENDED ACTION
# ============================================================

def recommended_action(row):

    level = row["final_risk_level"]

    if level == "CRITICAL":
        return "Immediate security investigation recommended"

    elif level == "HIGH":
        return "Priority security investigation recommended"

    elif level == "MEDIUM":
        return "Further behavioral analysis recommended"

    elif level == "LOW":
        return "Monitor and review if behavior persists"

    return "No immediate action based on current indicators"


df["recommended_action"] = df.apply(
    recommended_action,
    axis=1
)


# ============================================================
# SAVE FINAL RESULTS
# ============================================================

df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# DISPLAY RESULTS
# ============================================================

print("=" * 75)
print("              ZERO-DAY ATTACK DETECTOR")
print("              UNIFIED RISK ENGINE")
print("=" * 75)

print(f"Input file  : {INPUT_FILE}")
print(f"Output file : {OUTPUT_FILE}")

print("-" * 75)

print(f"Total events analyzed: {len(df)}")


# ============================================================
# FINAL RISK SUMMARY
# ============================================================

print("\nFinal Risk Level Summary:")

print(
    df["final_risk_level"]
    .value_counts()
    .to_string()
)


# ============================================================
# FINAL THREAT SUMMARY
# ============================================================

print("\nFinal Threat Classification:")

print(
    df["final_threat_classification"]
    .value_counts()
    .to_string()
)


# ============================================================
# TOP RISK EVENTS
# ============================================================

print("\nTop 10 Highest-Risk Events:")

top_events = df.sort_values(
    by="final_risk_score",
    ascending=False
).head(10)


print(
    top_events[
        [
            "event_id",
            "process_name",
            "risk_score",
            "anomaly_status",
            "final_risk_score",
            "final_risk_level",
            "final_threat_classification"
        ]
    ].to_string(index=False)
)


# ============================================================
# COMPLETION MESSAGE
# ============================================================

print("=" * 75)
print("Unified risk analysis completed successfully!")
print("=" * 75)
print(f"Results saved to: {OUTPUT_FILE}")
print("=" * 75)