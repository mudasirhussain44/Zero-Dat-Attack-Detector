import pandas as pd
import os


# ============================================================
# ZERO-DAY ATTACK DETECTOR
# Behavioral Detection Engine
# ============================================================

INPUT_FILE = os.path.join(
    "source_data",
    "security_events.csv"
)

OUTPUT_FILE = os.path.join(
    "source_data",
    "detected_events.csv"
)


# ============================================================
# RISK SCORING FUNCTION
# ============================================================

def calculate_risk(event):
    score = 0
    indicators = []

    # --------------------------------------------------------
    # Unknown process
    # --------------------------------------------------------
    if "unknown" in str(event["process_name"]).lower():
        score += 20
        indicators.append("Unknown process detected")

    # --------------------------------------------------------
    # Suspicious command
    # --------------------------------------------------------
    if int(event["suspicious_command"]) == 1:
        score += 20
        indicators.append("Suspicious command behavior")

    # --------------------------------------------------------
    # Unusual port
    # --------------------------------------------------------
    if int(event["unusual_port"]) == 1:
        score += 15
        indicators.append("Unusual network port")

    # --------------------------------------------------------
    # Network connection
    # --------------------------------------------------------
    if int(event["network_connection"]) == 1:
        score += 5
        indicators.append("Network connection observed")

    # --------------------------------------------------------
    # File modification
    # --------------------------------------------------------
    if int(event["file_modification"]) == 1:
        score += 10
        indicators.append("File modification observed")

    # --------------------------------------------------------
    # Privilege change
    # --------------------------------------------------------
    if int(event["privilege_change"]) == 1:
        score += 20
        indicators.append("Privilege change detected")

    # --------------------------------------------------------
    # Failed login attempts
    # --------------------------------------------------------
    failed_logins = int(event["failed_logins"])

    if failed_logins >= 5:
        score += 20
        indicators.append(
            f"Multiple failed login attempts ({failed_logins})"
        )

    elif failed_logins > 0:
        score += 5
        indicators.append(
            f"Failed login attempt ({failed_logins})"
        )

    # --------------------------------------------------------
    # Combined suspicious behavior
    # --------------------------------------------------------
    suspicious_count = sum([
        int(event["network_connection"]) == 1,
        int(event["file_modification"]) == 1,
        int(event["privilege_change"]) == 1,
        int(event["suspicious_command"]) == 1,
        int(event["unusual_port"]) == 1,
        "unknown" in str(event["process_name"]).lower()
    ])

    if suspicious_count >= 4:
        score += 10
        indicators.append(
            "Multiple suspicious behaviors occurring together"
        )

    # --------------------------------------------------------
    # Limit score to 100
    # --------------------------------------------------------
    score = min(score, 100)

    # --------------------------------------------------------
    # Risk classification
    # --------------------------------------------------------
    if score >= 70:
        risk_level = "HIGH"

    elif score >= 40:
        risk_level = "MEDIUM"

    elif score >= 20:
        risk_level = "LOW"

    else:
        risk_level = "MINIMAL"

    # --------------------------------------------------------
    # Potential unknown-threat classification
    # --------------------------------------------------------
    if score >= 40 and suspicious_count >= 2:
        threat_classification = (
            "Potential Unknown Threat Behavior"
        )
    else:
        threat_classification = "No Strong Unknown-Threat Pattern"

    return score, risk_level, threat_classification, indicators


# ============================================================
# LOAD DATASET
# ============================================================

if not os.path.exists(INPUT_FILE):

    print("=" * 60)
    print("ERROR")
    print("=" * 60)
    print(f"Dataset not found: {INPUT_FILE}")
    print("Please run data_generator.py first.")
    print("=" * 60)

    exit()


df = pd.read_csv(INPUT_FILE)


# ============================================================
# RUN DETECTION ENGINE
# ============================================================

results = []

for _, event in df.iterrows():

    score, risk_level, threat_classification, indicators = (
        calculate_risk(event)
    )

    result = event.to_dict()

    result["risk_score"] = score
    result["risk_level"] = risk_level
    result["threat_classification"] = threat_classification
    result["detected_indicators"] = (
        "; ".join(indicators)
        if indicators
        else "No significant indicators"
    )

    results.append(result)


# ============================================================
# CREATE RESULT DATAFRAME
# ============================================================

results_df = pd.DataFrame(results)


# ============================================================
# SAVE RESULTS
# ============================================================

results_df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# DISPLAY SUMMARY
# ============================================================

print("=" * 65)
print("           ZERO-DAY ATTACK DETECTOR")
print("           BEHAVIORAL DETECTION ENGINE")
print("=" * 65)

print(f"Input dataset : {INPUT_FILE}")
print(f"Output file   : {OUTPUT_FILE}")

print("-" * 65)

print(f"Total events analyzed: {len(results_df)}")

print("\nRisk Level Summary:")
print(
    results_df["risk_level"]
    .value_counts()
    .to_string()
)

print("\nThreat Classification:")
print(
    results_df["threat_classification"]
    .value_counts()
    .to_string()
)

print("-" * 65)

print("Top 10 highest-risk events:")

top_events = results_df.sort_values(
    by="risk_score",
    ascending=False
).head(10)

print(
    top_events[
        [
            "event_id",
            "process_name",
            "risk_score",
            "risk_level",
            "threat_classification"
        ]
    ].to_string(index=False)
)

print("=" * 65)
print("Detection completed successfully!")
print("=" * 65)