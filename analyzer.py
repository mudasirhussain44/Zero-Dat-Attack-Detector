import pandas as pd
import os


# ============================================================
# ZERO-DAY ATTACK DETECTOR
# SECURITY ANALYZER
# ============================================================

INPUT_FILE = os.path.join(
    "source_data",
    "final_risk_results.csv"
)

OUTPUT_FILE = os.path.join(
    "source_data",
    "security_analysis.csv"
)


# ============================================================
# LOAD FINAL RISK RESULTS
# ============================================================

if not os.path.exists(INPUT_FILE):

    print("=" * 70)
    print("ERROR")
    print("=" * 70)
    print(f"File not found: {INPUT_FILE}")
    print("Please run risk_engine.py first.")
    print("=" * 70)

    exit()


df = pd.read_csv(INPUT_FILE)


# ============================================================
# BEHAVIORAL INDICATOR ANALYSIS
# ============================================================

def get_indicators(row):

    indicators = []

    if str(row["network_connection"]).lower() == "true":
        indicators.append(
            "Network connection observed"
        )

    if str(row["file_modification"]).lower() == "true":
        indicators.append(
            "File modification behavior observed"
        )

    if str(row["failed_logins"]).isdigit():

        failed_logins = int(row["failed_logins"])

        if failed_logins >= 5:
            indicators.append(
                f"Repeated failed login activity ({failed_logins} attempts)"
            )

        elif failed_logins > 0:
            indicators.append(
                f"Failed login activity ({failed_logins} attempts)"
            )

    if str(row["privilege_change"]).lower() == "true":
        indicators.append(
            "Privilege change observed"
        )

    if str(row["suspicious_command"]).lower() == "true":
        indicators.append(
            "Suspicious command execution indicator observed"
        )

    if str(row["unusual_port"]).lower() == "true":
        indicators.append(
            "Unusual port usage indicator observed"
        )

    if "unknown_process" in str(row["process_name"]).lower():
        indicators.append(
            "Unknown process name observed"
        )

    if "unknown_service" in str(row["process_name"]).lower():
        indicators.append(
            "Unknown service process observed"
        )

    if not indicators:
        indicators.append(
            "No strong suspicious behavioral indicators detected"
        )

    return "; ".join(indicators)


df["behavioral_indicators"] = df.apply(
    get_indicators,
    axis=1
)


# ============================================================
# SECURITY INTERPRETATION
# ============================================================

def generate_interpretation(row):

    risk_level = row["final_risk_level"]
    anomaly = row["anomaly_status"]
    score = row["final_risk_score"]

    if risk_level == "CRITICAL":

        return (
            f"The event received a final risk score of {score}. "
            "Multiple behavioral indicators and/or anomalous "
            "activity require priority security investigation. "
            "The observed behavior may represent a potential "
            "unknown threat pattern, but this analysis does not "
            "confirm a zero-day vulnerability or attack."
        )

    elif risk_level == "HIGH":

        return (
            f"The event received a final risk score of {score}. "
            "The observed behavior contains significant security "
            "indicators and should be investigated. "
            "Anomalous activity may indicate a potential unknown "
            "threat pattern, but the available evidence does not "
            "confirm a zero-day attack."
        )

    elif risk_level == "MEDIUM":

        return (
            f"The event received a final risk score of {score}. "
            "Some suspicious or unusual behavioral indicators "
            "were identified. Further behavioral analysis is "
            "recommended to determine whether the activity "
            "represents a meaningful security concern."
        )

    elif risk_level == "LOW":

        return (
            f"The event received a final risk score of {score}. "
            "A limited security indicator was observed. "
            "The event can be monitored for repeated or "
            "additional unusual behavior."
        )

    return (
        "The event shows a normal behavioral pattern based "
        "on the current detection rules and anomaly analysis."
    )


df["security_interpretation"] = df.apply(
    generate_interpretation,
    axis=1
)


# ============================================================
# ANOMALY ANALYSIS
# ============================================================

def anomaly_explanation(row):

    if row["anomaly_status"] == "ANOMALY":

        return (
            "The anomaly detection model identified this event "
            "as behaviorally unusual compared with the analyzed "
            "dataset."
        )

    return (
        "The anomaly detection model did not identify this event "
        "as behaviorally unusual."
    )


df["anomaly_explanation"] = df.apply(
    anomaly_explanation,
    axis=1
)


# ============================================================
# SECURITY RECOMMENDATION
# ============================================================

def security_recommendation(row):

    level = row["final_risk_level"]

    if level == "CRITICAL":

        return (
            "Prioritize investigation, review the related process "
            "and system activity, preserve relevant security logs, "
            "and verify whether the behavior is expected."
        )

    elif level == "HIGH":

        return (
            "Investigate the associated process and activity, "
            "review relevant logs, and monitor for additional "
            "related indicators."
        )

    elif level == "MEDIUM":

        return (
            "Perform additional behavioral analysis and monitor "
            "the event for recurrence or additional indicators."
        )

    elif level == "LOW":

        return (
            "Continue monitoring and review the event if similar "
            "behavior occurs again."
        )

    return (
        "No immediate investigation is suggested from the "
        "current indicators. Continue normal monitoring."
    )


df["security_recommendation"] = df.apply(
    security_recommendation,
    axis=1
)


# ============================================================
# FINAL ANALYSIS STATUS
# ============================================================

def analysis_status(row):

    if row["final_threat_classification"] == (
        "Potential Unknown Threat Behavior"
    ):
        return "REQUIRES INVESTIGATION"

    elif row["anomaly_status"] == "ANOMALY":
        return "REVIEW RECOMMENDED"

    return "NORMAL"


df["analysis_status"] = df.apply(
    analysis_status,
    axis=1
)


# ============================================================
# SAVE SECURITY ANALYSIS
# ============================================================

df.to_csv(
    OUTPUT_FILE,
    index=False
)


# ============================================================
# DISPLAY SUMMARY
# ============================================================

print("=" * 75)
print("              ZERO-DAY ATTACK DETECTOR")
print("              SECURITY ANALYZER")
print("=" * 75)

print(f"Input file  : {INPUT_FILE}")
print(f"Output file : {OUTPUT_FILE}")

print("-" * 75)

print(f"Total events analyzed: {len(df)}")


print("\nAnalysis Status:")

print(
    df["analysis_status"]
    .value_counts()
    .to_string()
)


print("\nSecurity Risk Summary:")

print(
    df["final_risk_level"]
    .value_counts()
    .to_string()
)


print("\nThreat Classification:")

print(
    df["final_threat_classification"]
    .value_counts()
    .to_string()
)


# ============================================================
# DISPLAY HIGH-RISK ANALYSIS
# ============================================================

print("\nTop 10 Events Requiring Attention:")

attention_events = df[
    df["analysis_status"] != "NORMAL"
].sort_values(
    by="final_risk_score",
    ascending=False
).head(10)


if len(attention_events) > 0:

    print(
        attention_events[
            [
                "event_id",
                "process_name",
                "final_risk_score",
                "final_risk_level",
                "anomaly_status",
                "analysis_status"
            ]
        ].to_string(index=False)
    )

else:

    print("No events currently require additional attention.")


# ============================================================
# COMPLETION
# ============================================================

print("=" * 75)
print("Security analysis completed successfully!")
print("=" * 75)
print(f"Results saved to: {OUTPUT_FILE}")
print("=" * 75)