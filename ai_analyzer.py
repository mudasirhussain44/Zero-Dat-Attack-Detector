import os
import time
import pandas as pd
from groq import Groq


# ============================================================
# ZERO-DAY ATTACK DETECTOR
# GROQ AI SECURITY ANALYZER
# ============================================================

INPUT_FILE = os.path.join(
    "source_data",
    "security_analysis.csv"
)

# IMPORTANT:
# app.py expects this exact filename
OUTPUT_FILE = os.path.join(
    "source_data",
    "ai_analysis.csv"
)

MODEL_NAME = "openai/gpt-oss-120b"

MAX_RETRIES = 3
RETRY_DELAY = 3


# ============================================================
# LOAD GROQ API KEY
# ============================================================

def load_api_key():

    # --------------------------------------------------------
    # First try environment variable
    # --------------------------------------------------------

    api_key = os.getenv("GROQ_API_KEY")

    if api_key:
        return api_key.strip()

    # --------------------------------------------------------
    # Then try Streamlit secrets file
    # --------------------------------------------------------

    secrets_file = os.path.join(
        ".streamlit",
        "secrets.toml"
    )

    if os.path.exists(secrets_file):

        try:

            with open(
                secrets_file,
                "r",
                encoding="utf-8"
            ) as file:

                for line in file:

                    line = line.strip()

                    if line.startswith("GROQ_API_KEY"):

                        parts = line.split("=", 1)

                        if len(parts) == 2:

                            key = parts[1].strip()

                            key = key.strip('"')
                            key = key.strip("'")

                            if key:
                                return key

        except Exception as error:

            print()
            print(
                f"WARNING: Could not read secrets.toml: {error}"
            )

    return None


# ============================================================
# CREATE GROQ CLIENT
# ============================================================

api_key = load_api_key()

if not api_key:

    print()
    print("=" * 75)
    print("ERROR: GROQ_API_KEY was not found.")
    print()
    print("Expected location:")
    print(".streamlit\\secrets.toml")
    print()
    print("The file should contain:")
    print('GROQ_API_KEY = "YOUR_GROQ_API_KEY"')
    print("=" * 75)
    print()

    raise SystemExit(1)


client = Groq(
    api_key=api_key
)


# ============================================================
# SECURITY ANALYSIS PROMPT
# ============================================================

def build_prompt(row):

    return f"""
You are an AI security analyst assisting a defensive academic
cybersecurity project called:

"Zero-Day Attack Detection & Analysis System"

Analyze ONLY the security event information supplied below.

IMPORTANT ACCURACY RULES:

1. This is behavioral/static security analysis.
2. Do NOT claim that a zero-day attack is confirmed.
3. Do NOT claim that exploitation is confirmed.
4. Do NOT claim that malware is confirmed.
5. Do NOT claim phishing, interception, compromise, or data theft
   unless explicitly present in the supplied event data.
6. Do NOT invent processes, commands, network activity,
   vulnerabilities, indicators, or findings.
7. An anomaly means unusual behavior detected by the system.
   It is NOT proof of malicious activity.
8. Use the phrase "Potential Unknown Threat Behavior" when the
   supplied classification indicates it.
9. Clearly distinguish observed indicators from confirmed activity.
10. Recommendations must be defensive and appropriate for a
    security monitoring environment.
11. Base the entire response ONLY on the supplied event data.
12. Do not assume information that is not provided.

EVENT INFORMATION
-----------------

Event ID:
{row.get("event_id", "")}

Timestamp:
{row.get("timestamp", "")}

Event Type:
{row.get("event_type", "")}

Process Name:
{row.get("process_name", "")}

Network Connection:
{row.get("network_connection", "")}

File Modification:
{row.get("file_modification", "")}

Failed Logins:
{row.get("failed_logins", "")}

Privilege Change:
{row.get("privilege_change", "")}

Suspicious Command:
{row.get("suspicious_command", "")}

Unusual Port:
{row.get("unusual_port", "")}

Description:
{row.get("description", "")}

Rule-Based Risk Score:
{row.get("risk_score", "")}

Final Risk Score:
{row.get("final_risk_score", "")}

Final Risk Level:
{row.get("final_risk_level", "")}

Threat Classification:
{row.get("final_threat_classification", "")}

Anomaly Status:
{row.get("anomaly_status", "")}

Anomaly Score:
{row.get("anomaly_score", "")}

Anomaly Classification:
{row.get("anomaly_classification", "")}

Unknown-Threat Indicator:
{row.get("unknown_threat_indicator", "")}

Behavioral Indicators:
{row.get("behavioral_indicators", "")}

Security Interpretation:
{row.get("security_interpretation", "")}

Anomaly Explanation:
{row.get("anomaly_explanation", "")}

Security Recommendation:
{row.get("security_recommendation", "")}


Generate a concise defensive security report using EXACTLY these
six sections:

1. Risk Summary
Explain the observed risk level and score using only the supplied data.

2. Observed Indicators
List only the indicators actually present in the event.

3. Anomaly Interpretation
Explain why the behavior may be considered unusual based on the
provided anomaly information.

4. Potential Unknown-Threat Assessment
Explain whether the event is classified as "Potential Unknown
Threat Behavior" or "No Strong Unknown-Threat Pattern".

Do NOT state that a zero-day attack is confirmed.

5. Recommended Defensive Actions
Provide practical defensive monitoring/investigation actions.
Do not claim that compromise or exploitation has occurred.

6. Accuracy Note
Explicitly state that the assessment is based only on the supplied
behavioral/security-event data and that a potential unknown-threat
classification does not by itself confirm a zero-day attack.
"""


# ============================================================
# GENERATE AI REPORT
# ============================================================

def generate_ai_report(prompt):

    last_error = ""

    for attempt in range(MAX_RETRIES):

        try:

            response = client.chat.completions.create(

                model=MODEL_NAME,

                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a defensive cybersecurity "
                            "analyst. Be precise, evidence-based, "
                            "and never invent security findings."
                        )
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],

                temperature=0.2,

                max_tokens=900
            )

            report = response.choices[0].message.content

            if report and report.strip():

                return report.strip()

            last_error = "Groq returned an empty response."

        except Exception as error:

            last_error = str(error)

            print(
                f"    Groq request failed "
                f"(attempt {attempt + 1}/{MAX_RETRIES})"
            )

            print(
                f"    Error: {last_error}"
            )

            if attempt < MAX_RETRIES - 1:

                print(
                    f"    Retrying in {RETRY_DELAY} seconds..."
                )

                time.sleep(RETRY_DELAY)

    return (
        "AI analysis could not be generated for this event. "
        f"Groq error: {last_error}"
    )


# ============================================================
# MAIN ANALYSIS
# ============================================================

def main():

    print()
    print("=" * 75)
    print("              ZERO-DAY ATTACK DETECTOR")
    print("              GROQ AI ANALYZER")
    print("=" * 75)

    print(
        f"Input file  : {INPUT_FILE}"
    )

    print(
        f"Output file : {OUTPUT_FILE}"
    )

    print(
        f"Groq model  : {MODEL_NAME}"
    )

    print("-" * 75)

    # --------------------------------------------------------
    # Check input file
    # --------------------------------------------------------

    if not os.path.exists(INPUT_FILE):

        print()
        print("ERROR: Input file not found:")
        print(INPUT_FILE)
        print()
        print("Run the previous analysis steps first.")
        return

    # --------------------------------------------------------
    # Load data
    # --------------------------------------------------------

    try:

        df = pd.read_csv(INPUT_FILE)

    except Exception as error:

        print()
        print(
            f"ERROR reading input file: {error}"
        )

        return

    print(
        f"Total events: {len(df)}"
    )

    print()
    print("Generating AI security reports...")
    print()

    reports = []

    # --------------------------------------------------------
    # Analyze every event
    # --------------------------------------------------------

    for index, row in df.iterrows():

        event_id = row.get(
            "event_id",
            f"EVENT-{index + 1}"
        )

        print(
            f"[{index + 1}/{len(df)}] "
            f"Analyzing {event_id}..."
        )

        prompt = build_prompt(row)

        report = generate_ai_report(prompt)

        reports.append(report)

        time.sleep(1)

    # --------------------------------------------------------
    # Add AI report to dataframe
    # --------------------------------------------------------

    df["ai_security_report"] = reports

    df["ai_analysis_status"] = df[
        "ai_security_report"
    ].apply(
        lambda x:
        "AI REPORT GENERATED"
        if x
        and not str(x).startswith(
            "AI analysis could not be generated"
        )
        else "AI REPORT FAILED"
    )

    # --------------------------------------------------------
    # Save output
    # --------------------------------------------------------

    try:

        df.to_csv(
            OUTPUT_FILE,
            index=False
        )

    except Exception as error:

        print()
        print(
            f"ERROR saving output file: {error}"
        )

        return

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    successful = (
        df["ai_analysis_status"]
        == "AI REPORT GENERATED"
    ).sum()

    failed = (
        df["ai_analysis_status"]
        == "AI REPORT FAILED"
    ).sum()

    print()
    print("=" * 75)
    print("AI ANALYSIS COMPLETED")
    print("=" * 75)

    print(
        f"Total events : {len(df)}"
    )

    print(
        f"Successful   : {successful}"
    )

    print(
        f"Failed       : {failed}"
    )

    print()
    print(
        f"Output saved : {OUTPUT_FILE}"
    )

    print("=" * 75)


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":
    main()