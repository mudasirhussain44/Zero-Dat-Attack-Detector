import csv
import os
import random
from datetime import datetime, timedelta

# ============================================================
# ZERO-DAY ATTACK DETECTOR
# Security Event Dataset Generator
# ============================================================

OUTPUT_DIR = "source_data"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "security_events.csv")

os.makedirs(OUTPUT_DIR, exist_ok=True)

# ============================================================
# NORMAL SECURITY EVENTS
# ============================================================

normal_events = [
    {
        "event_type": "process_execution",
        "process_name": "chrome.exe",
        "network_connection": 0,
        "file_modification": 0,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "Normal browser process execution"
    },
    {
        "event_type": "file_access",
        "process_name": "explorer.exe",
        "network_connection": 0,
        "file_modification": 1,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "User accessed a normal file"
    },
    {
        "event_type": "network_connection",
        "process_name": "outlook.exe",
        "network_connection": 1,
        "file_modification": 0,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "Normal application network connection"
    },
    {
        "event_type": "login",
        "process_name": "login_service",
        "network_connection": 0,
        "file_modification": 0,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "Successful normal user login"
    },
    {
        "event_type": "file_access",
        "process_name": "word.exe",
        "network_connection": 0,
        "file_modification": 1,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "Normal document modification"
    }
]

# ============================================================
# SUSPICIOUS SECURITY EVENTS
# ============================================================

suspicious_events = [
    {
        "event_type": "process_execution",
        "process_name": "unknown_process.exe",
        "network_connection": 1,
        "file_modification": 0,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 1,
        "unusual_port": 1,
        "description": "Unknown process with suspicious command behavior"
    },
    {
        "event_type": "network_connection",
        "process_name": "unknown_service.exe",
        "network_connection": 1,
        "file_modification": 0,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 1,
        "description": "Unexpected connection using an unusual port"
    },
    {
        "event_type": "authentication",
        "process_name": "login_service",
        "network_connection": 0,
        "file_modification": 0,
        "failed_logins": 8,
        "privilege_change": 0,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "Repeated failed authentication attempts"
    },
    {
        "event_type": "file_modification",
        "process_name": "unknown_process.exe",
        "network_connection": 0,
        "file_modification": 1,
        "failed_logins": 0,
        "privilege_change": 1,
        "suspicious_command": 0,
        "unusual_port": 0,
        "description": "Unexpected file modification with privilege change"
    },
    {
        "event_type": "privilege_change",
        "process_name": "unknown_service.exe",
        "network_connection": 1,
        "file_modification": 1,
        "failed_logins": 0,
        "privilege_change": 1,
        "suspicious_command": 1,
        "unusual_port": 1,
        "description": "Multiple unusual behaviors detected together"
    },
    {
        "event_type": "command_execution",
        "process_name": "unknown_process.exe",
        "network_connection": 1,
        "file_modification": 1,
        "failed_logins": 0,
        "privilege_change": 0,
        "suspicious_command": 1,
        "unusual_port": 0,
        "description": "Suspicious command followed by file activity"
    }
]

# ============================================================
# GENERATE DATA
# ============================================================

rows = []

start_time = datetime.now() - timedelta(days=1)

# 70 normal events
for i in range(70):
    event = random.choice(normal_events).copy()

    event["event_id"] = f"EVT-{i + 1:04d}"

    event["timestamp"] = (
        start_time
        + timedelta(minutes=random.randint(1, 1440))
    ).strftime("%Y-%m-%d %H:%M:%S")

    event["label"] = "normal"

    rows.append(event)

# 30 suspicious events
for i in range(30):
    event = random.choice(suspicious_events).copy()

    event["event_id"] = f"EVT-{70 + i + 1:04d}"

    event["timestamp"] = (
        start_time
        + timedelta(minutes=random.randint(1, 1440))
    ).strftime("%Y-%m-%d %H:%M:%S")

    event["label"] = "suspicious"

    rows.append(event)

# Shuffle
random.shuffle(rows)

# ============================================================
# CSV COLUMNS
# ============================================================

fieldnames = [
    "event_id",
    "timestamp",
    "event_type",
    "process_name",
    "network_connection",
    "file_modification",
    "failed_logins",
    "privilege_change",
    "suspicious_command",
    "unusual_port",
    "description",
    "label"
]

# ============================================================
# CREATE CSV
# ============================================================

with open(
    OUTPUT_FILE,
    "w",
    newline="",
    encoding="utf-8"
) as file:

    writer = csv.DictWriter(
        file,
        fieldnames=fieldnames
    )

    writer.writeheader()
    writer.writerows(rows)

# ============================================================
# SUCCESS MESSAGE
# ============================================================

print("=" * 60)
print("       ZERO-DAY ATTACK DETECTOR")
print("       Security Event Dataset")
print("=" * 60)

print("Dataset created successfully!")
print(f"File: {OUTPUT_FILE}")
print(f"Total events: {len(rows)}")
print("Normal events: 70")
print("Suspicious events: 30")

print("=" * 60)