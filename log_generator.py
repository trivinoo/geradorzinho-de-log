"""
SplunkHunter-Triage: Log Generator
----------------------------------
This script dynamically generates random security events and appends them to 
your 'sample_logs.json' file. Every time you run it, new logs are generated, 
simulating a live, busy network environment!

You will learn:
1. How to use Python's 'random' and 'datetime' modules.
2. How to read, update, and write back structured JSON data.
"""

from datetime import datetime
import json
import os
import random

LOG_FILE = "sample_logs.json"

# Lists of mock data to randomize log generation
USERS = ["sam", "taylor", "clara", "admin", "root", "guest", "developer"]
SERVICES = ["login", "payments", "database", "analytics", "web_portal"]
IPS = [
    "192.168.1.50",
    "192.168.1.52",
    "192.168.1.105",
    "185.220.101.5",  # Suspicious IP
    "45.227.254.12",  # Suspicious IP
    "8.8.8.8",
]
MESSAGES_SUCCESS = [
    "user session refreshed",
    "background job completed",
    "payment transaction processed",
    "dashboard loaded successfully",
]
MESSAGES_FAILURE = [
    "failed login attempt",
    "database connection timed out",
    "unauthorized access blocked",
    "invalid session token",
]


def generate_random_logs(count=5):
    # 1. Load existing logs or start fresh
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r") as file:
            try:
                logs = json.load(file)
            except json.JSONDecodeError:
                # If file is empty or corrupted, start with an empty list
                logs = []
    else:
        logs = []

    print(f"[*] Current log count: {len(logs)}")
    print(f"[*] Generating {count} new random log events...")

    # 2. Loop to generate new events
    for _ in range(count):
        # Determine if this event is a success or warning/error
        is_success = random.choice([True, True, True, False])  # 75% success rate

        # Pick random values
        user = random.choice(USERS)
        service = random.choice(SERVICES)
        src_ip = random.choice(IPS)
        request_id = f"req-{random.randint(10000, 99999)}"
        timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+00:00"

        if is_success:
            level = "INFO"
            message = random.choice(MESSAGES_SUCCESS)
            status_code = 200
            response_ms = random.randint(10, 400)
        else:
            # Failure event
            level = random.choice(["WARNING", "ERROR"])
            message = random.choice(MESSAGES_FAILURE)

            if "login" in message or "unauthorized" in message:
                status_code = random.choice([401, 403])
                response_ms = random.randint(5, 50)
            else:
                status_code = 500
                response_ms = random.randint(1000, 5000)

        # Build the log dictionary
        new_log = {
            "level": level,
            "message": message,
            "request_id": request_id,
            "response_ms": response_ms,
            "service": service,
            "status_code": status_code,
            "timestamp": timestamp,
            "user": user,
            "src_ip": src_ip,
        }

        logs.append(new_log)

    # 3. Save the updated list back to the file
    with open(LOG_FILE, "w") as file:
        json.dump(
            logs, file, indent=2
        )  # indent=2 keeps it pretty-printed and easy to read

    print(
        f"[+] Successfully generated and appended {count} logs to '{LOG_FILE}'!"
    )
    print(f"[+] Total logs now: {len(logs)}\n")


if __name__ == "__main__":
    # Generate 5 random logs by default
    generate_random_logs(5)
