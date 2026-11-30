
from collections import defaultdict
from datetime import datetime, timedelta


class AnomalyDetector:
    """
    CloudSentinel anomaly detection module.
    Analyses application activity logs and generates security alerts.
    """

    def __init__(self):
        self.failed_login_limit = 3
        self.time_window_minutes = 15

    def parse_time(self, value):
        """Convert timestamp strings into datetime objects."""
        if isinstance(value, datetime):
            return value

        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value)
            except ValueError:
                return None

        return None

    def detect_anomalies(self, events):
        """
        Expected event format:
        {
            "user_id": 1,
            "event_type": "login",
            "status": "FAILED",
            "timestamp": "2026-11-30T12:30:00"
        }
        """

        alerts = []
        failed_logins = defaultdict(list)

        current_time = datetime.now()

        for event in events:

            user_id = event.get("user_id")
            event_type = str(
                event.get("event_type", "")
            ).lower()

            status = str(
                event.get("status", "")
            ).upper()

            timestamp = self.parse_time(
                event.get("timestamp")
            )

            if timestamp is None:
                continue

            # Detect failed login attempts
            if event_type in ("login", "failed login") and status == "FAILED":
                failed_logins[user_id].append(timestamp)

            # Detect blocked or unauthorized access
            if status == "BLOCKED":
                alerts.append({
                    "user_id": user_id,
                    "type": "Unauthorized Access",
                    "message": "Blocked access attempt detected.",
                    "severity": "HIGH",
                    "risk_points": 10
                })

            # Detect public record activity
            if event.get("visibility") == "public":
                alerts.append({
                    "user_id": user_id,
                    "type": "Public Record",
                    "message": "A record has been marked public.",
                    "severity": "MEDIUM",
                    "risk_points": 20
                })

        # Analyse repeated failed logins
        for user_id, attempts in failed_logins.items():

            recent_attempts = [
                attempt for attempt in attempts
                if timedelta(0) <= current_time - attempt
                <= timedelta(minutes=self.time_window_minutes)
            ]

            if len(recent_attempts) >= self.failed_login_limit:
                alerts.append({
                    "user_id": user_id,
                    "type": "Repeated Failed Login",
                    "message": (
                        f"{len(recent_attempts)} failed login "
                        "attempts detected within 15 minutes."
                    ),
                    "severity": "HIGH",
                    "risk_points": 25
                })

        return alerts

    def calculate_risk(self, alerts):
        """Calculate the overall risk score."""

        score = sum(
            alert["risk_points"] for alert in alerts
        )

        score = min(score, 100)

        if score <= 20:
            level = "LOW"
        elif score <= 50:
            level = "MEDIUM"
        elif score <= 80:
            level = "HIGH"
        else:
            level = "CRITICAL"

        return {
            "risk_score": score,
            "risk_level": level
        }


# Example standalone test
if __name__ == "__main__":

    detector = AnomalyDetector()

    sample_events = [
        {
            "user_id": 101,
            "event_type": "login",
            "status": "FAILED",
            "timestamp": datetime.now().isoformat()
        },
        {
            "user_id": 101,
            "event_type": "login",
            "status": "FAILED",
            "timestamp": datetime.now().isoformat()
        },
        {
            "user_id": 101,
            "event_type": "login",
            "status": "FAILED",
            "timestamp": datetime.now().isoformat()
        },
        {
            "user_id": 101,
            "event_type": "record_access",
            "status": "BLOCKED",
            "timestamp": datetime.now().isoformat()
        }
    ]

    detected = detector.detect_anomalies(sample_events)
    risk = detector.calculate_risk(detected)

    print("\nCLOUDSENTINEL ANOMALY REPORT")
    print("-" * 35)

    for alert in detected:
        print("Alert:", alert["type"])
        print("Message:", alert["message"])
        print("Severity:", alert["severity"])
        print()

    print("Risk Score:", risk["risk_score"])
    print("Risk Level:", risk["risk_level"])
