from .models import log_event
from .anomaly_detector import AnomalyDetector

def simulate_failed_logins(user_id):
    """Creates harmless sample log entries; it does not attempt real logins."""
    for _ in range(3):
        log_event(
            user_id, "login", "FAILED",
            "DEMO SIMULATION: sample failed login event"
        )
    return AnomalyDetector().run_and_store(user_id)
