from datetime import datetime, timedelta
from .models import get_connection

def calculate_security_posture():
    """Illustrative project-defined risk score, not an industry standard."""
    since = (datetime.now().astimezone() - timedelta(hours=24)).isoformat()
    with get_connection() as conn:
        public_records = conn.execute(
            "SELECT COUNT(*) FROM records WHERE visibility='public'"
        ).fetchone()[0]
        failed_logins = conn.execute(
            """SELECT COUNT(*) FROM activity_logs
            WHERE event_type='login' AND status='FAILED' AND created_at >= ?""",
            (since,)
        ).fetchone()[0]
        blocked_actions = conn.execute(
            """SELECT COUNT(*) FROM activity_logs
            WHERE status='BLOCKED' AND created_at >= ?""",
            (since,)
        ).fetchone()[0]

    score = min(
        min(public_records * 20, 40)
        + min(failed_logins * 8, 40)
        + min(blocked_actions * 10, 20),
        100
    )
    if score <= 20:
        level = "LOW"
    elif score <= 50:
        level = "MEDIUM"
    elif score <= 80:
        level = "HIGH"
    else:
        level = "CRITICAL"

    return {
        "score": score,
        "level": level,
        "factors": {
            "public_records": public_records,
            "failed_logins_24h": failed_logins,
            "blocked_actions_24h": blocked_actions
        }
    }
