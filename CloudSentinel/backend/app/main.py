from datetime import datetime
from typing import List
from uuid import uuid4
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from .anomaly_detector import CloudAnomalyDetector
from .models import CloudAsset, CloudEvent, RemediationLog, SecurityAlert
from .posture_engine import evaluate_assets
from .simulator import generate_scenario_event, initial_assets

app = FastAPI(title="CloudSentinel API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = CloudAnomalyDetector()
assets_db: List[CloudAsset] = initial_assets()
events_db: List[CloudEvent] = []
alerts_db: List[SecurityAlert] = []
remediation_db: List[RemediationLog] = []
posture_score: int = 100


class SimulateRequest(BaseModel):
    scenario: str = "normal"


def run_posture_scan() -> None:
    global assets_db, alerts_db, posture_score
    assets_db, posture_alerts, posture_score = evaluate_assets(assets_db)
    anomaly_alerts = [a for a in alerts_db if a.source == "ANOMALY_DETECTOR"]
    alerts_db = posture_alerts + anomaly_alerts


run_posture_scan()


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "CloudSentinel"}


@app.get("/dashboard")
def get_dashboard():
    open_alerts = [a for a in alerts_db if a.status == "OPEN"]
    critical_count = sum(1 for a in open_alerts if a.severity == "CRITICAL")
    high_count = sum(1 for a in open_alerts if a.severity == "HIGH")
    at_risk_assets = sum(1 for a in assets_db if a.compliance_status == "AT_RISK")

    return {
        "posture_score": posture_score,
        "total_assets": len(assets_db),
        "at_risk_assets": at_risk_assets,
        "open_alerts": len(open_alerts),
        "critical_alerts": critical_count,
        "high_alerts": high_count,
        "assets": assets_db,
        "alerts": sorted(alerts_db, key=lambda x: x.risk_score, reverse=True),
        "recent_events": list(reversed(events_db[-25:])),
        "remediation_logs": list(reversed(remediation_db)),
    }


@app.post("/scan")
def rescan_posture():
    run_posture_scan()
    return {"posture_score": posture_score, "assets": assets_db}


@app.post("/events/ingest")
def ingest_event(event: CloudEvent):
    events_db.append(event)
    alert = detector.evaluate_event(event)
    if alert:
        alerts_db.append(alert)
    return {"ingested_event": event, "alert_generated": alert}


@app.post("/simulate")
def simulate_scenario(req: SimulateRequest):
    event = generate_scenario_event(req.scenario)
    return ingest_event(event)


@app.post("/alerts/{alert_id}/remediate")
def remediate_alert(alert_id: str):
    alert = next((a for a in alerts_db if a.alert_id == alert_id), None)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    for asset in assets_db:
        if asset.asset_id == alert.actor_or_asset or asset.name == alert.actor_or_asset:
            if asset.asset_type == "storage_bucket":
                asset.config["is_public"] = False
                asset.config["encryption_enabled"] = True
            elif asset.asset_type == "compute_instance":
                for p, cidr in list(asset.config.get("open_ingress_cidrs", {}).items()):
                    if cidr == "0.0.0.0/0" and str(p) in {"22", "3389"}:
                        asset.config["open_ingress_cidrs"][p] = "10.0.0.0/8"
            elif asset.asset_type == "iam_role":
                asset.config["allowed_actions"] = ["s3:GetObject", "ec2:Describe*"]
                asset.config["mfa_enforced"] = True

    run_posture_scan()
    for updated_alert in alerts_db:
        if updated_alert.alert_id == alert_id:
            updated_alert.status = "REMEDIATED"
    alert.status = "REMEDIATED"

    log = RemediationLog(
        log_id=f"REM-{uuid4().hex[:8].upper()}",
        timestamp=datetime.utcnow(),
        alert_id=alert.alert_id,
        target=alert.actor_or_asset,
        action_taken=alert.recommended_action,
        outcome="SUCCESS",
    )
    remediation_db.append(log)
    return {"remediation_log": log, "posture_score": posture_score}

