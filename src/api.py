"""FastAPI alert stream."""
from __future__ import annotations
import os
from fastapi import FastAPI
from pydantic import BaseModel
from .engine import Engine

RULES = os.getenv("SI_RULES", "rules/default.yaml")
engine = Engine.from_files(RULES)
alerts: list[dict] = []

app = FastAPI(title="SentinelIDS", version="0.1.0")


class FlowIn(BaseModel):
    src: str; dst: str; sport: int; dport: int; proto: str
    bytes: int = 0; packets: int = 1; flags: str = ""


@app.get("/health")
def health(): return {"status": "ok", "rules": len(engine.rules)}


@app.post("/flow")
def post_flow(f: FlowIn) -> dict:
    new = list(engine.process_flow(f.model_dump()))
    alerts.extend(new)
    return {"new_alerts": len(new), "alerts": new}


@app.get("/alerts")
def get_alerts(limit: int = 100) -> dict:
    return {"count": len(alerts), "alerts": alerts[-limit:]}
