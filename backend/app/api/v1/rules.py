"""YAML detection rules & allowlist management endpoints."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.redis import get_redis_client
from app.models.tables import Alert
from app.services.rule_engine import load_rules_from_dir

router = APIRouter(prefix="/rules", tags=["rules"])

RULES_DIR = Path(os.getenv("RULES_DIR", "/app/rules/detections"))


@router.get("")
def list_rules(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rules = load_rules_from_dir(RULES_DIR)
    hit_rows = db.execute(
        select(Alert.rule_id, func.count(Alert.id), func.sum(Alert.hit_count)).group_by(Alert.rule_id)
    ).all()
    hits = {rid: {"alert_count": int(cnt), "total_hits": int(s or 0)} for rid, cnt, s in hit_rows if rid}

    result: list[dict[str, Any]] = []
    for r in rules:
        stats = hits.get(r.id, {"alert_count": 0, "total_hits": 0})
        item = r.model_dump()
        item.update(stats)
        result.append(item)
    return result


@router.post("/reload")
def reload_rules(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    rules = load_rules_from_dir(RULES_DIR)
    if not rules:
        raise HTTPException(status_code=404, detail=f"No rules found in {RULES_DIR}")
    try:
        r = get_redis_client(settings)
        r.set("sentinelx:rules:reload_ts", str(time.time()))
    except Exception:
        pass
    return {"reloaded_count": len(rules), "rules": [r.id for r in rules]}
