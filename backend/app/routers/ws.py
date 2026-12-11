# WebSocket: live alerts per job

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from ..database import SessionLocal
from ..models import Alert, Job
from ..security import user_from_token
from ..services.serialize import alert_to_dict

router = APIRouter()

FINISHED = {"REPORTED", "ARCHIVED", "RELABELED", "FAILED", "REJECTED"}


@router.websocket("/ws/jobs/{job_id}")
async def job_alerts(websocket: WebSocket, job_id: str, token: str = ""):
    db = SessionLocal()
    try:
        if user_from_token(token, db) is None:
            await websocket.close(code=4401)
            return
        if db.get(Job, job_id) is None:
            await websocket.close(code=4404)
            return
        await websocket.accept()
        last_id = 0
        while True:
            db.expire_all()
            for alert in db.scalars(select(Alert).where(Alert.job_id == job_id, Alert.id > last_id).order_by(Alert.id)):
                await websocket.send_json(alert_to_dict(alert))
                last_id = alert.id
            job = db.get(Job, job_id)
            if job is None or job.state in FINISHED:
                await websocket.close(code=1000)
                return
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        return
    finally:
        db.close()
