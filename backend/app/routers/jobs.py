# Job endpoints: upload, results, controls, labels

import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, config, states
from ..database import get_db
from ..engines import dynamic_engine
from ..models import Alert, Event, Evidence, Job, Label, Note, Policy, User
from ..schemas import ControlIn, LabelIn
from ..security import get_current_user
from ..services.pipeline import active_limits, run_pipeline
from ..services.serialize import alert_to_dict, build_graph, job_to_dict
from ..services import ratelimit
from ..services.upload import RejectedSample, validate_and_store

router = APIRouter(prefix="/api/jobs", tags=["jobs"])


def get_job_or_404(db: Session, job_id: str) -> Job:
    job = db.get(Job, job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    return job


@router.get("")
def list_jobs(
    limit: int = 100,
    offset: int = 0,
    verdict: str | None = None,
    state: str | None = None,
    q: str | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(Job).order_by(Job.created_at.desc())
    if verdict:
        stmt = stmt.where(Job.verdict == verdict)
    if state:
        stmt = stmt.where(Job.state == state)
    if q:
        stmt = stmt.where(Job.filename.contains(q) | Job.sha256.startswith(q.lower()))
    return [job_to_dict(j) for j in db.scalars(stmt.offset(offset).limit(min(limit, 500)))]


@router.post("", status_code=201)
async def upload(
    background: BackgroundTasks,
    file: UploadFile = File(...),
    duration_sec: int = Form(120),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ratelimit.check("upload:" + user.username, config.UPLOADS_PER_MINUTE)
    data = await file.read()
    try:
        info = validate_and_store(data)
    except RejectedSample as exc:
        audit.record(db, user.username, user.role, "upload_rejected", details={"filename": file.filename, "reason": str(exc)})
        raise HTTPException(400, f"Rejected: {exc}")

    policy = db.scalar(select(Policy).where(Policy.is_active.is_(True)))
    limits = active_limits(db)
    duration = max(10, min(duration_sec, limits.get("max_duration_s", 300)))
    previous = db.scalar(
        select(Job).where(Job.sha256 == info["sha256"], Job.policy_version == policy.version, Job.state == "REPORTED")
        .order_by(Job.created_at.desc()).limit(1)
    )

    job = Job(
        id="j_" + uuid.uuid4().hex[:12],
        filename=file.filename or info["sha256"],
        sha256=info["sha256"],
        size=info["size"],
        format=info["format"],
        arch=info["arch"],
        platform=info["platform"],
        quarantine_path=info["quarantine_path"],
        state="UPLOADED",
        duration_s=duration,
        policy_version=policy.version,
        duplicate_of=previous.id if previous else None,
        created_by=user.username,
    )
    states.move(job, "QUEUED")
    db.add(job)
    db.commit()
    audit.record(db, user.username, user.role, "upload", job.id, {"sha256": job.sha256, "filename": job.filename, "duration_s": duration})
    background.add_task(run_pipeline, job.id)
    return job_to_dict(job)


@router.get("/limits")
def upload_limits(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {
        "max_duration_s": active_limits(db).get("max_duration_s", 300),
        "max_upload_mb": config.MAX_UPLOAD_MB,
        "uploads_per_minute": config.UPLOADS_PER_MINUTE,
    }


@router.get("/{job_id}")
def get_job(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return job_to_dict(get_job_or_404(db, job_id))


@router.get("/{job_id}/static")
def get_static(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = get_job_or_404(db, job_id)
    if job.static_result is None:
        raise HTTPException(404, "Static analysis not ready yet")
    return job.static_result


@router.get("/{job_id}/events")
def get_events(job_id: str, after_seq: int = 0, limit: int = 500, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    get_job_or_404(db, job_id)
    stmt = select(Event).where(Event.job_id == job_id, Event.seq > after_seq).order_by(Event.seq).limit(min(limit, 5000))
    return [e.payload for e in db.scalars(stmt)]


@router.get("/{job_id}/events/{event_id}")
def get_event(job_id: str, event_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    event = db.scalar(select(Event).where(Event.job_id == job_id, Event.event_id == event_id))
    if event is None:
        raise HTTPException(404, "Event not found")
    return event.payload


@router.get("/{job_id}/evidence")
def get_evidence(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    get_job_or_404(db, job_id)
    return [e.payload for e in db.scalars(select(Evidence).where(Evidence.job_id == job_id).order_by(Evidence.id))]


@router.get("/{job_id}/alerts")
def get_alerts(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    get_job_or_404(db, job_id)
    return [alert_to_dict(a) for a in db.scalars(select(Alert).where(Alert.job_id == job_id).order_by(Alert.id))]


@router.get("/{job_id}/graph")
def get_graph(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    get_job_or_404(db, job_id)
    events = [e.payload for e in db.scalars(select(Event).where(Event.job_id == job_id).order_by(Event.seq))]
    return build_graph(events)


@router.get("/{job_id}/report")
def get_report(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = get_job_or_404(db, job_id)
    if job.report is None:
        raise HTTPException(404, f"Report not ready yet (job is {job.state})")
    return job.report


@router.post("/{job_id}/control")
def control(job_id: str, body: ControlIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = get_job_or_404(db, job_id)
    result = {"ok": True, "action": body.action, "state": job.state}

    if body.action == "note":
        if not body.note:
            raise HTTPException(422, "note text is required")
        db.add(Note(job_id=job.id, author=user.username, text=body.note))
        db.commit()
    elif body.action in ("pause", "resume", "extend", "terminate"):
        if job.state not in ("ANALYZING", "PAUSED"):
            raise HTTPException(409, f"Job is {job.state}; controls only work while it is running")
        limits = active_limits(db)
        if body.action == "pause":
            states.move(job, "PAUSED")
        elif body.action == "resume":
            states.move(job, "ANALYZING")
        elif body.action == "extend":
            maximum = limits.get("max_duration_s", 300)
            wanted = job.duration_s + (body.extend_sec or 60)
            job.duration_s = min(wanted, maximum)
            result["duration_s"] = job.duration_s
            result["clamped"] = wanted > maximum
        elif body.action == "terminate":
            job.terminate_requested = True
        db.commit()
        result["sandbox"] = dynamic_engine.control(job.id, body.action, limits, body.extend_sec)
        result["state"] = job.state

    audit.record(db, user.username, user.role, body.action, job.id, {k: v for k, v in body.model_dump().items() if v is not None})
    return result


@router.post("/{job_id}/label")
def label(job_id: str, body: LabelIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = get_job_or_404(db, job_id)
    if job.state not in ("REPORTED", "ARCHIVED", "RELABELED"):
        raise HTTPException(409, "Only finished jobs can be labelled")
    db.add(Label(job_id=job.id, true_label=body.true_label, notes=body.notes, labeled_by=user.username))
    states.move(job, "RELABELED")
    db.commit()
    audit.record(db, user.username, user.role, "label", job.id, {"true_label": body.true_label})
    return {"ok": True, "state": job.state}
