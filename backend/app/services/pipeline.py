# Pipeline: runs one job end to end (static -> dynamic -> scoring)

import logging
import traceback

from sqlalchemy import select

from ..database import SessionLocal
from ..engines import behavior_engine, dynamic_engine, scoring_engine
from .isolate import run_static
from ..models import Alert, Event, Evidence, Job, Note, Policy, SafetyLimits

log = logging.getLogger("chimera.pipeline")


def _set_state(db, job, state):
    job.state = state
    db.commit()


def active_limits(db) -> dict:
    row = db.scalar(select(SafetyLimits).order_by(SafetyLimits.version.desc()).limit(1))
    return dict(row.limits) if row else {}


def _static_error_result(message: str) -> dict:
    return {
        "error": message, "warnings": [message], "format": "unknown", "arch": "unknown",
        "entry_point": None, "sections": [], "imports": [], "exports": [], "strings": [],
        "disassembly": [], "cfg": {"nodes": [], "edges": [], "truncated": False},
        "dataflow_findings": [], "flags": [], "sha256": "", "size": 0,
    }


def run_pipeline(job_id: str):
    db = SessionLocal()
    try:
        job = db.get(Job, job_id)
        if job is None or job.state != "QUEUED":
            return
        _set_state(db, job, "ANALYZING")

        analysis_evidence = []
        native_static_result = False
        try:
            analysis = run_static(job.quarantine_path)
            if isinstance(analysis, dict) and "normalized_static" in analysis:
                normalized = analysis.get("normalized_static")
                if isinstance(normalized, dict):
                    job.static_result = normalized
                    analysis_evidence = analysis.get("evidence", [])
                    native_static_result = True
                else:
                    details = "; ".join(analysis.get("warnings", [])) or "Static analysis returned no normalized result"
                    job.static_result = _static_error_result(details)
            else:
                job.static_result = analysis if isinstance(analysis, dict) else _static_error_result("Static worker returned a non-object result")
        except Exception as exc:
            log.warning("static analysis failed for %s: %s", job_id, exc)
            job.static_result = _static_error_result(f"Static analysis failed: {exc}")
        db.commit()
        for item in analysis_evidence:
            db.add(Evidence(job_id=job_id, evidence_id=item["evidence_id"], payload=item))
        if analysis_evidence:
            db.commit()

        tracker = behavior_engine.BehaviorTracker(job.static_result)
        seen_seq = set()

        def emit(event):
            seq = int(event.get("seq", 0))
            if seq in seen_seq:
                return
            seen_seq.add(seq)
            db.add(Event(job_id=job_id, event_id=str(event.get("event_id")), seq=seq, type=str(event.get("type")), ts=str(event.get("ts")), payload=event))
            for alert, evidence in tracker.process(event):
                db.add(Alert(job_id=job_id, **alert))
                db.add(Evidence(job_id=job_id, evidence_id=evidence["evidence_id"], payload=evidence))
            db.commit()

        def check():
            db.refresh(job)
            if job.terminate_requested:
                return "stop"
            return "pause" if job.state == "PAUSED" else "run"

        ctx = dynamic_engine.RunContext(
            job_id=job_id,
            sample_path=job.quarantine_path,
            platform=job.platform,
            duration_s=job.duration_s,
            static=job.static_result,
            limits=active_limits(db),
            emit=emit,
            check=check,
        )
        run_result = dynamic_engine.run(ctx)
        db.refresh(job)
        job.run_result = run_result
        job.coverage = run_result.get("coverage")
        if job.state == "PAUSED":
            job.state = "ANALYZING"
        _set_state(db, job, "SAFETY_STOPPED" if run_result.get("coverage") == "SAFETY_STOPPED" else "RUN_ENDED")

        _set_state(db, job, "SCORING")
        policy = db.get(Policy, job.policy_version)
        events = [e.payload for e in db.scalars(select(Event).where(Event.job_id == job_id).order_by(Event.seq))]
        static_ev = [] if native_static_result else tracker.static_evidence()
        for ev in static_ev:
            db.add(Evidence(job_id=job_id, evidence_id=ev["evidence_id"], payload=ev))
        db.commit()
        evidence = [e.payload for e in db.scalars(select(Evidence).where(Evidence.job_id == job_id).order_by(Evidence.id))]
        notes = [
            {"author": n.author, "ts": n.created_at.isoformat()[11:19], "text": n.text}
            for n in db.scalars(select(Note).where(Note.job_id == job_id).order_by(Note.id))
        ]
        report, final_evidence = scoring_engine.score(
            job.static_result, events, evidence, run_result, tracker.runtime_capabilities(events),
            policy.body, policy.version, policy.policy_hash, notes,
        )
        for ev in final_evidence[len(evidence):]:
            db.add(Evidence(job_id=job_id, evidence_id=ev["evidence_id"], payload=ev))

        job.report = report
        job.risk = report["risk"]
        job.confidence = report["confidence"]
        job.verdict = report["verdict"]
        _set_state(db, job, "REPORTED")
    except Exception as exc:
        log.exception("pipeline failed")
        db.rollback()
        job = db.get(Job, job_id)
        if job is not None:
            job.state = "FAILED"
            job.error = f"{exc}\n{traceback.format_exc(limit=3)}"
            db.commit()
    finally:
        db.close()
