# Serializers: database rows to the JSON the frontend reads

def job_to_dict(job) -> dict:
    return {
        "id": job.id,
        "job_id": job.id,
        "filename": job.filename,
        "sha256": job.sha256,
        "size": job.size,
        "format": job.format,
        "arch": job.arch,
        "platform": job.platform,
        "state": job.state,
        "duration_s": job.duration_s,
        "policy_version": job.policy_version,
        "coverage": job.coverage,
        "risk": job.risk,
        "confidence": job.confidence,
        "verdict": job.verdict,
        "duplicate_of": job.duplicate_of,
        "error": job.error,
        "created_by": job.created_by,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
    }


def alert_to_dict(alert) -> dict:
    created = alert.created_at.isoformat() if alert.created_at else None
    return {
        "id": alert.id,
        "job_id": alert.job_id,
        "source": alert.source,
        "title": alert.title,
        "message": alert.message,
        "created_at": created,
        "ts": created[11:23] if created else None,
    }


def policy_to_dict(p) -> dict:
    return {
        "version": p.version,
        "body": p.body,
        "policy_hash": p.policy_hash,
        "parent_version": p.parent_version,
        "is_active": p.is_active,
        "active": p.is_active,
        "created_by": p.created_by,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


def rule_to_dict(r) -> dict:
    return {
        "name": r.name,
        "version": r.version,
        "source_dsl": r.source_dsl,
        "is_active": r.is_active,
        "active": r.is_active,
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def build_graph(events: list) -> dict:
    nodes = {}
    edges = []

    def node(nid, label, kind):
        nodes.setdefault(nid, {"data": {"id": nid, "label": label, "kind": kind}})

    for e in events:
        etype = e.get("type")
        details = e.get("details") or {}
        pid = f"proc:{e.get('pid')}"
        node(pid, f"{e.get('process_name') or 'process'} ({e.get('pid')})", "process")
        target = None
        label = None
        if etype == "process.create" and e.get("ppid") not in (None, 0, 1):
            parent = f"proc:{e.get('ppid')}"
            node(parent, f"process ({e.get('ppid')})", "process")
            edges.append({"data": {"id": f"{parent}->{pid}:{e.get('seq')}", "source": parent, "target": pid, "label": "spawned", "event_ids": [e.get("event_id")]}})
            continue
        if etype in ("file.create", "file.write", "file.delete") and details.get("path"):
            target, label = f"file:{details['path']}", etype.split(".")[1]
            node(target, details["path"], "file")
        elif etype == "net.connect" and details.get("ip"):
            target, label = f"ip:{details['ip']}", "connected"
            node(target, f"{details['ip']}:{details.get('port', '')}", "ip")
        if target:
            key = f"{pid}->{target}:{label}"
            existing = next((x for x in edges if x["data"]["id"] == key), None)
            if existing:
                existing["data"]["event_ids"].append(e.get("event_id"))
            else:
                edges.append({"data": {"id": key, "source": pid, "target": target, "label": label, "event_ids": [e.get("event_id")]}})
    return {"nodes": list(nodes.values()), "edges": edges}
