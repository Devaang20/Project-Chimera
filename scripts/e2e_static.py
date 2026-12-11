"""Exercise the real upload, static, and evidence endpoints with a demo ELF."""

import argparse
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", nargs="?", type=Path, default=ROOT / "samples/linux/benign_util")
    parser.add_argument("--username", default="analyst")
    parser.add_argument("--password", default="analyst")
    arguments = parser.parse_args()
    sample = arguments.sample.resolve()
    if not sample.is_file():
        parser.error(f"sample not found: {sample}")

    with tempfile.TemporaryDirectory(prefix="chimera-static-e2e-") as temp_dir:
        os.environ["DATA_DIR"] = temp_dir
        os.environ["DATABASE_URL"] = f"sqlite:///{Path(temp_dir) / 'chimera.db'}"
        os.environ["DYNAMIC_MODE"] = "fake"
        os.environ["FAKE_DYNAMIC_SECONDS"] = "0"
        sys.path.insert(0, str(BACKEND))
        from fastapi.testclient import TestClient
        from app.main import app

        with TestClient(app) as client:
            login = client.post("/api/auth/login", json={"username": arguments.username, "password": arguments.password})
            login.raise_for_status()
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
            uploaded = client.post("/api/jobs", headers=headers, files={"file": (sample.name, sample.read_bytes())}, data={"duration_sec": "10"})
            uploaded.raise_for_status()
            job_id = uploaded.json()["id"]
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                job = client.get(f"/api/jobs/{job_id}", headers=headers)
                job.raise_for_status()
                if job.json()["state"] in {"REPORTED", "FAILED"}:
                    break
                time.sleep(0.25)
            state = job.json()["state"]
            if state != "REPORTED":
                raise RuntimeError(f"job did not complete successfully: {job.json().get('error') or state}")

            static = client.get(f"/api/jobs/{job_id}/static", headers=headers)
            evidence = client.get(f"/api/jobs/{job_id}/evidence", headers=headers)
            static.raise_for_status()
            evidence.raise_for_status()
            result = static.json()
            records = evidence.json()
            required = {"format", "arch", "entry_point", "sections", "imports", "exports", "strings", "disassembly", "cfg", "dataflow_findings", "flags"}
            assert required <= result.keys(), f"missing frontend static fields: {required - result.keys()}"
            assert len(result["cfg"]["nodes"]) <= 300 and "truncated" in result["cfg"]
            legacy_evidence = {"evidence_id", "source", "source_ref", "category", "strength", "rule_confidence", "event_ids", "static_refs"}
            assert all(legacy_evidence <= item.keys() for item in records)
            print({"job_id": job_id, "state": state, "format": result["format"],
                   "sections": len(result["sections"]), "imports": len(result["imports"]),
                   "cfg_nodes": len(result["cfg"]["nodes"]), "evidence": len(records)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())