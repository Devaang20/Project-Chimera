import { useState } from "react";
import { getAuditLog, verifyAuditLog } from "../api/client.js";
import useData from "../hooks/useData.js";

export default function AuditLog() {
  const { data, loading, error } = useData(getAuditLog, "getAuditLog");
  const [verification, setVerification] = useState(null);
  const [verifying, setVerifying] = useState(false);
  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  async function verify() {
    setVerifying(true);
    try {
      setVerification(await verifyAuditLog());
    } catch (verifyError) {
      setVerification({ error: verifyError.message });
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div>
      <div className="page-head">
        <h1>Audit log</h1>
        <div className="row">
          {verification && (
            <span className={verification.valid ? "tag" : "error"}>
              {verification.error || (verification.valid ? "Hash chain valid" : "Hash chain invalid")}
            </span>
          )}
          <button className="btn" onClick={verify} disabled={verifying}>
            {verifying ? "Verifying…" : "Verify hash chain"}
          </button>
        </div>
      </div>
      <table className="table">
        <thead><tr><th>#</th><th>Time</th><th>User</th><th>Role</th><th>Action</th><th>Job</th><th>Hash</th></tr></thead>
        <tbody>
          {data.map((a) => (
            <tr key={a.id}>
              <td>{a.id}</td><td>{a.ts || a.created_at}</td><td>{a.user || a.username}</td><td>{a.role}</td>
              <td><span className="tag">{a.action}</span></td><td>{a.job_id || "–"}</td><td className="mono">{a.hash || a.entry_hash}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
