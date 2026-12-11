import { getAuditLog } from "../api/client.js";
import useData from "../hooks/useData.js";

export default function AuditLog() {
  const { data, loading, error } = useData(getAuditLog, "getAuditLog");
  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <div>
      <div className="page-head">
        <h1>Audit log</h1>
        <span className="tag">Hash chain: not verified (mock)</span>
      </div>
      <table className="table">
        <thead><tr><th>#</th><th>Time</th><th>User</th><th>Role</th><th>Action</th><th>Job</th><th>Hash</th></tr></thead>
        <tbody>
          {data.map((a) => (
            <tr key={a.id}>
              <td>{a.id}</td><td>{a.ts}</td><td>{a.user}</td><td>{a.role}</td>
              <td><span className="tag">{a.action}</span></td><td>{a.job_id || "–"}</td><td className="mono">{a.hash}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
