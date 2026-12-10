import { Link, useParams } from "react-router-dom";
import { getJob, getReport } from "../api/client.js";
import useData from "../hooks/useData.js";
import VerdictBadge from "../components/VerdictBadge.jsx";
import Gauge from "../components/Gauge.jsx";
import Placeholder from "../components/Placeholder.jsx";

const statusText = {
  confirmed: "Confirmed: in the file and seen at runtime",
  dormant: "Dormant: in the file but never used",
  hidden: "Hidden: used at runtime but not visible in the file",
};

export default function Report() {
  const { id } = useParams();
  const { data: job } = useData(() => getJob(id), `getJob:${id}`);
  const { data: r, loading, error } = useData(() => getReport(id), `getReport:${id}`);

  if (loading || !job) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;
  if (!r) return <p className="muted">No report yet for this job. <Link to={`/jobs/${id}`}>Back to job</Link></p>;

  const why = r.why || [];
  const canVsDid = r.can_vs_did || {};
  const isLegacyCanVsDid = Array.isArray(canVsDid);
  const network = r.network || {};
  const notes = r.notes || [];
  const matchedRules = r.matched_rules || [];
  const blindSpots = r.blind_spots || [];

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Report: {job.filename}</h1>
          <div className="muted mono">{job.sha256}</div>
        </div>
        <div className="head-right">
          <Link className="btn" to={`/jobs/${id}`}>Back to job</Link>
          <button className="btn" onClick={() => window.print()}>Export PDF</button>
        </div>
      </div>

      <div className="card verdict-card">
        <VerdictBadge verdict={r.verdict} />
        <Gauge label="Risk" value={r.risk} />
        <Gauge label="Confidence" value={r.confidence} />
        <div className="gauge">
          <div className="gauge-label">Coverage</div>
          <div className="gauge-value small-value">{r.coverage}</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Why this verdict</h3>
          {why.length === 0 && <p className="muted">No risky categories found.</p>}
          <ul className="list">
            {why.map((w) => (
              <li key={w.category}>
                <strong>{w.category}</strong>{" "}
                {w.r_c !== undefined ? `${w.r_c} (weight ${w.weight})` : w.score?.toFixed(2)}
                {w.reason && <span className="muted"> — {w.reason}</span>}
                {w.evidence_ids && <span className="muted"> evidence: {w.evidence_ids.join(", ")}</span>}
              </li>
            ))}
          </ul>
          {(r.deciding_evidence || []).length > 0 && (
            <p className="muted">Deciding evidence (removing it would change the verdict): {r.deciding_evidence.join(", ")}</p>
          )}
        </div>

        <div className="card">
          <h3>Can vs Did</h3>
          {isLegacyCanVsDid ? (
            <table className="table">
              <thead><tr><th>Capability</th><th>In file</th><th>At runtime</th><th>Status</th></tr></thead>
              <tbody>
                {canVsDid.map((c) => (
                  <tr key={c.capability}>
                    <td>{c.capability}</td><td>{c.static ? "Yes" : "No"}</td><td>{c.dynamic ? "Yes" : "No"}</td>
                    <td title={statusText[c.status]}><span className="tag">{c.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="grid-2">
              {["can", "did", "not_observed"].map((key) => (
                <div key={key}>
                  <strong>{key.replace("_", " ")}</strong>
                  {(canVsDid[key] || []).length
                    ? <ul className="list">{canVsDid[key].map((item) => <li key={item}>{item}</li>)}</ul>
                    : <p className="muted">None</p>}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Blind spots</h3>
          {blindSpots.length === 0 ? <p className="muted">None recorded.</p> : (
            <ul className="list">{blindSpots.map((b, i) => <li key={i}>{b}</li>)}</ul>
          )}
        </div>
        <div className="card">
          <h3>Matched rules</h3>
          {matchedRules.length === 0 ? <p className="muted">None.</p> : (
            <ul className="list">{matchedRules.map((m) => <li key={m} className="mono">{m}</li>)}</ul>
          )}
        </div>
      </div>

      <div className="grid-2">
        <Placeholder title="Process tree and correlation graph" owner="Person 4" />
        <Placeholder title="Event timeline" owner="Person 4" />
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Network summary</h3>
          <p>IPs: <span className="mono">{(network.ips || []).join(", ") || "none"}</span></p>
          <p>DNS: <span className="mono">{(network.dns || []).join(", ") || "none"}</span></p>
          <p>HTTP: <span className="mono">{(network.http || []).join(", ") || "none"}</span></p>
        </div>
        <div className="card">
          <h3>Analyst notes</h3>
          {notes.length === 0 ? <p className="muted">No notes.</p> : (
            <ul className="list">{notes.map((n, i) => <li key={i}><span className="muted">{n.ts} {n.author}:</span> {n.text}</li>)}</ul>
          )}
        </div>
      </div>

      <div className="card">
        <h3>Reproducibility</h3>
        <p>Policy version v{r.policy_version} · <span className="mono">{r.policy_hash}</span></p>
        <div className="row">
          <span className="muted">Was this verdict right?</span>
          <button className="btn small">Correct</button>
          <button className="btn small">Wrong: actually malicious</button>
          <button className="btn small">Wrong: actually benign</button>
        </div>
      </div>
    </div>
  );
}
