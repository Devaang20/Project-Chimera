import { useState } from "react";
import { Link } from "react-router-dom";
import { getJobs } from "../api/client.js";
import useData from "../hooks/useData.js";
import VerdictBadge from "../components/VerdictBadge.jsx";

export default function Jobs() {
  const { data: jobs, loading, error } = useData(getJobs, "getJobs");
  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState("");

  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  const shown = jobs.filter((j) =>
    (j.filename.toLowerCase().includes(search.toLowerCase()) || j.sha256.startsWith(search.toLowerCase())) &&
    (!verdict || j.verdict === verdict)
  );

  return (
    <div>
      <h1>Jobs</h1>
      <div className="filters">
        <input placeholder="Search name or SHA-256" value={search} onChange={(e) => setSearch(e.target.value)} />
        <select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
          <option value="">All verdicts</option>
          <option value="MALICIOUS">Malicious</option>
          <option value="SUSPICIOUS">Suspicious</option>
          <option value="INCONCLUSIVE">Inconclusive</option>
          <option value="LIKELY_BENIGN">Likely benign</option>
        </select>
      </div>
      <table className="table">
        <thead>
          <tr><th>File</th><th>SHA-256</th><th>Date</th><th>Status</th><th>Verdict</th><th>Risk</th><th>Confidence</th></tr>
        </thead>
        <tbody>
          {shown.map((j) => (
            <tr key={j.id}>
              <td><Link to={`/jobs/${j.id}`}>{j.filename}</Link></td>
              <td className="mono">{j.sha256.slice(0, 12)}…</td>
              <td>{j.created_at.slice(0, 16).replace("T", " ")}</td>
              <td>{j.state}</td>
              <td><VerdictBadge verdict={j.verdict} /></td>
              <td>{j.risk ?? "–"}</td>
              <td>{j.confidence ?? "–"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {shown.length === 0 && <p className="muted">No jobs match.</p>}
    </div>
  );
}
