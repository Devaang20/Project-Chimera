import { Link } from "react-router-dom";
import { getJobs } from "../api/client.js";
import useData from "../hooks/useData.js";
import VerdictBadge from "../components/VerdictBadge.jsx";

const verdicts = ["MALICIOUS", "SUSPICIOUS", "INCONCLUSIVE", "LIKELY_BENIGN"];

export default function Home() {
  const { data: jobs, loading, error } = useData(getJobs, "getJobs");

  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  const running = jobs.filter((j) => ["QUEUED", "ANALYZING", "PAUSED", "SCORING"].includes(j.state));

  return (
    <div>
      <div className="page-head">
        <h1>Overview</h1>
        <Link className="btn primary" to="/upload">New analysis</Link>
      </div>

      <div className="stats">
        {verdicts.map((v) => (
          <div key={v} className="card stat">
            <div className="stat-value">{jobs.filter((j) => j.verdict === v).length}</div>
            <VerdictBadge verdict={v} />
          </div>
        ))}
      </div>

      <h2>Running now</h2>
      {running.length === 0 ? <p className="muted">No jobs running.</p> : (
        <ul className="list">
          {running.map((j) => (
            <li key={j.id}><Link to={`/jobs/${j.id}`}>{j.filename}</Link> <span className="muted">{j.state}</span></li>
          ))}
        </ul>
      )}

      <h2>Recent jobs</h2>
      <ul className="list">
        {jobs.slice(0, 5).map((j) => (
          <li key={j.id}><Link to={`/jobs/${j.id}`}>{j.filename}</Link> <VerdictBadge verdict={j.verdict} /></li>
        ))}
      </ul>
    </div>
  );
}
