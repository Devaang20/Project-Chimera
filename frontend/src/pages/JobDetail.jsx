import { Link, useParams, useSearchParams } from "react-router-dom";
import { getJob } from "../api/client.js";
import useData from "../hooks/useData.js";
import VerdictBadge from "../components/VerdictBadge.jsx";
import StatusTracker from "../components/StatusTracker.jsx";
import LiveTab from "./job/LiveTab.jsx";
import StaticTab from "./job/StaticTab.jsx";
import EventsTab from "./job/EventsTab.jsx";
import EvidenceTab from "./job/EvidenceTab.jsx";

const tabs = ["Live", "Static", "Events", "Evidence"];

export default function JobDetail() {
  const { id } = useParams();
  const { data: job, loading, error } = useData(() => getJob(id), `getJob:${id}`, 5000);
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedTab = searchParams.get("tab");
  const tab = tabs.includes(requestedTab) ? requestedTab : "Live";

  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>{job.filename}</h1>
          <div className="muted mono">{job.sha256}</div>
          <div className="muted">{job.format} · {job.arch} · {job.size} bytes · coverage: {job.coverage || "–"}</div>
        </div>
        <div className="head-right">
          <VerdictBadge verdict={job.verdict} />
          {job.state === "REPORTED" && <Link className="btn" to={`/jobs/${id}/report`}>Open report</Link>}
        </div>
      </div>

      <StatusTracker state={job.state} />

      <div className="tabs">
        {tabs.map((t) => (
          <button
            key={t}
            className={tab === t ? "tab active" : "tab"}
            onClick={() => {
              setSearchParams(t === "Live" ? {} : { tab: t });
            }}
          >
            {t}
          </button>
        ))}
      </div>

      {tab === "Live" && <LiveTab id={id} state={job.state} />}
      {tab === "Static" && <StaticTab id={id} />}
      {tab === "Events" && <EventsTab id={id} />}
      {tab === "Evidence" && <EvidenceTab id={id} />}
    </div>
  );
}
