import { useState } from "react";
import { getEvents } from "../../api/client.js";
import useData from "../../hooks/useData.js";

export default function EventsTab({ id }) {
  const { data: events, loading } = useData(() => getEvents(id), `getEvents:${id}`);
  const [type, setType] = useState("");
  if (loading) return <p className="muted">Loading…</p>;

  const types = [...new Set(events.map((e) => e.type.split(".")[0]))];
  const shown = events.filter((e) => !type || e.type.startsWith(type));

  return (
    <div className="card">
      <div className="filters">
        <select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All types</option>
          {types.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
      </div>
      <table className="table">
        <thead><tr><th>#</th><th>Time</th><th>Type</th><th>Process</th><th>Details</th></tr></thead>
        <tbody>
          {shown.map((e) => (
            <tr key={e.event_id}>
              <td>{e.seq}</td><td className="mono">{e.ts}</td><td><span className="tag">{e.type}</span></td>
              <td>{e.process_name} <span className="muted">({e.pid})</span></td>
              <td className="mono small">{JSON.stringify(e.details)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {events.length === 0 && <p className="muted">No events recorded.</p>}
    </div>
  );
}
