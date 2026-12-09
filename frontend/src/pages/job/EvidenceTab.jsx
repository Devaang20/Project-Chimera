import { Fragment, useState } from "react";
import { getEvents, getEvidence } from "../../api/client.js";
import useData from "../../hooks/useData.js";

export default function EvidenceTab({ id }) {
  const { data: evidence, loading } = useData(() => getEvidence(id), `getEvidence:${id}`);
  const { data: events } = useData(() => getEvents(id), `getEvents:${id}`);
  const [open, setOpen] = useState(null);
  if (loading) return <p className="muted">Loading…</p>;

  return (
    <div className="card">
      <table className="table">
        <thead><tr><th>ID</th><th>Category</th><th>Source</th><th>Rule / ref</th><th>Strength</th><th>Rule conf.</th><th></th></tr></thead>
        <tbody>
          {evidence.map((ev) => (
            <Fragment key={ev.evidence_id}>
              <tr>
                <td className="mono">{ev.evidence_id}</td><td>{ev.category}</td><td><span className="tag">{ev.source}</span></td>
                <td className="mono small">{ev.source_ref}</td><td>{ev.strength}</td><td>{ev.rule_confidence}</td>
                <td><button className="btn small" onClick={() => setOpen(open === ev.evidence_id ? null : ev.evidence_id)}>Raw events</button></td>
              </tr>
              {open === ev.evidence_id && (
                <tr>
                  <td colSpan="7">
                    <pre className="code">
                      {JSON.stringify({ static_refs: ev.static_refs, events: (events || []).filter((e) => ev.event_ids.includes(e.event_id)) }, null, 2)}
                    </pre>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      {evidence.length === 0 && <p className="muted">No evidence yet.</p>}
    </div>
  );
}
