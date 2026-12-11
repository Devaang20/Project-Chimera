import { useState } from "react";
import { getEvents, getAlerts, sendJobAction } from "../../api/client.js";
import useData from "../../hooks/useData.js";
import Placeholder from "../../components/Placeholder.jsx";

export default function LiveTab({ id }) {
  const { data: alerts } = useData(() => getAlerts(id), `getAlerts:${id}`);
  const { data: events } = useData(() => getEvents(id), `getEvents:${id}`);
  const [status, setStatus] = useState("");
  const [note, setNote] = useState("");
  const [notes, setNotes] = useState([]);

  async function act(action) {
    const r = await sendJobAction(id, action);
    setStatus(`${r.action} sent`);
  }

  function addNote() {
    if (!note.trim()) return;
    setNotes([...notes, note]);
    sendJobAction(id, "note", { text: note });
    setNote("");
  }

  const procs = (events || []).filter((e) => e.type === "process.create");

  return (
    <div className="grid-2">
      <div>
        <Placeholder title="Process tree (Cytoscape.js)" owner="Person 4 (or Person 1)">
          <ul className="tree">
            {procs.map((p) => (
              <li key={p.event_id} style={{ marginLeft: p.ppid === 1 ? 0 : 20 }}>
                {p.process_name} <span className="muted">pid {p.pid}</span>
              </li>
            ))}
            {procs.length === 0 && <li className="muted">No processes yet</li>}
          </ul>
        </Placeholder>

        <div className="card">
          <h3>Analyst controls</h3>
          <div className="row">
            {["pause", "resume", "extend", "terminate"].map((a) => (
              <button key={a} className="btn" onClick={() => act(a)}>{a.charAt(0).toUpperCase() + a.slice(1)}</button>
            ))}
          </div>
          {status && <p className="muted">{status}</p>}
        </div>

        <div className="card">
          <h3>Notes</h3>
          <ul className="list">{notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
          <div className="row">
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add a note" />
            <button className="btn" onClick={addNote}>Add</button>
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Live alerts</h3>
        <p className="muted small">Mock data now; later these arrive through WebSocket.</p>
        <ul className="alerts">
          {(alerts || []).map((a) => (
            <li key={a.id}><span className="tag">{a.source}</span> <span className="muted">{a.ts}</span><div>{a.message}</div></li>
          ))}
          {alerts && alerts.length === 0 && <li className="muted">No alerts</li>}
        </ul>
      </div>
    </div>
  );
}
