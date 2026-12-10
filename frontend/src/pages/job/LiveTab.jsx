import { useState } from "react";
import { sendControl } from "../../api/client.js";
import useAlerts from "../../hooks/useAlerts.js";
import ProcessTree from "../../components/ProcessTree.jsx";

export default function LiveTab({ id, state }) {
  const { alerts, error: alertsError } = useAlerts(id, state);
  const [status, setStatus] = useState("");
  const [note, setNote] = useState("");
  const [notes, setNotes] = useState([]);

  async function act(action) {
    try {
      const params = action === "extend" ? { extend_sec: 60 } : {};
      await sendControl(id, action, params);
      setStatus(action === "extend" ? "Extended by 60 seconds" : `${action} sent`);
    } catch (error) {
      setStatus(error.message);
    }
  }

  function addNote() {
    if (!note.trim()) return;
    setNotes([...notes, note]);
    sendControl(id, "note", { note }).catch((error) => setStatus(error.message));
    setNote("");
  }

  return (
    <div className="grid-2">
      <div>
        <ProcessTree id={id} state={state} refreshKey={alerts.length} />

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
        {alertsError && <p className="error">{alertsError}</p>}
        <ul className="alerts">
          {(alerts || []).map((a) => (
            <li key={a.id || `${a.created_at || a.ts}:${a.title || a.message}`}>
              <span className="tag">{a.source}</span> <span className="muted">{a.created_at || a.ts}</span>
              <div>{a.title || a.message}</div>
            </li>
          ))}
          {alerts && alerts.length === 0 && <li className="muted">No alerts</li>}
        </ul>
      </div>
    </div>
  );
}
