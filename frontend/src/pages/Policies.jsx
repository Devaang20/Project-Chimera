import { useState } from "react";
import { activatePolicy, calibratePolicy, getPolicies } from "../api/client.js";
import useData from "../hooks/useData.js";

export default function Policies() {
  const [reloadKey, setReloadKey] = useState(0);
  const [selected, setSelected] = useState(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const { data, error: loadError } = useData(getPolicies, `getPolicies:${reloadKey}`);
  const policies = data || [];

  async function activate(version) {
    if (!window.confirm(`Activate policy v${version}?`)) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await activatePolicy(version);
      setMessage(`Policy v${version} activated.`);
      setReloadKey((key) => key + 1);
    } catch (actionError) {
      setError(actionError.message);
    } finally {
      setBusy(false);
    }
  }

  async function calibrate() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const candidate = await calibratePolicy();
      setMessage(`Calibration created candidate policy${candidate.version ? ` v${candidate.version}` : ""}.`);
      setReloadKey((key) => key + 1);
    } catch (actionError) {
      setError(actionError.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="page-head">
        <h1>Policies</h1>
        <button className="btn" onClick={calibrate} disabled={busy}>Calibrate</button>
      </div>
      {loadError && <p className="error" role="alert">{loadError}</p>}
      {error && <p className="error" role="alert">{error}</p>}
      {message && <p className="muted" role="status">{message}</p>}
      <div className="card">
        <table className="table">
          <thead><tr><th>Version</th><th>Active</th><th>Created</th><th>Parent</th><th>Policy hash</th><th>Actions</th></tr></thead>
          <tbody>
            {policies.map((policy) => {
              const active = policy.active ?? policy.is_active;
              return (
                <tr key={policy.version}>
                  <td>v{policy.version}</td><td>{active ? "Yes" : "No"}</td>
                  <td>{policy.created_at || "–"}</td><td>{policy.parent_version ?? "–"}</td>
                  <td className="mono">{policy.policy_hash?.slice(0, 12) || "–"}</td>
                  <td>
                    <button className="btn small" onClick={() => setSelected(policy)}>View</button>
                    {!active && <button className="btn small" disabled={busy} onClick={() => activate(policy.version)}>Activate</button>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {policies.length === 0 && <p className="muted">No policies are available.</p>}
      </div>
      {selected && (
        <section className="card">
          <div className="page-head">
            <h2>Policy v{selected.version}</h2>
            <button className="btn" onClick={() => setSelected(null)}>Close</button>
          </div>
          <pre className="mono policy-json">{JSON.stringify(selected.body ?? selected, null, 2)}</pre>
        </section>
      )}
    </div>
  );
}
