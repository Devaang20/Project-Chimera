import { useState } from "react";
import { getSafetyLimits, updateSafetyLimits } from "../api/client.js";
import useData from "../hooks/useData.js";

const labels = {
  max_duration_s: "Max run duration (s)",
  max_duration_sec: "Max run duration (s)",
  max_vcpus: "Max virtual CPUs",
  max_memory_mb: "Max memory (MB)",
  max_disk_write_mb: "Max disk writes (MB)",
  max_packets_per_s: "Max network packets / s",
};

export default function SafetyLimits() {
  const { data, loading, error } = useData(getSafetyLimits, "getSafetyLimits");
  const [values, setValues] = useState(null);
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);
  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  const currentValues = values || data;

  async function save(e) {
    e.preventDefault();
    setSaving(true);
    setMessage("");
    try {
      await updateSafetyLimits(currentValues);
      setMessage("Safety limits saved.");
    } catch (saveError) {
      setMessage(saveError.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <h1>Safety limits</h1>
      <p className="muted">Admin only. Enforced by the host watchdog; analysts cannot change or exceed these.</p>
      <form className="card" onSubmit={save}>
        <table className="kv"><tbody>
          {Object.entries(currentValues).map(([key, value]) => (
            <tr key={key}>
              <td>{labels[key] || key}</td>
              <td>
                <input
                  type="number"
                  value={value}
                  onChange={(event) => setValues({
                    ...currentValues,
                    [key]: Number(event.target.value),
                  })}
                />
              </td>
            </tr>
          ))}
        </tbody></table>
        {message && <p className={message.includes("saved") ? "muted" : "error"}>{message}</p>}
        <button className="btn primary" disabled={saving}>{saving ? "Saving…" : "Save limits"}</button>
      </form>
    </div>
  );
}
