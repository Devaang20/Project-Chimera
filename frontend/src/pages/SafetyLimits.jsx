import { getSafetyLimits } from "../api/client.js";
import useData from "../hooks/useData.js";

const labels = {
  max_duration_s: "Max run duration (s)",
  max_vcpus: "Max virtual CPUs",
  max_memory_mb: "Max memory (MB)",
  max_disk_write_mb: "Max disk writes (MB)",
  max_packets_per_s: "Max network packets / s",
};

export default function SafetyLimits() {
  const { data, loading, error } = useData(getSafetyLimits, "getSafetyLimits");
  if (loading) return <p className="muted">Loading…</p>;
  if (error) return <p className="error">{error}</p>;

  return (
    <div>
      <h1>Safety limits</h1>
      <p className="muted">Admin only. Enforced by the host watchdog; analysts cannot change or exceed these.</p>
      <div className="card">
        <table className="kv"><tbody>
          {Object.entries(data).map(([k, v]) => (
            <tr key={k}><td>{labels[k] || k}</td><td><input type="number" defaultValue={v} /></td></tr>
          ))}
        </tbody></table>
        <button className="btn primary">Save (creates a new version)</button>
      </div>
    </div>
  );
}
