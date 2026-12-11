import { useState } from "react";
import { Link } from "react-router-dom";
import { uploadSample, getPolicies, getSafetyLimits } from "../api/client.js";
import { thresholdProfiles } from "../mock/data.js";
import useData from "../hooks/useData.js";

export default function Upload() {
  const { data: policies } = useData(getPolicies, "getPolicies");
  const { data: limits } = useData(getSafetyLimits, "getSafetyLimits");
  const [file, setFile] = useState(null);
  const [policy, setPolicy] = useState("3");
  const [profile, setProfile] = useState("default");
  const [duration, setDuration] = useState(120);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const max = limits ? limits.max_duration_s : 300;

  async function handleSubmit(e) {
    e.preventDefault();
    if (!file) return setError("Choose a file first");
    setError("");
    setResult(null);
    setBusy(true);
    try {
      const r = await uploadSample(file, { policy_version: policy, threshold_profile: profile, duration_s: Math.min(duration, max) });
      setResult(r);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <h1>New analysis</h1>
      <form className="card form" onSubmit={handleSubmit}>
        <label className="dropzone">
          <input type="file" onChange={(e) => setFile(e.target.files[0])} />
          {file ? <span>{file.name} ({Math.round(file.size / 1024)} KB)</span> : <span>Click to choose a PE or ELF file</span>}
        </label>

        <label>Policy version
          <select value={policy} onChange={(e) => setPolicy(e.target.value)}>
            {(policies || []).map((p) => (
              <option key={p.version} value={p.version}>v{p.version}{p.is_active ? " (active)" : ""}</option>
            ))}
          </select>
        </label>

        <label>Threshold profile
          <select value={profile} onChange={(e) => setProfile(e.target.value)}>
            {thresholdProfiles.map((p) => <option key={p}>{p}</option>)}
          </select>
        </label>

        <label>Run duration (seconds, max {max})
          <input type="number" min="10" max={max} value={duration} onChange={(e) => setDuration(Number(e.target.value))} />
        </label>

        {error && <div className="error">{error}</div>}
        <button className="btn primary" disabled={busy}>{busy ? "Uploading…" : "Upload and analyse"}</button>
      </form>

      {result && (
        <div className="card">
          <h2>File accepted</h2>
          <table className="kv">
            <tbody>
              <tr><td>SHA-256</td><td className="mono">{result.sha256}</td></tr>
              <tr><td>Format</td><td>{result.format}</td></tr>
              <tr><td>Architecture</td><td>{result.arch}</td></tr>
              <tr><td>Status</td><td>{result.state}</td></tr>
            </tbody>
          </table>
          {result.duplicate_of && <p>This file was analysed before. <Link to={`/jobs/${result.duplicate_of}/report`}>Open previous report</Link></p>}
          <Link className="btn" to={`/jobs/${result.job_id}`}>Go to job</Link>
        </div>
      )}
    </div>
  );
}
