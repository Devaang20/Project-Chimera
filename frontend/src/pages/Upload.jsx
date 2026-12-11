import { useState } from "react";
import { Link } from "react-router-dom";
import { uploadSample, getUploadLimits } from "../api/client.js";
import useData from "../hooks/useData.js";

export default function Upload() {
  const { data: limits } = useData(getUploadLimits, "getUploadLimits");
  const [file, setFile] = useState(null);
  const [duration, setDuration] = useState(120);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const max = limits ? (limits.max_duration_sec ?? limits.max_duration_s) : 300;

  async function handleSubmit(e) {
    e.preventDefault();
    if (!file) return setError("Choose a file first");
    setError("");
    setResult(null);
    setBusy(true);
    try {
      const r = await uploadSample(file, Math.min(Math.max(duration, 5), max));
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

        <label>Run duration (seconds, max {max})
          <input type="number" min="5" max={max} value={duration} onChange={(e) => setDuration(Number(e.target.value))} />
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
