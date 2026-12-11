import { useEffect, useRef } from "react";

export default function RuleEditor({
  source,
  onChange,
  onValidate,
  onBacktest,
  onSave,
  validation,
  backtest,
  busy,
}) {
  const editorRef = useRef(null);
  const gutterRef = useRef(null);
  const lineCount = source.split("\n").length;

  useEffect(() => {
    if (!validation?.error || !validation.line || !editorRef.current) return;
    const lines = source.split("\n");
    const offset = lines.slice(0, validation.line - 1).reduce((sum, line) => sum + line.length + 1, 0);
    editorRef.current.focus();
    editorRef.current.setSelectionRange(offset, offset);
  }, [source, validation]);

  function insertIndent(event) {
    if (event.key !== "Tab") return;
    event.preventDefault();
    const editor = event.currentTarget;
    const start = editor.selectionStart;
    const end = editor.selectionEnd;
    const next = `${source.slice(0, start)}  ${source.slice(end)}`;
    onChange(next);
    requestAnimationFrame(() => editor.setSelectionRange(start + 2, start + 2));
  }

  return (
    <div className="card">
      <label htmlFor="rule-source">Rule source</label>
      <div className="rule-editor">
        <pre className="rule-gutter" ref={gutterRef} aria-hidden="true">
          {Array.from({ length: lineCount }, (_, index) => index + 1).join("\n")}
        </pre>
        <textarea
          id="rule-source"
          ref={editorRef}
          className="rule-source mono"
          value={source}
          onChange={(event) => onChange(event.target.value)}
          onKeyDown={insertIndent}
          onScroll={(event) => {
            if (gutterRef.current) gutterRef.current.scrollTop = event.currentTarget.scrollTop;
          }}
          spellCheck="false"
          aria-label="Rule source editor"
        />
      </div>
      <div className="row rule-actions">
        <button className="btn" onClick={onValidate} disabled={busy}>Validate</button>
        <button className="btn" onClick={onBacktest} disabled={busy}>Backtest</button>
        <button className="btn primary" onClick={onSave} disabled={busy}>Save and activate</button>
      </div>
      {validation && (
        <div className={validation.ok ? "tag" : "error"} role="status">
          {validation.ok
            ? "Rule is valid."
            : `${validation.error || "Rule validation failed"}${validation.line ? ` (line ${validation.line}, column ${validation.col || 1})` : ""}`}
        </div>
      )}
      {backtest && (
        <div className="rule-results">
          <div className="row">
            <span>Jobs tested: {backtest.jobs_tested}</span>
            <span>Jobs fired: {backtest.jobs_fired}</span>
            <span>Malicious labels: {backtest.fired_on_labeled_malicious}</span>
            <span>Benign labels: {backtest.fired_on_labeled_benign}</span>
          </div>
          {(backtest.results || []).length > 0 && (
            <table className="table">
              <thead><tr><th>Job</th><th>Label</th><th>Fired</th><th>Evidence</th></tr></thead>
              <tbody>
                {backtest.results.map((item) => (
                  <tr key={item.job_id}>
                    <td>{item.job_id}</td><td>{item.true_label || "–"}</td>
                    <td>{item.fired ? "Yes" : "No"}</td><td>{item.evidence_count ?? "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}
