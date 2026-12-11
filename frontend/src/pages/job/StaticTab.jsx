import { getStatic } from "../../api/client.js";
import useData from "../../hooks/useData.js";
import Placeholder from "../../components/Placeholder.jsx";

export default function StaticTab({ id }) {
  const { data: s, loading } = useData(() => getStatic(id), `getStatic:${id}`);
  if (loading) return <p className="muted">Loading…</p>;

  return (
    <div>
      <div className="card">
        <table className="kv"><tbody>
          <tr><td>Format</td><td>{s.format}</td></tr>
          <tr><td>Architecture</td><td>{s.arch}</td></tr>
          <tr><td>Entry point</td><td className="mono">{s.entry_point}</td></tr>
          <tr><td>Flags</td><td>{s.flags.map((f) => <span key={f} className="tag">{f}</span>)}</td></tr>
        </tbody></table>
      </div>

      <div className="card">
        <h3>Sections</h3>
        <table className="table">
          <thead><tr><th>Name</th><th>Address</th><th>Size</th><th>Perms</th><th>Entropy</th></tr></thead>
          <tbody>
            {s.sections.map((sec) => (
              <tr key={sec.name} className={sec.entropy > 7.2 ? "highlight" : ""}>
                <td className="mono">{sec.name}</td><td className="mono">{sec.vaddr}</td><td>{sec.size}</td><td>{sec.perms}</td>
                <td><div className="bar small"><div className="bar-fill" style={{ width: (sec.entropy / 8) * 100 + "%" }} /></div> {sec.entropy}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Imports</h3>
          <table className="table">
            <thead><tr><th>Function</th><th>Library</th><th>Capability</th></tr></thead>
            <tbody>
              {s.imports.map((imp) => (
                <tr key={imp.func}><td className="mono">{imp.func}</td><td>{imp.lib}</td><td>{imp.capability && <span className="tag">{imp.capability}</span>}</td></tr>
              ))}
            </tbody>
          </table>
          <h3>Exports</h3>
          <p className="mono">{s.exports.join(", ") || "None"}</p>
        </div>
        <div className="card">
          <h3>Strings</h3>
          <table className="table">
            <thead><tr><th>Kind</th><th>Value</th><th>Offset</th></tr></thead>
            <tbody>
              {s.strings.map((str) => (
                <tr key={str.offset}><td><span className="tag">{str.kind}</span></td><td className="mono">{str.value}</td><td className="mono">{str.offset}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Disassembly (entry function)</h3>
          <pre className="code">{s.disassembly.map((d) => `${d.addr}  ${d.text}`).join("\n")}</pre>
        </div>
        <Placeholder title="Control-flow graph" owner="Person 3 (data) + Person 4 (view)">
          <ul className="list">
            {s.cfg.edges.map((e, i) => {
              const from = s.cfg.nodes.find((n) => n.id === e.from).label;
              const to = s.cfg.nodes.find((n) => n.id === e.to).label;
              return <li key={i} className="mono small">{from} → [{e.label}] → {to}</li>;
            })}
          </ul>
        </Placeholder>
      </div>

      <Placeholder title="Data-flow findings" owner="Person 3">
        {s.dataflow_findings.length === 0 && <p className="muted">None yet</p>}
      </Placeholder>
    </div>
  );
}
