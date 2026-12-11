import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { getGraph } from "../api/client.js";

const finishedStates = ["REPORTED", "ARCHIVED"];

function incidentEventIds(cy, node) {
  const ids = new Set();
  cy.edges().forEach((edge) => {
    if (edge.data("source") !== node.id() && edge.data("target") !== node.id()) return;
    const data = edge.data();
    for (const id of data.event_ids || (data.event_id ? [data.event_id] : [])) ids.add(id);
  });
  return [...ids];
}

export default function ProcessTree({ id, state, refreshKey }) {
  const containerRef = useRef(null);
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [selected, setSelected] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function load() {
      try {
        const result = await getGraph(id);
        if (active) {
          setGraph({
            nodes: result.nodes || [],
            edges: result.edges || [],
          });
          setError("");
        }
      } catch (loadError) {
        if (active) setError(loadError.message);
      }
    }

    load();
    if (finishedStates.includes(state)) return () => { active = false; };
    const interval = window.setInterval(load, 5000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [id, state, refreshKey]);

  useEffect(() => {
    if (!containerRef.current) return undefined;
    let active = true;
    let cy;

    import("cytoscape")
      .then(({ default: cytoscape }) => {
        if (!active) return;
        cy = cytoscape({
        container: containerRef.current,
        elements: [...graph.nodes, ...graph.edges],
        layout: { name: "breadthfirst", directed: true, padding: 24 },
        style: [
          { selector: "node", style: { label: "data(label)", "font-size": 10, "text-wrap": "wrap", "text-max-width": 100, "background-color": "#555", color: "#111", "text-valign": "bottom", "text-margin-y": 5 } },
          { selector: "node[kind = 'process']", style: { "background-color": "#111", shape: "round-rectangle" } },
          { selector: "node[kind = 'file']", style: { "background-color": "#777", shape: "rectangle" } },
          { selector: "node[kind = 'registry']", style: { "background-color": "#a65", shape: "diamond" } },
          { selector: "node[kind = 'ip'], node[kind = 'domain']", style: { "background-color": "#268", shape: "ellipse" } },
          { selector: "edge", style: { width: 1, "line-color": "#999", "target-arrow-color": "#999", "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(label)", "font-size": 8, "text-background-color": "#fff", "text-background-opacity": 1 } },
          { selector: ":selected", style: { "border-width": 3, "border-color": "#e80" } },
        ],
        minZoom: 0.4,
        maxZoom: 2,
      });
        cy.on("tap", "node", (event) => {
          const node = event.target;
          setSelected({
            id: node.id(),
            label: node.data("label"),
            kind: node.data("kind") || "other",
            eventIds: incidentEventIds(cy, node),
          });
        });
        cy.on("tap", (event) => {
          if (event.target === cy) setSelected(null);
        });
      })
      .catch((loadError) => {
        if (active) setError(`Unable to load process graph: ${loadError.message}`);
      });
    return () => {
      active = false;
      if (cy) cy.destroy();
    };
  }, [graph]);

  return (
    <section className="card">
      <h3>Process and entity graph</h3>
      {error && <p className="error">{error}</p>}
      {!error && graph.nodes.length === 0 && <p className="muted">No graph data recorded.</p>}
      <div className="process-graph" ref={containerRef} aria-label="Interactive process and entity graph" />
      {selected && (
        <div className="graph-details">
          <strong>{selected.label || selected.id}</strong> <span className="tag">{selected.kind}</span>
          <div>Node: <span className="mono">{selected.id}</span></div>
          <div>
            Events: {selected.eventIds.length
              ? selected.eventIds.map((eventId) => (
                <Link key={eventId} to={`/jobs/${id}?tab=Events&event_id=${encodeURIComponent(eventId)}`} className="mono">
                  {eventId}{" "}
                </Link>
              ))
              : "none"}
          </div>
        </div>
      )}
    </section>
  );
}
