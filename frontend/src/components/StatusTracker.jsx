const steps = ["UPLOADED", "QUEUED", "ANALYZING", "SCORING", "REPORTED"];
const sideStates = { PAUSED: "ANALYZING", SAFETY_STOPPED: "ANALYZING", RUN_ENDED: "ANALYZING", ARCHIVED: "REPORTED", RELABELED: "REPORTED" };

export default function StatusTracker({ state }) {
  if (state === "REJECTED") return <div className="tracker"><span className="step rejected">Rejected</span></div>;
  const current = steps.indexOf(sideStates[state] || state);
  return (
    <div className="tracker">
      {steps.map((s, i) => (
        <span key={s} className={`step ${i < current ? "done" : ""} ${i === current ? "current" : ""}`}>
          {s.charAt(0) + s.slice(1).toLowerCase()}
        </span>
      ))}
      {sideStates[state] && <span className="step side">{state.replace("_", " ").toLowerCase()}</span>}
    </div>
  );
}
