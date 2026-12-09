export default function Gauge({ label, value }) {
  const pct = value == null ? 0 : Math.round(value * 100);
  return (
    <div className="gauge">
      <div className="gauge-label">{label}</div>
      <div className="gauge-value">{value == null ? "–" : value.toFixed(2)}</div>
      <div className="bar"><div className="bar-fill" style={{ width: pct + "%" }} /></div>
    </div>
  );
}
