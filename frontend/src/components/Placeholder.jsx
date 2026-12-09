export default function Placeholder({ title, owner, children }) {
  return (
    <div className="placeholder">
      <div className="placeholder-title">{title}</div>
      {owner && <div className="muted">To build: {owner}</div>}
      {children}
    </div>
  );
}
