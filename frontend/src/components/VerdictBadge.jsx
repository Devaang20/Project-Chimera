const labels = {
  MALICIOUS: "Malicious",
  SUSPICIOUS: "Suspicious",
  LIKELY_BENIGN: "Likely benign",
  INCONCLUSIVE: "Inconclusive",
};

export default function VerdictBadge({ verdict }) {
  if (!verdict) return <span className="badge pending">Pending</span>;
  return <span className={`badge ${verdict.toLowerCase()}`}>{labels[verdict] || verdict}</span>;
}
