import { Link } from "react-router-dom";

export default function Forbidden() {
  return (
    <div className="center-page">
      <h1>403</h1>
      <p>You don't have permission to open this page.</p>
      <Link className="btn" to="/">Back to home</Link>
    </div>
  );
}
