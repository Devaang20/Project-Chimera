import { Link } from "react-router-dom";

export default function NotFound() {
  return (
    <div className="center-page">
      <h1>404</h1>
      <p>This page doesn't exist.</p>
      <Link className="btn" to="/">Back to home</Link>
    </div>
  );
}
