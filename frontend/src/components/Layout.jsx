import { NavLink, Outlet, useNavigate } from "react-router-dom";
import useAuth from "../hooks/useAuth.js";

const analystLinks = [
  { to: "/", label: "Home" },
  { to: "/upload", label: "New analysis" },
  { to: "/jobs", label: "Jobs" },
  { to: "/rules", label: "Rules" },
  { to: "/policies", label: "Policies" },
];

const adminLinks = [
  { to: "/admin/safety", label: "Safety limits" },
  { to: "/admin/audit", label: "Audit log" },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  function handleLogout() {
    logout();
    navigate("/login");
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">CHIMERA</div>
        <nav>
          {analystLinks.map((l) => (
            <NavLink key={l.to} to={l.to} end>{l.label}</NavLink>
          ))}
          {user.role === "admin" && (
            <>
              <div className="nav-group">Admin</div>
              {adminLinks.map((l) => (
                <NavLink key={l.to} to={l.to}>{l.label}</NavLink>
              ))}
            </>
          )}
        </nav>
        <div className="sidebar-user">
          <div>{user.username}</div>
          <div className="muted">{user.role}</div>
          <button className="btn small" onClick={handleLogout}>Log out</button>
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
