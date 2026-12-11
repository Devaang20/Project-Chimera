import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { AuthContext } from "./authContextObject.js";
import { login as apiLogin, setAccessToken } from "../api/client.js";

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const navigate = useNavigate();

  useEffect(() => {
    function handleUnauthorized() {
      setUser(null);
      navigate("/login", { replace: true });
    }

    function handleForbidden() {
      navigate("/forbidden", { replace: true });
    }

    window.addEventListener("chimera:unauthorized", handleUnauthorized);
    window.addEventListener("chimera:forbidden", handleForbidden);
    return () => {
      window.removeEventListener("chimera:unauthorized", handleUnauthorized);
      window.removeEventListener("chimera:forbidden", handleForbidden);
    };
  }, [navigate]);

  async function login(username, password) {
    const result = await apiLogin(username, password);
    setUser(result);
    return result;
  }

  function logout() {
    setAccessToken(null);
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}
