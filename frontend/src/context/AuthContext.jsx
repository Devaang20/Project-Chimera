import { useState } from "react";
import { AuthContext } from "./authContextObject.js";
import { login as apiLogin } from "../api/client.js";

function loadUser() {
  try {
    const raw = localStorage.getItem("chimera_user");
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function saveUser(user) {
  try {
    if (user) localStorage.setItem("chimera_user", JSON.stringify(user));
    else localStorage.removeItem("chimera_user");
  } catch {
    return;
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(loadUser);

  async function login(username, password) {
    const result = await apiLogin(username, password);
    setUser(result);
    saveUser(result);
    return result;
  }

  function logout() {
    setUser(null);
    saveUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}
