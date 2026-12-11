import { useContext } from "react";
import { AuthContext } from "../context/authContextObject.js";

export default function useAuth() {
  return useContext(AuthContext);
}
