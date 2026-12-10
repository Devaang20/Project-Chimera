import { useEffect, useState } from "react";
import { API_URL, getAccessToken, getAlerts, USE_MOCK } from "../api/client.js";

function alertKey(alert) {
  return alert.id || `${alert.created_at || alert.ts}:${alert.title || alert.message}`;
}

function mergeAlerts(current, incoming) {
  const merged = new Map(current.map((alert) => [alertKey(alert), alert]));
  for (const alert of incoming) merged.set(alertKey(alert), alert);
  return [...merged.values()].slice(-500);
}

export default function useAlerts(jobId, state) {
  const [alerts, setAlerts] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    let socket;
    let retryTimer;
    let retryDelay = 1000;

    async function loadInitial() {
      try {
        const initial = await getAlerts(jobId);
        if (active) setAlerts((current) => mergeAlerts(current, initial || []));
      } catch (loadError) {
        if (active) setError(loadError.message);
      }
    }

    function connect() {
      if (!active || USE_MOCK || !getAccessToken() || ["REPORTED", "ARCHIVED"].includes(state)) return;

      const base = new URL(API_URL || window.location.href);
      base.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      base.pathname = `/ws/jobs/${encodeURIComponent(jobId)}`;
      base.search = new URLSearchParams({ token: getAccessToken() }).toString();
      socket = new WebSocket(base);

      socket.onmessage = (event) => {
        try {
          const alert = JSON.parse(event.data);
          setAlerts((current) => mergeAlerts(current, [alert]));
          retryDelay = 1000;
        } catch {
          setError("Received an invalid live alert message.");
        }
      };
      socket.onerror = () => socket.close();
      socket.onclose = () => {
        if (!active || ["REPORTED", "ARCHIVED"].includes(state)) return;
        retryTimer = window.setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 15000);
      };
    }

    loadInitial();
    connect();
    return () => {
      active = false;
      window.clearTimeout(retryTimer);
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
    };
  }, [jobId, state]);

  return { alerts, error };
}
