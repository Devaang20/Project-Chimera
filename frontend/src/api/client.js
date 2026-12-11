import * as mock from "../mock/data.js";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";
export const API_URL = import.meta.env.VITE_API_URL?.replace(/\/$/, "") || "";

let accessToken = null;

export function setAccessToken(token) {
  accessToken = token || null;
}

export function getAccessToken() {
  return accessToken;
}

function unauthorized() {
  setAccessToken(null);
  window.dispatchEvent(new Event("chimera:unauthorized"));
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
  const response = await fetch(`${API_URL}${path}`, { ...options, headers });

  if (response.status === 401) {
    unauthorized();
    throw new Error("Your session has expired. Please sign in again.");
  }
  if (response.status === 403) {
    window.dispatchEvent(new Event("chimera:forbidden"));
    throw new Error("You do not have permission to perform this action.");
  }
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      message = body.detail || body.message || message;
    } catch {
      // We allow error responses without a JSON body.
    }
    throw new Error(message);
  }
  if (response.status === 204) return null;
  return response.json();
}

const mockWait = (ms = 300) => new Promise((resolve) => setTimeout(resolve, ms));

export async function login(username, password) {
  if (USE_MOCK) {
    await mockWait();
    const user = mock.users.find((item) => item.username === username && item.password === password);
    if (!user) throw new Error("Wrong username or password");
    const token = `mock-token-${user.role}`;
    setAccessToken(token);
    return { username: user.username, role: user.role, token };
  }

  const result = await request("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  setAccessToken(result.access_token);
  return { ...result, token: result.access_token };
}

export async function getCurrentUser() {
  if (USE_MOCK) return { username: "admin", role: "admin" };
  return request("/api/auth/me");
}

export async function createUser(body) {
  return request("/api/auth/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function getJobs() {
  if (USE_MOCK) {
    await mockWait();
    return mock.jobs;
  }
  return request("/api/jobs?limit=100");
}

export async function getJob(id) {
  if (USE_MOCK) {
    await mockWait();
    const job = mock.jobs.find((item) => item.id === id);
    if (!job) throw new Error("Job not found");
    return job;
  }
  return request(`/api/jobs/${encodeURIComponent(id)}`);
}

export async function getStatic(id) {
  if (USE_MOCK) {
    await mockWait();
    return mock.staticResults[id] || mock.staticResults.j_001;
  }
  return request(`/api/jobs/${encodeURIComponent(id)}/static`);
}

export async function getEvents(id, afterSeq = 0, limit = 500) {
  if (USE_MOCK) {
    await mockWait();
    return mock.events[id] || [];
  }
  const query = new URLSearchParams({ after_seq: String(afterSeq), limit: String(limit) });
  return request(`/api/jobs/${encodeURIComponent(id)}/events?${query}`);
}

export async function getEvent(id, eventId) {
  return request(`/api/jobs/${encodeURIComponent(id)}/events/${encodeURIComponent(eventId)}`);
}

export async function getEvidence(id) {
  if (USE_MOCK) {
    await mockWait();
    return mock.evidence[id] || [];
  }
  return request(`/api/jobs/${encodeURIComponent(id)}/evidence`);
}

export async function getAlerts(id) {
  if (USE_MOCK) {
    await mockWait();
    return mock.alerts[id] || [];
  }
  return request(`/api/jobs/${encodeURIComponent(id)}/alerts`);
}

export async function getGraph(id) {
  if (USE_MOCK) {
    await mockWait();
    const events = mock.events[id] || [];
    const processEvents = events.filter((event) => event.type === "process.create");
    const nodes = [...new Map(processEvents.map((event) => [
      String(event.pid),
      { data: { id: String(event.pid), label: event.process_name, kind: "process" } },
    ])).values()];
    const edges = processEvents
      .filter((event) => event.ppid && event.ppid !== 1)
      .map((event) => ({
        data: {
          id: `${event.ppid}-${event.pid}`,
          source: String(event.ppid),
          target: String(event.pid),
          label: "spawned",
          event_ids: [event.event_id],
        },
      }));
    return { nodes, edges };
  }
  return request(`/api/jobs/${encodeURIComponent(id)}/graph`);
}

export async function getReport(id) {
  if (USE_MOCK) {
    await mockWait();
    return mock.reports[id] || null;
  }
  return request(`/api/jobs/${encodeURIComponent(id)}/report`);
}

export async function uploadSample(file, durationSec = 120) {
  if (USE_MOCK) {
    await mockWait(800);
    if (!file?.name) throw new Error("No file selected");
    return {
      job_id: "j_004",
      sha256: "mock" + Math.random().toString(16).slice(2).padEnd(60, "0"),
      format: "ELF",
      arch: "x86_64",
      state: "QUEUED",
      duplicate_of: null,
    };
  }
  const form = new FormData();
  form.append("file", file);
  form.append("duration_sec", String(durationSec));
  return request("/api/jobs", { method: "POST", body: form });
}

export async function sendControl(id, action, params = {}) {
  if (USE_MOCK) {
    await mockWait();
    return { ok: true, action, ...params };
  }
  return request(`/api/jobs/${encodeURIComponent(id)}/control`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, ...params }),
  });
}

export async function labelJob(id, trueLabel, notes) {
  return request(`/api/jobs/${encodeURIComponent(id)}/label`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ true_label: trueLabel, notes }),
  });
}

export async function getPolicies() {
  if (USE_MOCK) {
    await mockWait();
    return mock.policies;
  }
  return request("/api/policies");
}

export async function getActivePolicy() {
  return request("/api/policies/active");
}

export async function createPolicy(body, activate = false) {
  return request("/api/policies", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ body, activate }),
  });
}

export async function activatePolicy(version) {
  if (USE_MOCK) throw new Error("Policy activation requires a backend connection.");
  return request(`/api/policies/${encodeURIComponent(version)}/activate`, { method: "POST" });
}

export async function calibratePolicy() {
  if (USE_MOCK) throw new Error("Policy calibration requires a backend connection.");
  return request("/api/policies/calibrate", { method: "POST" });
}

export async function getRules() {
  if (USE_MOCK) {
    await mockWait();
    return [];
  }
  return request("/api/rules");
}

export async function validateRule(sourceDsl) {
  if (USE_MOCK) {
    await mockWait();
    return { ok: false, error: "Rule validation requires a backend connection." };
  }
  return request("/api/rules/validate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source_dsl: sourceDsl }),
  });
}

export async function createRule(sourceDsl, activate = true) {
  if (USE_MOCK) throw new Error("Rule creation requires a backend connection.");
  return request("/api/rules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source_dsl: sourceDsl, activate }),
  });
}

export async function activateRule(name, version) {
  if (USE_MOCK) throw new Error("Rule activation requires a backend connection.");
  return request(`/api/rules/${encodeURIComponent(name)}/${encodeURIComponent(version)}/activate`, { method: "POST" });
}

export async function backtestRule(sourceDsl, maxJobs = 100) {
  if (USE_MOCK) throw new Error("Rule backtesting requires a backend connection.");
  return request("/api/rules/backtest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source_dsl: sourceDsl, max_jobs: maxJobs }),
  });
}

export async function getUploadLimits() {
  if (USE_MOCK) {
    await mockWait();
    return { max_duration_s: mock.safetyLimits.max_duration_s };
  }
  return request("/api/jobs/limits");
}

export async function getSafetyLimits() {
  if (USE_MOCK) {
    await mockWait();
    return mock.safetyLimits;
  }
  return request("/api/admin/safety-limits");
}

export async function updateSafetyLimits(body) {
  if (USE_MOCK) {
    await mockWait();
    return { ok: true, ...body };
  }
  return request("/api/admin/safety-limits", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function getAuditLog(limit = 100) {
  if (USE_MOCK) {
    await mockWait();
    return mock.auditLog;
  }
  return request(`/api/admin/audit?limit=${encodeURIComponent(limit)}`);
}

export async function verifyAuditLog() {
  if (USE_MOCK) {
    await mockWait();
    return { valid: true };
  }
  return request("/api/admin/audit/verify");
}
