import * as mock from "../mock/data.js";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK !== "false";
export const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

const wait = (ms = 300) => new Promise((r) => setTimeout(r, ms));

function token() {
  try {
    const raw = localStorage.getItem("chimera_user");
    return raw ? JSON.parse(raw).token : null;
  } catch {
    return null;
  }
}

async function request(path, options = {}) {
  const res = await fetch(API_URL + path, {
    ...options,
    headers: { Authorization: `Bearer ${token()}`, ...(options.headers || {}) },
  });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export async function login(username, password) {
  if (USE_MOCK) {
    await wait();
    const user = mock.users.find((u) => u.username === username && u.password === password);
    if (!user) throw new Error("Wrong username or password");
    return { username: user.username, role: user.role, token: "mock-token-" + user.role };
  }
  return request("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
}

export async function getJobs() {
  if (USE_MOCK) {
    await wait();
    return mock.jobs;
  }
  return request("/jobs");
}

export async function getJob(id) {
  if (USE_MOCK) {
    await wait();
    const job = mock.jobs.find((j) => j.id === id);
    if (!job) throw new Error("Job not found");
    return job;
  }
  return request(`/jobs/${id}`);
}

export async function getStatic(id) {
  if (USE_MOCK) {
    await wait();
    return mock.staticResults[id] || mock.staticResults.j_001;
  }
  return request(`/jobs/${id}/static`);
}

export async function getEvents(id) {
  if (USE_MOCK) {
    await wait();
    return mock.events[id] || [];
  }
  return request(`/jobs/${id}/events`);
}

export async function getEvidence(id) {
  if (USE_MOCK) {
    await wait();
    return mock.evidence[id] || [];
  }
  return request(`/jobs/${id}/evidence`);
}

export async function getAlerts(id) {
  if (USE_MOCK) {
    await wait();
    return mock.alerts[id] || [];
  }
  return request(`/jobs/${id}/alerts`);
}

export async function getReport(id) {
  if (USE_MOCK) {
    await wait();
    return mock.reports[id] || null;
  }
  return request(`/jobs/${id}/report`);
}

export async function uploadSample(file, options) {
  if (USE_MOCK) {
    await wait(800);
    if (!file.name) throw new Error("No file selected");
    return {
      job_id: "j_004",
      sha256: "mock" + Math.random().toString(16).slice(2).padEnd(60, "0"),
      format: "ELF",
      arch: "x86_64",
      state: "QUEUED",
      duplicate_of: null,
      options,
    };
  }
  const form = new FormData();
  form.append("file", file);
  Object.entries(options).forEach(([k, v]) => form.append(k, v));
  return request("/jobs", { method: "POST", body: form });
}

export async function sendJobAction(id, action, params = {}) {
  if (USE_MOCK) {
    await wait();
    return { ok: true, action, params };
  }
  return request(`/jobs/${id}/actions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, ...params }),
  });
}

export async function getPolicies() {
  if (USE_MOCK) {
    await wait();
    return mock.policies;
  }
  return request("/policies");
}

export async function getSafetyLimits() {
  if (USE_MOCK) {
    await wait();
    return mock.safetyLimits;
  }
  return request("/admin/safety-limits");
}

export async function getAuditLog() {
  if (USE_MOCK) {
    await wait();
    return mock.auditLog;
  }
  return request("/admin/audit");
}
