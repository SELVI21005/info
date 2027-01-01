const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000";
const TOKEN_KEY = "threatlens_token";

async function parseResponse(response, fallbackMessage) {
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.detail || data.message || fallbackMessage);
  }

  return data;
}

function authHeaders() {
  const token = localStorage.getItem(TOKEN_KEY);

  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function signup(name, email, password, role) {
  const response = await fetch(`${API_BASE_URL}/api/auth/signup`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, email, password, role }),
  });

  return parseResponse(response, "Unable to create account");
}

export async function signin(email, password, role) {
  const response = await fetch(`${API_BASE_URL}/api/auth/signin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password, role }),
  });
  const data = await parseResponse(response, "Unable to sign in");

  localStorage.setItem(TOKEN_KEY, data.access_token);
  return data;
}

export async function forgotPassword(email) {
  const response = await fetch(`${API_BASE_URL}/api/auth/forgot-password`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });

  return parseResponse(response, "Unable to request a password reset");
}

export async function resetPassword(token, password) {
  const response = await fetch(`${API_BASE_URL}/api/auth/reset-password`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, password }),
  });

  return parseResponse(response, "Unable to reset your password");
}

export async function getCurrentUser() {
  const token = localStorage.getItem(TOKEN_KEY);

  if (!token) {
    throw new Error("No active session");
  }

  const response = await fetch(`${API_BASE_URL}/api/auth/me`, {
    headers: authHeaders(),
  });

  try {
    return await parseResponse(response, "Your session has expired");
  } catch (error) {
    if (response.status === 401) {
      logout();
    }
    throw error;
  }
}

export function logout() {
  localStorage.removeItem(TOKEN_KEY);
}

export async function getDashboard() {
  const response = await fetch(`${API_BASE_URL}/api/dashboard`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load dashboard");
}

export async function getDetections() {
  const response = await fetch(`${API_BASE_URL}/api/detections`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load detections");
}

export async function getAlerts() {
  const response = await fetch(`${API_BASE_URL}/api/alerts`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load alerts");
}

export async function getNotifications() {
  const response = await fetch(`${API_BASE_URL}/api/notifications`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load notifications");
}

export async function getUnreadNotificationCount() {
  const response = await fetch(`${API_BASE_URL}/api/notifications/unread-count`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load unread notification count");
}

export async function markNotificationRead(notificationId) {
  const response = await fetch(`${API_BASE_URL}/api/notifications/${notificationId}/read`, {
    method: "PATCH",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
  });

  return parseResponse(response, "Failed to update notification");
}

export async function getReports() {
  const response = await fetch(`${API_BASE_URL}/api/reports`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load reports");
}

export async function getReport(reportId) {
  const response = await fetch(`${API_BASE_URL}/api/reports/${reportId}`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load report");
}

export async function downloadReport(reportId, format) {
  const response = await fetch(
    `${API_BASE_URL}/api/reports/${reportId}/${format}`,
    { headers: authHeaders() }
  );

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.detail || `Failed to download ${format} report`);
  }

  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  const extension = {
    excel: "xlsx",
    stix: "stix.json",
    json: "json",
    pdf: "pdf",
  }[format];
  link.download = `ThreatLens_Report_${reportId}.${extension || format}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(objectUrl);
}

export async function getUsers() {
  const response = await fetch(`${API_BASE_URL}/api/users`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load users");
}

export async function updateUserRole(userId, role) {
  const response = await fetch(`${API_BASE_URL}/api/users/${userId}/role`, {
    method: "PATCH",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify({ role }),
  });

  return parseResponse(response, "Failed to update user role");
}

export async function getPlatformSettings() {
  const response = await fetch(`${API_BASE_URL}/api/admin/platform-settings`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load platform settings");
}

export async function updateSecurityPolicies(policies) {
  const response = await fetch(`${API_BASE_URL}/api/admin/security-policies`, {
    method: "PUT",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(policies),
  });

  return parseResponse(response, "Failed to update security policies");
}

export async function getIntegrations() {
  const response = await fetch(`${API_BASE_URL}/api/admin/integrations`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load integrations");
}

export async function createIntegration(integration) {
  const response = await fetch(`${API_BASE_URL}/api/admin/integrations`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(integration),
  });

  return parseResponse(response, "Failed to create integration");
}

export async function updateIntegration(integrationId, updates) {
  const response = await fetch(
    `${API_BASE_URL}/api/admin/integrations/${integrationId}`,
    {
      method: "PATCH",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify(updates),
    }
  );

  return parseResponse(response, "Failed to update integration");
}

export async function deleteIntegration(integrationId) {
  const response = await fetch(
    `${API_BASE_URL}/api/admin/integrations/${integrationId}`,
    { method: "DELETE", headers: authHeaders() }
  );

  return parseResponse(response, "Failed to delete integration");
}

export async function testIntegration(integrationId) {
  const response = await fetch(
    `${API_BASE_URL}/api/admin/integrations/${integrationId}/test`,
    { method: "POST", headers: authHeaders() }
  );

  return parseResponse(response, "Integration test failed");
}

export async function getAuditLog() {
  const response = await fetch(`${API_BASE_URL}/api/admin/audit-log`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load audit log");
}

export async function getIncidents() {
  const response = await fetch(`${API_BASE_URL}/api/incidents`, {
    headers: authHeaders(),
  });

  return parseResponse(response, "Failed to load incidents");
}

export async function updateIncident(incidentId, updates) {
  const response = await fetch(`${API_BASE_URL}/api/incidents/${incidentId}`, {
    method: "PATCH",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: JSON.stringify(updates),
  });

  return parseResponse(response, "Failed to update incident");
}

export async function analyzeFile(file) {
  const formData = new FormData();

  formData.append("file", file);

  const response = await fetch(`${API_BASE_URL}/api/analyze`, {
    method: "POST",
    headers: authHeaders(),
    body: formData,
  });

  return parseResponse(response, "File analysis failed");
}