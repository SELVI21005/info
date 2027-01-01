import { useEffect, useState } from "react";
import {
  History as HistoryIcon,
  PlugZap,
  RefreshCw,
  Save,
  Settings,
  ShieldCheck,
  Trash2,
  Users,
} from "lucide-react";

import {
  createIntegration,
  deleteIntegration,
  getAuditLog,
  getIntegrations,
  getPlatformSettings,
  getUsers,
  testIntegration,
  updateIntegration,
  updateSecurityPolicies,
  updateUserRole,
} from "../services/api";

const ROLE_OPTIONS = [
  { value: "security_analyst", label: "Security Analyst" },
  { value: "soc_member", label: "SOC Team Member" },
  { value: "researcher", label: "Researcher" },
  { value: "administrator", label: "Administrator" },
];

const DEFAULT_POLICIES = {
  max_upload_size_mb: 100,
  allowed_file_extensions: [],
  alert_risk_threshold: 70,
  notifications_enabled: true,
  analysis_mode: "static_ml_behavioral",
};

function Admin() {
  const [users, setUsers] = useState([]);
  const [settings, setSettings] = useState({});
  const [policies, setPolicies] = useState(DEFAULT_POLICIES);
  const [allowedExtensions, setAllowedExtensions] = useState("");
  const [integrations, setIntegrations] = useState([]);
  const [integrationForm, setIntegrationForm] = useState({
    name: "",
    endpoint: "",
    integration_type: "REST API",
    credential: "",
  });
  const [integrationDrafts, setIntegrationDrafts] = useState({});
  const [auditLogs, setAuditLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [savingRoleId, setSavingRoleId] = useState("");
  const [savingPolicies, setSavingPolicies] = useState(false);
  const [savingIntegration, setSavingIntegration] = useState(false);
  const [integrationBusy, setIntegrationBusy] = useState("");
  const [integrationResults, setIntegrationResults] = useState({});

  useEffect(() => {
    loadData();
  }, []);

  async function loadData() {
    try {
      setLoading(true);
      setError("");
      const [
        usersResponse,
        settingsResponse,
        auditLogResponse,
        integrationsResponse,
      ] = await Promise.all([
        getUsers(),
        getPlatformSettings(),
        getAuditLog(),
        getIntegrations(),
      ]);
      const currentPolicies = {
        ...DEFAULT_POLICIES,
        ...(settingsResponse.security_policies || {}),
      };
      setUsers(usersResponse.users || []);
      setSettings(settingsResponse.settings || {});
      setPolicies(currentPolicies);
      setAllowedExtensions(
        (currentPolicies.allowed_file_extensions || []).join(", ")
      );
      setAuditLogs(auditLogResponse.audit_logs || []);
      setIntegrations(integrationsResponse.integrations || []);
    } catch (requestError) {
      setError(requestError.message || "Unable to load administration data.");
    } finally {
      setLoading(false);
    }
  }

  async function handleRoleChange(userId, nextRole) {
    try {
      setSavingRoleId(userId);
      const response = await updateUserRole(userId, nextRole);
      setUsers((currentUsers) =>
        currentUsers.map((user) =>
          user.id === userId ? response.user : user
        )
      );
      setMessage("User role updated.");
    } catch (requestError) {
      setError(requestError.message || "Unable to update user role.");
    } finally {
      setSavingRoleId("");
    }
  }

  async function handleSavePolicies(event) {
    event.preventDefault();
    try {
      setSavingPolicies(true);
      setError("");
      setMessage("");
      const response = await updateSecurityPolicies({
        ...policies,
        max_upload_size_mb: Number(policies.max_upload_size_mb),
        alert_risk_threshold: Number(policies.alert_risk_threshold),
        allowed_file_extensions: allowedExtensions
          .split(",")
          .map((extension) => extension.trim())
          .filter(Boolean),
      });
      setPolicies(response.security_policies);
      setAllowedExtensions(
        (response.security_policies.allowed_file_extensions || []).join(", ")
      );
      setMessage("Security policies saved and are now enforced.");
    } catch (requestError) {
      setError(requestError.message || "Unable to save security policies.");
    } finally {
      setSavingPolicies(false);
    }
  }

  async function handleCreateIntegration(event) {
    event.preventDefault();
    try {
      setSavingIntegration(true);
      setError("");
      const response = await createIntegration(integrationForm);
      setIntegrations((current) => [response.integration, ...current]);
      setIntegrationForm({
        name: "",
        endpoint: "",
        integration_type: "REST API",
        credential: "",
      });
      setMessage("Integration saved. Its credential is encrypted in storage.");
    } catch (requestError) {
      setError(requestError.message || "Unable to create integration.");
    } finally {
      setSavingIntegration(false);
    }
  }

  async function handleTestIntegration(integrationId) {
    try {
      setIntegrationBusy(integrationId);
      setError("");
      const response = await testIntegration(integrationId);
      setIntegrationResults((current) => ({
        ...current,
        [integrationId]: response.result,
      }));
      setIntegrations((current) =>
        current.map((integration) =>
          integration.id === integrationId
            ? { ...integration, last_test: response.result }
            : integration
        )
      );
    } catch (requestError) {
      setError(requestError.message || "Unable to test integration.");
    } finally {
      setIntegrationBusy("");
    }
  }

  async function handleToggleIntegration(integration) {
    try {
      setIntegrationBusy(integration.id);
      const response = await updateIntegration(integration.id, {
        enabled: !integration.enabled,
      });
      setIntegrations((current) =>
        current.map((item) =>
          item.id === integration.id ? response.integration : item
        )
      );
    } catch (requestError) {
      setError(requestError.message || "Unable to update integration.");
    } finally {
      setIntegrationBusy("");
    }
  }

  async function handleSaveIntegration(integration) {
    const draft = integrationDrafts[integration.id] || {};
    const updates = {
      name: draft.name ?? integration.name,
      endpoint: draft.endpoint ?? integration.endpoint,
    };
    if (draft.credential) updates.credential = draft.credential;
    try {
      setIntegrationBusy(integration.id);
      const response = await updateIntegration(integration.id, updates);
      setIntegrations((current) =>
        current.map((item) =>
          item.id === integration.id ? response.integration : item
        )
      );
      setIntegrationDrafts((current) => ({
        ...current,
        [integration.id]: {
          name: response.integration.name,
          endpoint: response.integration.endpoint,
          credential: "",
        },
      }));
      setMessage("Integration settings saved.");
    } catch (requestError) {
      setError(requestError.message || "Unable to save integration.");
    } finally {
      setIntegrationBusy("");
    }
  }

  async function handleDeleteIntegration(integrationId) {
    try {
      setIntegrationBusy(integrationId);
      await deleteIntegration(integrationId);
      setIntegrations((current) =>
        current.filter((item) => item.id !== integrationId)
      );
      setMessage("Integration and stored credential deleted.");
    } catch (requestError) {
      setError(requestError.message || "Unable to delete integration.");
    } finally {
      setIntegrationBusy("");
    }
  }

  return (
    <div className="admin-page">
      <div className="page-header">
        <div>
          <h1>Administration</h1>
          <p>Manage users, security policies, integrations, and investigations.</p>
        </div>
        <button className="refresh-button" onClick={loadData} disabled={loading}>
          <RefreshCw size={16} /> Refresh
        </button>
      </div>

      {error && <div className="error-banner">{error}</div>}
      {message && <div className="success-banner">{message}</div>}

      {loading ? (
        <div className="loading">Loading administration workspace...</div>
      ) : (
        <>
          <div className="stats-grid admin-grid">
            <div className="stat-card"><div className="stat-icon"><Users size={22} /></div><div><p>Total Users</p><h2>{users.length}</h2></div></div>
            <div className="stat-card"><div className="stat-icon"><ShieldCheck size={22} /></div><div><p>Admins</p><h2>{users.filter((user) => user.role === "administrator").length}</h2></div></div>
            <div className="stat-card"><div className="stat-icon"><Settings size={22} /></div><div><p>Security Mode</p><h2>{settings.security_mode || "Monitoring"}</h2></div></div>
            <div className="stat-card"><div className="stat-icon"><HistoryIcon size={22} /></div><div><p>Audit Events</p><h2>{auditLogs.length}</h2></div></div>
          </div>

          <div className="admin-card">
            <div className="section-header"><div><h2>User Access</h2><p>Review registered roles and update access.</p></div></div>
            <div className="table-container">
              <table className="detection-table">
                <thead><tr><th>User ID</th><th>Name</th><th>Email</th><th>Role</th><th>Permissions</th><th>Action</th></tr></thead>
                <tbody>{users.map((user) => (
                  <tr key={user.id || user.email}>
                    <td>{user.id}</td><td>{user.name}</td><td>{user.email}</td><td>{user.role_label || user.role}</td>
                    <td><div className="permission-list">{(user.permissions || []).slice(0, 3).map((permission) => <span key={`${user.id}-${permission}`} className="permission-pill">{permission}</span>)}</div></td>
                    <td><select value={user.role || "security_analyst"} onChange={(event) => handleRoleChange(user.id, event.target.value)} disabled={savingRoleId === user.id} className="role-select">{ROLE_OPTIONS.map((role) => <option key={role.value} value={role.value}>{role.label}</option>)}</select></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </div>

          <div className="admin-card">
            <div className="section-header"><div><h2>Security Policies</h2><p>Saved values are enforced by the analysis and alert APIs.</p></div></div>
            <form className="settings-grid" onSubmit={handleSavePolicies}>
              <label className="settings-item">Maximum upload size (MB)<input type="number" min="1" max="10240" value={policies.max_upload_size_mb} onChange={(event) => setPolicies({ ...policies, max_upload_size_mb: event.target.value })} required /></label>
              <label className="settings-item">Allowed extensions<input type="text" placeholder="Blank allows all; e.g. .exe, .dll, .pdf" value={allowedExtensions} onChange={(event) => setAllowedExtensions(event.target.value)} /></label>
              <label className="settings-item">Alert risk threshold (0-100)<input type="number" min="0" max="100" value={policies.alert_risk_threshold} onChange={(event) => setPolicies({ ...policies, alert_risk_threshold: event.target.value })} required /></label>
              <label className="settings-item">Analysis mode<select value={policies.analysis_mode} onChange={(event) => setPolicies({ ...policies, analysis_mode: event.target.value })}><option value="static_only">Static only</option><option value="static_and_ml">Static + ML</option><option value="static_ml_behavioral">Static + ML + behavioral</option></select></label>
              <label className="settings-item"><span>Enable threat notifications</span><input type="checkbox" checked={Boolean(policies.notifications_enabled)} onChange={(event) => setPolicies({ ...policies, notifications_enabled: event.target.checked })} /></label>
              <div className="settings-item"><span>Extensions</span><strong>Comma-separated; blank allows all file types</strong></div>
              <button className="refresh-button" type="submit" disabled={savingPolicies}><Save size={16} />{savingPolicies ? "Saving..." : "Save Policies"}</button>
            </form>
          </div>

          <div className="admin-card">
            <div className="section-header"><div><h2>API Integrations</h2><p>Configure HTTPS endpoints, store encrypted credentials, and test reachability.</p></div></div>
            <form className="integration-form" onSubmit={handleCreateIntegration}>
              <label>Name<input value={integrationForm.name} onChange={(event) => setIntegrationForm({ ...integrationForm, name: event.target.value })} required maxLength={120} /></label>
              <label>HTTPS endpoint<input type="url" value={integrationForm.endpoint} onChange={(event) => setIntegrationForm({ ...integrationForm, endpoint: event.target.value })} placeholder="https://api.example.com/health" required /></label>
              <label>Type<input value={integrationForm.integration_type} onChange={(event) => setIntegrationForm({ ...integrationForm, integration_type: event.target.value })} /></label>
              <label>Bearer API credential (optional)<input type="password" autoComplete="new-password" value={integrationForm.credential} onChange={(event) => setIntegrationForm({ ...integrationForm, credential: event.target.value })} /></label>
              <button className="refresh-button" type="submit" disabled={savingIntegration}><PlugZap size={16} />{savingIntegration ? "Saving..." : "Add Integration"}</button>
            </form>
            <div className="integration-list">{integrations.length === 0 ? <p>No integrations configured.</p> : integrations.map((integration) => {
              const testResult = integrationResults[integration.id] || integration.last_test;
              return <div className="integration-item" key={integration.id}>
                <div className="integration-details">
                  <strong>{integrationDrafts[integration.id]?.name ?? integration.name}</strong>
                  <label>Integration name<input value={integrationDrafts[integration.id]?.name ?? integration.name} onChange={(event) => setIntegrationDrafts((current) => ({ ...current, [integration.id]: { ...current[integration.id], name: event.target.value } }))} maxLength={120} /></label>
                  <label>HTTPS endpoint<input value={integrationDrafts[integration.id]?.endpoint ?? integration.endpoint} onChange={(event) => setIntegrationDrafts((current) => ({ ...current, [integration.id]: { ...current[integration.id], endpoint: event.target.value } }))} /></label>
                  <label>Replace credential (leave blank to keep current)<input type="password" autoComplete="new-password" value={integrationDrafts[integration.id]?.credential || ""} onChange={(event) => setIntegrationDrafts((current) => ({ ...current, [integration.id]: { ...current[integration.id], credential: event.target.value } }))} /></label>
                  <small>{integration.integration_type} · {integration.has_credential ? "Credential stored encrypted" : "No credential configured"} · {integration.enabled ? "Enabled" : "Disabled"}</small>
                  {testResult && <small>Last test: {testResult.message} {testResult.status_code ? `(HTTP ${testResult.status_code})` : ""}</small>}
                </div>
                <div className="integration-actions">
                  <button className="refresh-button" onClick={() => handleSaveIntegration(integration)} disabled={integrationBusy === integration.id}>Save integration</button>
                  <button className="refresh-button" onClick={() => handleTestIntegration(integration.id)} disabled={integrationBusy === integration.id}>{integrationBusy === integration.id ? "Testing..." : "Test connection"}</button>
                  <button className="refresh-button" onClick={() => handleToggleIntegration(integration)} disabled={integrationBusy === integration.id}>{integration.enabled ? "Disable" : "Enable"}</button>
                  <button className="refresh-button" onClick={() => handleDeleteIntegration(integration.id)} disabled={integrationBusy === integration.id}><Trash2 size={15} /> Delete</button>
                </div>
              </div>;
            })}</div>
          </div>

          <div className="admin-card">
            <div className="section-header"><div><h2>Platform Settings</h2><p>Current configured platform values.</p></div></div>
            <div className="settings-grid">{Object.entries(settings).map(([key, value]) => <div key={key} className="settings-item"><span>{key}</span><strong>{String(value)}</strong></div>)}</div>
          </div>

          <div className="admin-card">
            <div className="section-header"><div><h2>Audit Log</h2><p>Recent security-relevant user and system actions.</p></div></div>
            <div className="audit-list">{auditLogs.slice(0, 10).map((entry) => <div key={entry.id || entry.timestamp} className="audit-item"><div className="audit-time">{new Date(entry.timestamp).toLocaleString()}</div><div className="audit-body"><strong>{entry.action}</strong><span>{entry.user_email || "System"}</span><small>{JSON.stringify(entry.details || {})}</small></div></div>)}</div>
          </div>
        </>
      )}
    </div>
  );
}

export default Admin;
