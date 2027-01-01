import { useEffect, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  FileSearch,
  AlertTriangle,
  Activity,
} from "lucide-react";

import { getDashboard } from "../services/api";
import { getDashboardTitle } from "../roleRouting";

const EMPTY_DASHBOARD = {
  total_files: 0,
  malware: 0,
  suspicious: 0,
  benign: 0,
  high_risk: 0,
  medium_risk: 0,
  low_risk: 0,
  total_alerts: 0,
  threat_prediction_counts: {
    Benign: 0,
    Suspicious: 0,
    Malicious: 0,
  },
  malware_family_counts: {},
  risk_distribution: {
    High: 0,
    Medium: 0,
    Low: 0,
  },
  behavioral_risk_distribution: {
    High: 0,
    Medium: 0,
    Low: 0,
    Unknown: 0,
  },
  average_threat_score: 0,
  average_behavioral_score: 0,
  recent_detections: [],
};

function normalizeDashboard(payload) {
  const dashboard =
    payload && typeof payload === "object" && payload.dashboard
      ? payload.dashboard
      : {};

  return {
    ...EMPTY_DASHBOARD,
    ...(typeof dashboard === "object" ? dashboard : {}),
  };
}

function Dashboard({ user }) {
  const [dashboard, setDashboard] = useState(EMPTY_DASHBOARD);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    loadDashboard();
  }, []);

  async function loadDashboard() {
    try {
      setLoading(true);
      setError("");

      const data = await getDashboard();
      setDashboard(normalizeDashboard(data));
    } catch (err) {
      setDashboard(EMPTY_DASHBOARD);
      setError(
        "Backend is not connected. Start the FastAPI server to load live data."
      );
    } finally {
      setLoading(false);
    }
  }

  const stats = dashboard ?? EMPTY_DASHBOARD;
  const dashboardTitle = getDashboardTitle(user?.role) || "Threat Dashboard";
  const trend = Array.isArray(stats.recent_detection_trend)
    ? stats.recent_detection_trend
    : [];
  const trendMaximum = Math.max(1, ...trend.map((item) => item.count ?? 0));

  const cards = [
    {
      title: "Files Analyzed",
      value: stats.total_files ?? 0,
      icon: FileSearch,
    },
    {
      title: "Malware Detected",
      value: stats.malware ?? 0,
      icon: ShieldAlert,
    },
    {
      title: "Suspicious",
      value: stats.suspicious ?? 0,
      icon: AlertTriangle,
    },
    {
      title: "Likely Benign",
      value: stats.benign ?? 0,
      icon: ShieldCheck,
    },
    {
      title: "High Risk",
      value: stats.high_risk ?? 0,
      icon: Activity,
    },
    {
      title: "Active Alerts",
      value: stats.total_alerts ?? 0,
      icon: ShieldAlert,
    },
  ];

  return (
    <div className="dashboard-page">
      <div className="page-header">
        <div>
          <h1>{dashboardTitle}</h1>
          <p>
            Monitor malware detection activity and security events for your role.
          </p>
        </div>

        <button onClick={loadDashboard} className="refresh-button">
          Refresh
        </button>
      </div>

      {error && (
        <div className="error-banner">
          <span>{error}</span>
          <button onClick={loadDashboard} className="refresh-button">
            Retry
          </button>
        </div>
      )}

      {loading && (
        <div className="loading">
          Loading...
        </div>
      )}

      <section className="dashboard-profile">
        <div className="section-header">
          <div>
            <h2>Signed-in profile</h2>
            <p>Your authenticated account and assigned access role.</p>
          </div>
        </div>
        <div className="dashboard-profile-grid">
          <div><span>Name</span><strong>{user?.name || "Unavailable"}</strong></div>
          <div><span>Email</span><strong>{user?.email || "Unavailable"}</strong></div>
          <div><span>User ID</span><strong>{user?.id || "Unavailable"}</strong></div>
          <div><span>Role</span><strong>{user?.role_label || user?.role || "Invalid role"}</strong></div>
        </div>
      </section>

      <div className="stats-grid">
        {cards.map((card) => {
          const Icon = card.icon;

          return (
            <div className="stat-card" key={card.title}>
              <div className="stat-icon">
                <Icon size={22} />
              </div>

              <div>
                <p>{card.title}</p>
                <h2>{card.value ?? 0}</h2>
              </div>
            </div>
          );
        })}
      </div>

      <div className="dashboard-section">
        <div className="section-header">
          <div>
            <h2>Threat Monitoring</h2>
            <p>
              Real-time statistics from analyzed files.
            </p>
          </div>
        </div>

        <div className="monitoring-card">
          <div>
            <span>Total detections</span>
            <strong>{stats.total_files ?? 0}</strong>
          </div>

          <div>
            <span>High-risk detections</span>
            <strong>{stats.high_risk ?? 0}</strong>
          </div>

          <div>
            <span>Alerts generated</span>
            <strong>{stats.total_alerts ?? 0}</strong>
          </div>
        </div>
      </div>

      <div className="dashboard-section">
        <div className="section-header">
          <div>
            <h2>Threat Analytics</h2>
            <p>
              Combined threat and behavioral indicators from recent analysis.
            </p>
          </div>
        </div>

        <div className="dashboard-section">
          <div className="section-header">
            <div>
              <h2>Identified Malware Families</h2>
              <p>Only explicit family-signature matches are attributed; other samples remain unclassified.</p>
            </div>
          </div>
          <div className="monitoring-card analytics-grid">
            {Object.entries(stats.malware_family_counts || {}).length === 0 ? (
              <div><span>Family attribution</span><strong>None identified</strong></div>
            ) : Object.entries(stats.malware_family_counts)
              .sort((left, right) => right[1] - left[1])
              .map(([family, count]) => (
                <div key={family}><span>{family}</span><strong>{count}</strong></div>
              ))}
          </div>
        </div>

        <div className="monitoring-card analytics-grid">
          <div>
            <span>Malicious predictions</span>
            <strong>{stats.threat_prediction_counts?.Malicious ?? 0}</strong>
          </div>
          <div>
            <span>Suspicious predictions</span>
            <strong>{stats.threat_prediction_counts?.Suspicious ?? 0}</strong>
          </div>
          <div>
            <span>Benign predictions</span>
            <strong>{stats.threat_prediction_counts?.Benign ?? 0}</strong>
          </div>
          <div>
            <span>Average threat score</span>
            <strong>{stats.average_threat_score ?? 0}</strong>
          </div>
          <div>
            <span>Average behavioral score</span>
            <strong>{stats.average_behavioral_score ?? 0}</strong>
          </div>
          <div>
            <span>Behavioral high risk</span>
            <strong>{stats.behavioral_risk_distribution?.High ?? 0}</strong>
          </div>
          <div>
            <span>High risk</span>
            <strong>{stats.risk_distribution?.High ?? 0}</strong>
          </div>
          <div>
            <span>Medium risk</span>
            <strong>{stats.risk_distribution?.Medium ?? 0}</strong>
          </div>
          <div>
            <span>Low risk</span>
            <strong>{stats.risk_distribution?.Low ?? 0}</strong>
          </div>
          <div>
            <span>Behavioral medium risk</span>
            <strong>{stats.behavioral_risk_distribution?.Medium ?? 0}</strong>
          </div>
          <div>
            <span>Behavioral low risk</span>
            <strong>{stats.behavioral_risk_distribution?.Low ?? 0}</strong>
          </div>
          <div>
            <span>Behavioral unavailable</span>
            <strong>{stats.behavioral_risk_distribution?.Unknown ?? 0}</strong>
          </div>
        </div>

        <div className="analytics-trend">
          <h3>Recent detection trend</h3>
          {trend.length ? (
            trend.map((item) => (
              <div className="analytics-trend-row" key={item.date}>
                <span>
                  {new Date(`${item.date}T00:00:00`).toLocaleDateString(
                    undefined,
                    { month: "short", day: "numeric" }
                  )}
                </span>
                <div
                  className="analytics-trend-track"
                  role="img"
                  aria-label={`${item.count} detections on ${item.date}`}
                >
                  <span
                    style={{ width: `${(item.count / trendMaximum) * 100}%` }}
                  />
                </div>
                <strong>{item.count}</strong>
              </div>
            ))
          ) : (
            <p className="analytics-empty">No timestamped detections yet.</p>
          )}
        </div>

        <div className="analytics-recent">
          <h3>Recent detections</h3>
          {stats.recent_detections?.length ? (
            stats.recent_detections.slice(0, 5).map((detection) => (
              <div className="analytics-row" key={detection.id}>
                <span>{detection.filename || "Unknown file"}</span>
                <strong>
                  {detection.threat_prediction} - {detection.threat_score ?? 0}
                </strong>
              </div>
            ))
          ) : (
            <p className="analytics-empty">No detections recorded yet.</p>
          )}
        </div>
      </div>
    </div>
  );
}

export default Dashboard;