import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bell,
  Check,
  Clock,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";

import {
  getAlerts,
  getNotifications,
  markNotificationRead,
} from "../services/api";

function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [loading, setLoading] = useState(true);
  const [notificationLoading, setNotificationLoading] = useState(true);
  const [busyNotification, setBusyNotification] = useState("");
  const [error, setError] = useState("");
  const [notificationError, setNotificationError] = useState("");

  useEffect(() => {
    loadAlerts();
  }, []);

  async function loadAlerts() {
    setLoading(true);
    setNotificationLoading(true);
    setError("");
    setNotificationError("");

    const [alertsResult, notificationsResult] = await Promise.allSettled([
      getAlerts(),
      getNotifications(),
    ]);

    if (alertsResult.status === "fulfilled") {
      setAlerts(alertsResult.value.alerts || []);
    } else {
      setAlerts([]);
      setError(alertsResult.reason.message || "Unable to load security alerts.");
    }

    if (notificationsResult.status === "fulfilled") {
      setNotifications(notificationsResult.value.notifications || []);
    } else {
      setNotifications([]);
      setNotificationError(
        notificationsResult.reason.message || "Unable to load notifications."
      );
    }

    setLoading(false);
    setNotificationLoading(false);
  }

  async function handleMarkNotificationRead(notificationId) {
    try {
      setBusyNotification(notificationId);
      setNotificationError("");
      const result = await markNotificationRead(notificationId);
      setNotifications((current) =>
        current.map((notification) =>
          notification.id === notificationId
            ? result.notification
            : notification
        )
      );
    } catch (requestError) {
      setNotificationError(
        requestError.message || "Unable to update notification status."
      );
    } finally {
      setBusyNotification("");
    }
  }

  const unreadCount = notifications.filter(
    (notification) => !notification.read
  ).length;
  const highRiskCount = alerts.filter(
    (alert) => alert.risk_level?.toLowerCase() === "high"
  ).length;

  return (
    <div className="alerts-page">
      <div className="page-header">
        <div>
          <h1>Security Alerts</h1>
          <p>Monitor high-risk files detected by ThreatLens AI.</p>
        </div>
        <button
          className="refresh-button"
          onClick={loadAlerts}
          disabled={loading || notificationLoading}
        >
          <RefreshCw size={17} />
          Refresh
        </button>
      </div>

      <div className="alerts-summary">
        <div className="stat-card">
          <div className="stat-icon">
            <ShieldAlert size={22} />
          </div>
          <div>
            <p>Total Alerts</p>
            <h2>{loading || error ? "—" : alerts.length}</h2>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-icon">
            <Bell size={22} />
          </div>
          <div>
            <p>Unread Notifications</p>
            <h2>
              {notificationLoading || notificationError ? "—" : unreadCount}
            </h2>
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-icon">
            <AlertTriangle size={22} />
          </div>
          <div>
            <p>High Risk</p>
            <h2>{loading || error ? "—" : highRiskCount}</h2>
          </div>
        </div>
      </div>

      <section className="alerts-card">
        <div className="section-header">
          <div>
            <h2>Threat Alerts</h2>
            <p>Alerts generated when a detection reaches the configured risk threshold.</p>
          </div>
        </div>

        {error && <div className="error-banner">{error}</div>}
        {loading ? (
          <div className="loading">Loading security alerts...</div>
        ) : error ? null : alerts.length === 0 ? (
          <div className="empty-state">
            <ShieldAlert size={40} />
            <h3>No alerts available</h3>
            <p>High-risk detections will appear here when generated.</p>
          </div>
        ) : (
          <div className="alerts-list">
            {alerts.map((alert) => (
              <article className="alert-item" key={alert.id}>
                <div className="alert-icon">
                  <ShieldAlert size={22} />
                </div>
                <div className="alert-content">
                  <div className="alert-title-row">
                    <h3>{alert.message || "Security alert"}</h3>
                    <span className="risk-badge">
                      {alert.risk_level || "Unknown"}
                    </span>
                  </div>
                  <p>
                    File: <strong>{alert.filename || "Unknown"}</strong>
                  </p>
                  <div className="alert-meta">
                    <span>
                      Risk Score: <strong>{alert.risk_score ?? "N/A"}/100</strong>
                    </span>
                    <span>
                      <Clock size={15} />
                      {alert.timestamp
                        ? new Date(alert.timestamp).toLocaleString()
                        : "N/A"}
                    </span>
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="alerts-card" style={{ marginTop: 20 }}>
        <div className="section-header">
          <div>
            <h2>Notifications</h2>
            <p>Notifications associated with high-risk detections.</p>
          </div>
        </div>

        {notificationError && (
          <div className="error-banner">{notificationError}</div>
        )}
        {notificationLoading ? (
          <div className="loading">Loading notifications...</div>
        ) : notificationError ? null : notifications.length === 0 ? (
          <div className="empty-state">
            <Bell size={40} />
            <h3>No notifications available</h3>
            <p>Notifications will appear here when generated.</p>
          </div>
        ) : (
          <div className="alerts-list">
            {notifications.map((notification) => (
              <article
                className="alert-item"
                key={notification.id}
                style={{ opacity: notification.read ? 0.75 : 1 }}
              >
                <div className="alert-icon">
                  <Bell size={22} />
                </div>
                <div className="alert-content">
                  <div className="alert-title-row">
                    <h3>{notification.title || "Threat notification"}</h3>
                    <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      <span className="risk-badge">
                        {notification.severity || "High"}
                      </span>
                      {!notification.read && (
                        <button
                          className="refresh-button"
                          onClick={() =>
                            handleMarkNotificationRead(notification.id)
                          }
                          disabled={busyNotification === notification.id}
                        >
                          <Check size={15} />
                          {busyNotification === notification.id
                            ? "Updating..."
                            : "Mark read"}
                        </button>
                      )}
                    </div>
                  </div>
                  <p>{notification.message}</p>
                  <div className="alert-meta">
                    <span>
                      File:{" "}
                      <strong>
                        {notification.related_file ||
                          notification.filename ||
                          "Unknown"}
                      </strong>
                    </span>
                    <span>
                      Detection:{" "}
                      <strong>
                        {notification.detection_id ||
                          notification.related_detection_id ||
                          "N/A"}
                      </strong>
                    </span>
                    <span>
                      <Clock size={15} />
                      {notification.timestamp
                        ? new Date(notification.timestamp).toLocaleString()
                        : "N/A"}
                    </span>
                    <span>
                      Status: <strong>{notification.read ? "Read" : "Unread"}</strong>
                    </span>
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

export default Alerts;
