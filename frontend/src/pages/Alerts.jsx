import { useEffect, useState } from "react";
import {
  ShieldAlert,
  RefreshCw,
  AlertTriangle,
  Clock,
  Bell,
  Check,
} from "lucide-react";

import {
  getAlerts,
  getNotifications,
  getUnreadNotificationCount,
  markNotificationRead,
} from "../services/api";

function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    loadAlerts();
  }, []);

  async function loadAlerts() {
    try {
      setLoading(true);
      setError("");

      const [alertsData, notificationsData, unreadData] = await Promise.all([
        getAlerts(),
        getNotifications(),
        getUnreadNotificationCount(),
      ]);

      setAlerts(alertsData.alerts || []);
      setNotifications(notificationsData.notifications || []);
      setUnreadCount(unreadData.unread_count || 0);
    } catch (err) {
      setError("Unable to load security alerts and notifications.");
    } finally {
      setLoading(false);
    }
  }

  async function handleMarkNotificationRead(notificationId) {
    try {
      await markNotificationRead(notificationId);
      const updated = notifications.map((notification) =>
        notification.id === notificationId
          ? { ...notification, read: true, status: "Read" }
          : notification
      );

      setNotifications(updated);
      setUnreadCount((count) => Math.max(0, count - 1));
    } catch (err) {
      setError("Unable to update notification status.");
    }
  }

  return (
    <div className="alerts-page">
      <div className="page-header">
        <div>
          <h1>Security Alerts</h1>
          <p>Monitor high-risk files detected by ThreatLens AI.</p>
        </div>

        <button className="refresh-button" onClick={loadAlerts} disabled={loading}>
          <RefreshCw size={17} />
          Refresh
        </button>
      </div>

      {error && <div className="error-banner">{error}</div>}

      <div className="alerts-summary">
        <div className="stat-card">
          <div className="stat-icon">
            <ShieldAlert size={22} />
          </div>
          <div>
            <p>Total Alerts</p>
            <h2>{alerts.length}</h2>
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-icon">
            <Bell size={22} />
          </div>
          <div>
            <p>Unread Notifications</p>
            <h2>{unreadCount}</h2>
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-icon">
            <AlertTriangle size={22} />
          </div>
          <div>
            <p>High Risk</p>
            <h2>{alerts.filter((alert) => alert.risk_level === "High").length}</h2>
          </div>
        </div>
      </div>

      <div className="alerts-card">
        <div className="section-header">
          <div>
            <h2>Threat Alerts</h2>
            <p>Alerts generated when the risk score reaches the configured threshold.</p>
          </div>
        </div>

        {loading ? (
          <div className="loading">Loading security alerts...</div>
        ) : alerts.length === 0 ? (
          <div className="empty-state">
            <ShieldAlert size={40} />
            <h3>No active alerts</h3>
            <p>High-risk detections will appear here automatically.</p>
          </div>
        ) : (
          <div className="alerts-list">
            {alerts.map((alert) => (
              <div className="alert-item" key={alert.id}>
                <div className="alert-icon">
                  <ShieldAlert size={22} />
                </div>

                <div className="alert-content">
                  <div className="alert-title-row">
                    <h3>{alert.message}</h3>
                    <span className="risk-badge">{alert.risk_level}</span>
                  </div>

                  <p>
                    File: <strong>{alert.filename}</strong>
                  </p>

                  <div className="alert-meta">
                    <span>
                      Risk Score: <strong>{alert.risk_score}/100</strong>
                    </span>

                    <span>
                      <Clock size={15} />
                      {alert.timestamp ? new Date(alert.timestamp).toLocaleString() : "N/A"}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="alerts-card" style={{ marginTop: "20px" }}>
        <div className="section-header">
          <div>
            <h2>Notifications</h2>
            <p>High-risk alerts automatically generate notification records.</p>
          </div>
        </div>

        {loading ? (
          <div className="loading">Loading notifications...</div>
        ) : notifications.length === 0 ? (
          <div className="empty-state">
            <Bell size={40} />
            <h3>No notifications</h3>
            <p>Notifications for high-risk detections will appear here.</p>
          </div>
        ) : (
          <div className="alerts-list">
            {notifications.map((notification) => (
              <div className="alert-item" key={notification.id} style={{ opacity: notification.read ? 0.75 : 1 }}>
                <div className="alert-icon">
                  <Bell size={22} />
                </div>

                <div className="alert-content">
                  <div className="alert-title-row">
                    <h3>{notification.title}</h3>
                    <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      <span className="risk-badge" style={{ textTransform: "capitalize" }}>
                        {notification.severity || "High"}
                      </span>
                      {!notification.read && (
                        <button className="refresh-button" onClick={() => handleMarkNotificationRead(notification.id)}>
                          <Check size={15} />
                          Mark read
                        </button>
                      )}
                    </div>
                  </div>

                  <p>{notification.message}</p>

                  <div className="alert-meta">
                    <span>
                      File: <strong>{notification.related_file || notification.filename || "Unknown"}</strong>
                    </span>
                    <span>
                      Detection: <strong>{notification.detection_id || notification.related_detection_id || "N/A"}</strong>
                    </span>
                    <span>
                      <Clock size={15} />
                      {notification.timestamp ? new Date(notification.timestamp).toLocaleString() : "N/A"}
                    </span>
                    <span>
                      Status: <strong>{notification.read ? "Read" : "Unread"}</strong>
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export default Alerts;