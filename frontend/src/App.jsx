import { useEffect, useState } from "react";
import { NavLink, Routes, Route, Navigate, useLocation } from "react-router-dom";
import {
  LayoutDashboard,
  UploadCloud,
  FileSearch,
  ShieldAlert,
  FileText,
  LogOut,
  Shield,
  Moon,
  Sun,
} from "lucide-react";

import Dashboard from "./pages/Dashboard";
import Upload from "./pages/Upload";
import Analysis from "./pages/Analysis";
import History from "./pages/History";
import Alerts from "./pages/Alerts";
import Reports from "./pages/Reports";
import Admin from "./pages/Admin";
import SignIn from "./pages/SignIn";
import SignUp from "./pages/SignUp";
import ForgotPassword from "./pages/ForgotPassword";
import ResetPassword from "./pages/ResetPassword";
import { getCurrentUser, logout } from "./services/api";
import { getDashboardPath, normalizeRole } from "./roleRouting";

import "./App.css";

const THEME_KEY = "threatlens_theme";

function hasPermission(user, permission) {
  if (!user) return false;
  const role = normalizeRole(user.role);
  if (!role) return false;
  if (role === "administrator") return true;
  return Array.isArray(user.permissions) && user.permissions.includes(permission);
}

function ProtectedRoute({ user, permission, children }) {
  if (!user) {
    return <Navigate to="/signin" replace />;
  }

  if (!hasPermission(user, permission)) {
    return (
      <div className="access-denied">
        <h2>Access denied</h2>
        <p>You do not have permission to view this section.</p>
      </div>
    );
  }

  return children;
}

function RoleDashboard({ user }) {
  const location = useLocation();
  const dashboardPath = getDashboardPath(user.role);

  if (!dashboardPath) {
    return (
      <div className="access-denied">
        <h2>Invalid account role</h2>
        <p>This account has no valid assigned role. Contact an administrator.</p>
      </div>
    );
  }

  if (location.pathname !== dashboardPath) {
    return <Navigate to={dashboardPath} replace />;
  }

  return (
    <ProtectedRoute user={user} permission="view_dashboard">
      <Dashboard user={user} />
    </ProtectedRoute>
  );
}

function ThemeToggle() {
  const [theme, setTheme] = useState(
    () => localStorage.getItem(THEME_KEY) || "dark"
  );

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  const nextTheme = theme === "dark" ? "light" : "dark";

  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={() => setTheme(nextTheme)}
      aria-label={`Switch to ${nextTheme} theme`}
      title={`Switch to ${nextTheme} theme`}
    >
      {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
      <span>{theme === "dark" ? "Light mode" : "Dark mode"}</span>
    </button>
  );
}

function Layout({ user, onLogout }) {
  const navigation = [
    {
      name: "Dashboard",
      path: "/dashboard",
      icon: LayoutDashboard,
      permission: "view_dashboard",
    },
    {
      name: "Analyze File",
      path: "/upload",
      icon: UploadCloud,
      permission: "upload_file",
    },
    {
      name: "Analysis",
      path: "/analysis",
      icon: FileSearch,
      permission: "run_static_analysis",
    },
    {
      name: "Detection History",
      path: "/history",
      icon: FileSearch,
      permission: "view_detection_history",
    },
    {
      name: "Alerts",
      path: "/alerts",
      icon: ShieldAlert,
      permission: "review_alerts",
    },
    {
      name: "Reports",
      path: "/reports",
      icon: FileText,
      permission: "view_reports",
    },
    {
      name: "Admin",
      path: "/admin",
      icon: Shield,
      permission: "manage_users",
    },
  ].filter((item) => !item.permission || hasPermission(user, item.permission));

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={24} />
          </div>

          <div>
            <h2>ThreatLens AI</h2>
            <span>Threat monitoring platform</span>
          </div>
        </div>

        <ThemeToggle />

        <nav className="navigation">
          <div className="nav-label">MONITORING</div>

          {navigation.map((item) => {
            const Icon = item.icon;

            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) =>
                  isActive ? "nav-link active" : "nav-link"
                }
              >
                <Icon size={19} />
                <span>{item.name}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot"></span>
            <div>
              <strong>System Online</strong>
              <small>ThreatLens API</small>
            </div>
          </div>

          <button className="logout-button" onClick={onLogout}>
            <LogOut size={18} />
            <span>Logout</span>
          </button>

          {user && (
            <div className="user-pill">
              <span>{user.name}</span>
              <div style={{marginTop: 6, color: "#67e8f9", fontWeight: 600}}>{user.role_label || user.role}</div>
            </div>
          )}
        </div>
      </aside>

      <main className="main-content">
        <Routes>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<Navigate to={getDashboardPath(user.role) || "/signin"} replace />} />
          <Route path="/dashboard/security-analyst" element={<RoleDashboard user={user} />} />
          <Route path="/dashboard/soc" element={<RoleDashboard user={user} />} />
          <Route path="/dashboard/admin" element={<RoleDashboard user={user} />} />
          <Route path="/dashboard/research" element={<RoleDashboard user={user} />} />
          <Route path="/upload" element={<ProtectedRoute user={user} permission="upload_file"><Upload /></ProtectedRoute>} />
          <Route path="/analysis" element={<ProtectedRoute user={user} permission="run_static_analysis"><Analysis /></ProtectedRoute>} />
          <Route path="/history" element={<ProtectedRoute user={user} permission="view_detection_history"><History /></ProtectedRoute>} />
          <Route path="/alerts" element={<ProtectedRoute user={user} permission="review_alerts"><Alerts /></ProtectedRoute>} />
          <Route path="/reports" element={<ProtectedRoute user={user} permission="view_reports"><Reports /></ProtectedRoute>} />
          <Route path="/admin" element={<ProtectedRoute user={user} permission="manage_users"><Admin /></ProtectedRoute>} />
        </Routes>
      </main>
    </div>
  );
}

function App() {
  const [user, setUser] = useState(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authError, setAuthError] = useState("");

  useEffect(() => {
    document.documentElement.dataset.theme =
      localStorage.getItem(THEME_KEY) || "dark";

    const hadToken = Boolean(localStorage.getItem("threatlens_token"));
    getCurrentUser()
      .then((data) => setUser(data.user || data))
      .catch((error) => {
        setUser(null);
        if (hadToken) {
          setAuthError(error.message || "Unable to verify this account's role.");
        }
      })
      .finally(() => setAuthLoading(false));
  }, []);

  const handleSignIn = (loggedInUser) => {
    setAuthError("");
    setUser(loggedInUser);
  };

  const handleLogout = () => {
    logout();
    setAuthError("");
    setUser(null);
  };

  if (authLoading) {
    return <div className="loading">Loading...</div>;
  }

  if (!user) {
    return (
      <Routes>
        <Route
          path="/signin"
          element={
            <SignIn
              onSignIn={handleSignIn}
              initialError={authError}
            />
          }
        />
        <Route path="/signup" element={<SignUp />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/reset-password" element={<ResetPassword />} />
        <Route path="*" element={<Navigate to="/signin" replace />} />
      </Routes>
    );
  }

  if (!getDashboardPath(user.role)) {
    return (
      <main className="access-denied">
        <div>
          <h2>Invalid account role</h2>
          <p>This account has no valid assigned role. Contact an administrator.</p>
          <button className="logout-button" onClick={handleLogout}>Sign out</button>
        </div>
      </main>
    );
  }

  return (
    <Routes>
      <Route path="/signin" element={<Navigate to="/dashboard" replace />} />
      <Route path="/signup" element={<Navigate to="/dashboard" replace />} />
      <Route path="/forgot-password" element={<Navigate to="/dashboard" replace />} />
      <Route path="/reset-password" element={<Navigate to="/dashboard" replace />} />
      <Route path="*" element={<Layout user={user} onLogout={handleLogout} />} />
    </Routes>
  );
}

export default App;