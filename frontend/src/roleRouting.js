const DASHBOARD_PATHS = {
  security_analyst: "/dashboard/security-analyst",
  soc_member: "/dashboard/soc",
  administrator: "/dashboard/admin",
  researcher: "/dashboard/research",
};

export function normalizeRole(role) {
  if (typeof role !== "string") return null;

  const normalized = role.trim().toLowerCase().replaceAll(" ", "_");
  if (normalized === "soc_team_member") return "soc_member";
  return Object.hasOwn(DASHBOARD_PATHS, normalized) ? normalized : null;
}

export function getDashboardPath(role) {
  const normalizedRole = normalizeRole(role);
  return normalizedRole ? DASHBOARD_PATHS[normalizedRole] : null;
}

export function getDashboardTitle(role) {
  switch (normalizeRole(role)) {
    case "security_analyst":
      return "Security Analyst Dashboard";
    case "soc_member":
      return "SOC Team Dashboard";
    case "administrator":
      return "Admin Dashboard";
    case "researcher":
      return "Research Dashboard";
    default:
      return null;
  }
}
