import assert from "node:assert/strict";
import test from "node:test";

import { getDashboardPath, getDashboardTitle, normalizeRole } from "../src/roleRouting.js";

test("each supported role has its own dashboard route and title", () => {
  const roles = {
    security_analyst: ["/dashboard/security-analyst", "Security Analyst Dashboard"],
    soc_member: ["/dashboard/soc", "SOC Team Dashboard"],
    administrator: ["/dashboard/admin", "Admin Dashboard"],
    researcher: ["/dashboard/research", "Research Dashboard"],
  };

  for (const [role, [path, title]] of Object.entries(roles)) {
    assert.equal(getDashboardPath(role), path);
    assert.equal(getDashboardTitle(role), title);
  }
});

test("legacy SOC role routes as the supported soc_member role", () => {
  assert.equal(normalizeRole("soc_team_member"), "soc_member");
  assert.equal(getDashboardPath("soc_team_member"), "/dashboard/soc");
});

test("missing and invalid roles do not receive a dashboard route", () => {
  for (const role of [null, undefined, "", "unknown", 4]) {
    assert.equal(normalizeRole(role), null);
    assert.equal(getDashboardPath(role), null);
    assert.equal(getDashboardTitle(role), null);
  }
});
