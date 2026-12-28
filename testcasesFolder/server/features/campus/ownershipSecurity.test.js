import test from "node:test";
import assert from "node:assert/strict";
import express from "express";
import jwt from "jsonwebtoken";
import {
  installMocks,
  resetMocks,
  setDbHandler,
  getDbCalls,
  startExpressApp,
  TEST_JWT_SECRET,
} from "../../testHelpers/mockEnv.js";

installMocks();

const { default: campusRoutes } = await import("../../../../server/features/campus/campusRoutes.js");
const { default: universityRoutes } = await import("../../../../server/features/university/universityRoutes.js");
const { default: registrationRoutes } = await import("../../../../server/features/campus/registrationRoutes.js");

function makeAuthHeader(payload) {
  const token = jwt.sign(payload, TEST_JWT_SECRET, { expiresIn: "1h" });
  return { Authorization: `Bearer ${token}` };
}

function buildTestApp() {
  const app = express();
  app.use(express.json());
  app.use("/api", campusRoutes);
  app.use("/api", universityRoutes);
  app.use("/api", registrationRoutes);
  return app;
}

test("unauthenticated requests to protected campus and university endpoints return 401", async (t) => {
  resetMocks();
  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const cases = [
    { method: "POST", path: "/api/campus/request", body: { university_id: "u1", campus_name: "Main" } },
    { method: "GET", path: "/api/campus/request/user-123" },
    { method: "GET", path: "/api/campus/requests/owner/owner-123" },
    { method: "GET", path: "/api/campus/user-123/profile" },
    { method: "GET", path: "/api/university/user-123/profile" },
  ];

  for (const c of cases) {
    const res = await fetch(`${baseUrl}${c.path}`, {
      method: c.method,
      headers: c.body ? { "Content-Type": "application/json" } : {},
      body: c.body ? JSON.stringify(c.body) : undefined,
    });
    assert.equal(res.status, 401, `expected 401 for unauthenticated ${c.method} ${c.path}`);
  }
});

test("cross-user / non-owner requests to campus and university resources return 403", async (t) => {
  resetMocks();
  setDbHandler((sql, vals, cb) => {
    const s = String(sql);
    // Simulate campus ownership lookup failing (campus belongs to another user)
    if (s.includes("FROM campuses WHERE id = ? AND campus_admin_uid = ?")) {
      return cb(null, []);
    }
    return cb(null, []);
  });

  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const campusHeaders = makeAuthHeader({ id: "campus-attacker", role: "campus" });
  const uniHeaders = makeAuthHeader({ id: "uni-attacker", role: "university" });

  const overviewRes = await fetch(`${baseUrl}/api/campus/victim-campus-id/overview-stats`, {
    headers: campusHeaders,
  });
  assert.equal(overviewRes.status, 403);

  const activityRes = await fetch(`${baseUrl}/api/campus/victim-campus-id/activity`, {
    headers: campusHeaders,
  });
  assert.equal(activityRes.status, 403);

  const campusProfileRes = await fetch(`${baseUrl}/api/campus/victim-user-id/profile`, {
    headers: campusHeaders,
  });
  assert.equal(campusProfileRes.status, 403);

  const campusReqRes = await fetch(`${baseUrl}/api/campus/request/victim-user-id`, {
    headers: campusHeaders,
  });
  assert.equal(campusReqRes.status, 403);

  const ownerReqsRes = await fetch(`${baseUrl}/api/campus/requests/owner/victim-owner-id`, {
    headers: uniHeaders,
  });
  assert.equal(ownerReqsRes.status, 403);

  const uniProfileRes = await fetch(`${baseUrl}/api/university/victim-user-id/profile`, {
    headers: uniHeaders,
  });
  assert.equal(uniProfileRes.status, 403);
});

test("super admin can still read campus and university profiles by uid", async (t) => {
  resetMocks();
  setDbHandler((_sql, _vals, cb) => cb(null, []));
  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const adminHeaders = makeAuthHeader({ id: "super-admin-1", role: "admin" });

  const campusRes = await fetch(`${baseUrl}/api/campus/some-campus-uid/profile`, {
    headers: adminHeaders,
  });
  assert.equal(campusRes.status, 200);

  const uniRes = await fetch(`${baseUrl}/api/university/some-uni-uid/profile`, {
    headers: adminHeaders,
  });
  assert.equal(uniRes.status, 200);
});

test("university admin sees campus registrations without a university_id token claim", async (t) => {
  resetMocks();
  setDbHandler((sql, values, callback) => {
    const statement = String(sql);
    if (statement.includes("SELECT id FROM universities WHERE owner_uid = ?")) {
      assert.deepEqual(values, ["uni-owner"]);
      return callback(null, [{ id: "uni-1" }]);
    }
    if (statement.includes("SELECT COUNT(*) AS total FROM campus_registrations")) {
      return callback(null, [{ total: 0 }]);
    }
    if (statement.includes("SUM(CASE WHEN cr.status='pending'")) {
      return callback(null, [{
        pending: 0,
        approved: 0,
        rejected: 0,
        resubmission: 0,
        total: 0,
        tier1_approved: 0,
      }]);
    }
    return callback(null, []);
  });

  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const headers = makeAuthHeader({ id: "uni-owner", role: "university" });
  const response = await fetch(`${baseUrl}/api/campus-registrations`, { headers });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.deepEqual(body.registrations, []);
  assert.equal(body.total, 0);
});

test("university profile resolves approved ownership when the session lacks university_id", async (t) => {
  resetMocks();
  setDbHandler((sql, values, callback) => {
    const statement = String(sql);
    if (statement.includes("FROM universities u") && statement.includes("LEFT JOIN university_profiles")) {
      assert.deepEqual(values, ["uni-owner"]);
      return callback(null, [{
        id: "lums-id",
        name: "LUMS",
        owner_uid: "uni-owner",
      }]);
    }
    if (statement.includes("SELECT status, domain_state, loe_path")) {
      return callback(null, [{ status: "approved", domain_state: null, loe_path: null }]);
    }
    return callback(null, []);
  });

  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const headers = makeAuthHeader({ id: "uni-owner", role: "university" });
  const response = await fetch(`${baseUrl}/api/universities/me`, { headers });
  const body = await response.json();

  assert.equal(response.status, 200);
  assert.equal(body.id, "lums-id");
  assert.equal(body.verification.status, "approved");
});

test("POST /api/campus/request ignores spoofed campus_admin_uid and uses req.user.id", async (t) => {
  resetMocks();
  setDbHandler((_sql, _vals, cb) => cb(null, []));
  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const realUserId = "real-campus-admin-uid";
  const spoofedUserId = "spoofed-victim-uid";

  const res = await fetch(`${baseUrl}/api/campus/request`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...makeAuthHeader({ id: realUserId, role: "campus" }),
    },
    body: JSON.stringify({
      campus_admin_uid: spoofedUserId,
      university_id: "uni-1",
      campus_name: "Lahore Campus",
      city: "Lahore",
    }),
  });

  assert.equal(res.status, 201);

  const insertCall = getDbCalls().find((c) => c.sql.includes("INSERT INTO campus_verification"));
  assert.ok(insertCall, "expected INSERT INTO campus_verification query");
  assert.equal(insertCall.values[1], realUserId);
  assert.notEqual(insertCall.values[1], spoofedUserId);
});

test("POST /api/university/documents ignores spoofed user_uid and uses req.user.id", async (t) => {
  resetMocks();
  setDbHandler((_sql, _vals, cb) => cb(null, []));
  const { baseUrl, close } = await startExpressApp(buildTestApp());
  t.after(close);

  const realUserId = "real-uni-admin-uid";
  const spoofedUserId = "spoofed-uni-victim-uid";

  const form = new FormData();
  form.append("user_uid", spoofedUserId);
  form.append("universityName", "Test University");

  const res = await fetch(`${baseUrl}/api/university/documents`, {
    method: "POST",
    headers: makeAuthHeader({ id: realUserId, role: "university" }),
    body: form,
  });

  assert.equal(res.status, 201);

  const insertCall = getDbCalls().find((c) => c.sql.includes("INSERT INTO university_verification"));
  assert.ok(insertCall, "expected INSERT INTO university_verification query");
  assert.equal(insertCall.values[1], realUserId);
  assert.notEqual(insertCall.values[1], spoofedUserId);
});
