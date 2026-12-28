import test from "node:test";
import assert from "node:assert/strict";
import bcrypt from "bcryptjs";
import { installMocks, resetMocks, setDbHandler, getDbCalls } from "../testHelpers/mockEnv.js";

installMocks();

const { seedSuperAdmin } = await import("../../../server/seeds/seedAdmin.js");

test("startup seed refreshes an existing superadmin password with a bcrypt hash", async () => {
  resetMocks();
  const previousEmail = process.env.SEED_ADMIN_EMAIL;
  const previousPassword = process.env.SEED_ADMIN_PASSWORD;
  process.env.SEED_ADMIN_EMAIL = "superadmin@unifinder.com";
  process.env.SEED_ADMIN_PASSWORD = "superadmin@786786";
  setDbHandler((sql, _values, callback) => {
    if (String(sql).startsWith("SELECT id FROM Student_signup")) {
      callback(null, [{ id: "admin-1" }]);
      return;
    }
    callback(null, { affectedRows: 1 });
  });

  try {
    await seedSuperAdmin();
    const update = getDbCalls().find(({ sql }) => sql.startsWith("UPDATE Student_signup"));
    assert.ok(update, "existing admin should be updated");
    assert.equal(update.values[1], "admin-1");
    assert.notEqual(update.values[0], process.env.SEED_ADMIN_PASSWORD);
    assert.equal(await bcrypt.compare(process.env.SEED_ADMIN_PASSWORD, update.values[0]), true);
  } finally {
    if (previousEmail === undefined) delete process.env.SEED_ADMIN_EMAIL;
    else process.env.SEED_ADMIN_EMAIL = previousEmail;
    if (previousPassword === undefined) delete process.env.SEED_ADMIN_PASSWORD;
    else process.env.SEED_ADMIN_PASSWORD = previousPassword;
  }
});
