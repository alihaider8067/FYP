import { v4 as uuidv4 } from "uuid";
import bcrypt from "bcryptjs";
import db from "../shared/db.js";

const query = (sql, values) =>
  new Promise((resolve, reject) => {
    db.query(sql, values, (error, rows) => {
      if (error) reject(error);
      else resolve(rows);
    });
  });

export const seedSuperAdmin = async () => {
  const name = process.env.SEED_ADMIN_NAME || "Super Admin";
  const username = process.env.SEED_ADMIN_USERNAME || "superadmin";
  const email = (process.env.SEED_ADMIN_EMAIL || "superadmin@unifinder.com").trim().toLowerCase();
  const password = process.env.SEED_ADMIN_PASSWORD;

  if (!password) {
    console.warn("SEED_ADMIN_PASSWORD is missing. Skipping admin seed.");
    return;
  }

  const hashed = await bcrypt.hash(password, 10);
  const rows = await query(
    "SELECT id FROM Student_signup WHERE LOWER(email) = LOWER(?)",
    [email],
  );

  if (rows.length > 0) {
    await query(
      "UPDATE Student_signup SET password = ?, role = 'admin', email_verified = 1 WHERE id = ?",
      [hashed, rows[0].id],
    );
    console.log(`SuperAdmin password refreshed for ${email}`);
    return;
  }

  await query(
    "INSERT INTO Student_signup (id, name, username, email, password, role, email_verified) VALUES (?,?,?,?,?,'admin',1)",
    [uuidv4(), name, username, email, hashed],
  );
  console.log(`SuperAdmin seeded for ${email}`);
};

if (process.argv[1] && process.argv[1].endsWith("seedAdmin.js")) {
  seedSuperAdmin()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error("Seed admin failed:", error.message);
      process.exitCode = 1;
    });
}

export default seedSuperAdmin;
