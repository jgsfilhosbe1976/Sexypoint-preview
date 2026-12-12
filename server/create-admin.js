const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

async function main() {
  const { DATABASE_URL, ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NAME='SexyPoint Administrator' } = process.env;
  if (!DATABASE_URL || !ADMIN_EMAIL || !ADMIN_PASSWORD) throw new Error('Set DATABASE_URL, ADMIN_EMAIL and ADMIN_PASSWORD before running this command.');
  if (ADMIN_PASSWORD.length < 16) throw new Error('ADMIN_PASSWORD must contain at least 16 characters.');
  const pool = new Pool({ connectionString: DATABASE_URL, ssl: process.env.PGSSLMODE === 'require' ? { rejectUnauthorized: false } : undefined });
  try {
    const email = ADMIN_EMAIL.trim().toLowerCase();
    const exists = await pool.query('SELECT id FROM users WHERE email=$1', [email]);
    if (exists.rowCount) throw new Error('An account with this email already exists. No changes were made.');
    const result = await pool.query(
      "INSERT INTO users(email,password_hash,full_name,country_code,city,role,status,email_verified_at) VALUES($1,$2,$3,'NL','Platform','admin','active',NOW()) RETURNING id,email,role",
      [email, await bcrypt.hash(ADMIN_PASSWORD, 12), ADMIN_NAME]
    );
    console.log('Administrator created:', result.rows[0]);
  } finally { await pool.end(); }
}
main().catch(error => { console.error(error.message); process.exit(1); });
