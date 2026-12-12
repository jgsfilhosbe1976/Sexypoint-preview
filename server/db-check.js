const { migrate, pool } = require('./db');
migrate().then(async () => { const r = await pool.query('SELECT NOW() AS database_time'); console.log('Database ready:', r.rows[0].database_time); await pool.end(); }).catch(error => { console.error(error); process.exit(1); });
