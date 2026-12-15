const crypto = require('node:crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { rateLimit } = require('express-rate-limit');
const { pool, migrate } = require('./db');

const app = express();
const PORT = Number(process.env.PORT || 10000);
const production = process.env.NODE_ENV === 'production';
const SESSION_SECRET = process.env.SESSION_SECRET;
const APP_ORIGIN = process.env.APP_ORIGIN;

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({
  origin(origin, callback) {
    const allowed = [APP_ORIGIN, 'https://sexypoint-preview.onrender.com', 'https://sexypoint-android-test.onrender.com', 'http://localhost:3000', 'http://127.0.0.1:5500'].filter(Boolean);
    if (!origin || allowed.includes(origin)) return callback(null, true);
    return callback(new Error('Origin not allowed'));
  },
  credentials: true,
  methods: ['GET','POST','PATCH','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type']
}));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api', rateLimit({ windowMs: 60 * 1000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false }));

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const requireConfig = (res) => {
  if (!process.env.DATABASE_URL || !SESSION_SECRET) {
    res.status(503).json({ error: 'Platform setup incomplete. Database and session secrets must be configured.' });
    return false;
  }
  return true;
};
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const cookieOptions = {
  httpOnly: true, secure: production, sameSite: 'lax',
  path: '/', maxAge: 7 * 24 * 60 * 60 * 1000
};
function signSession(user) {
  return jwt.sign({ sub: String(user.id), role: user.role }, SESSION_SECRET, { expiresIn: '7d', issuer: 'sexypoint-api', audience: 'sexypoint-web' });
}
const authenticate = asyncRoute(async (req,res,next) => {
  if (!requireConfig(res)) return;
  const token = req.cookies.sp_session;
  if (!token) return res.status(401).json({ error: 'Authentication required.' });
  try {
    const payload = jwt.verify(token, SESSION_SECRET, { issuer: 'sexypoint-api', audience: 'sexypoint-web' });
    if (!process.env.DATABASE_URL) return res.status(503).json({ error: 'Database is not configured.' });
    const result = await pool.query('SELECT id,email,full_name,role,status,email_verified_at,age_verified_at,identity_verified_at FROM users WHERE id=$1', [payload.sub]);
    const user = result.rows[0];
    if (!user || !['active','pending_verification'].includes(user.status) || !user.email_verified_at) return res.status(401).json({ error: 'Account is not available. Verify your email first.' });
    req.user = user;
    next();
  } catch { return res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
});
const requireRole = (...roles) => (req,res,next) => roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'Insufficient permissions.' });
const adult = dob => {
  const birth = new Date(dob);
  if (!dob || Number.isNaN(birth.getTime())) return false;
  const now = new Date();
  let age = now.getUTCFullYear() - birth.getUTCFullYear();
  const beforeBirthday = now.getUTCMonth() < birth.getUTCMonth() || (now.getUTCMonth() === birth.getUTCMonth() && now.getUTCDate() < birth.getUTCDate());
  if (beforeBirthday) age--;
  return age >= 18 && birth <= now;
};
async function sendVerificationEmail(email, token) {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM || !APP_ORIGIN) {
    const error = new Error('Email verification is not configured yet.');
    error.status = 503;
    throw error;
  }
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: process.env.EMAIL_FROM,
      to: [email],
      subject: 'Verify your SexyPoint account',
      html: '<p>Confirm your email address to activate your SexyPoint account.</p><p><a href="' + APP_ORIGIN + '/?verify=' + encodeURIComponent(token) + '">Verify email address</a></p><p>If you did not create this account, ignore this message.</p>'
    })
  });
  if (!response.ok) throw new Error('Email provider rejected the verification message.');
}


async function sendModeratorInvitation(email, token) {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM || !APP_ORIGIN) {
    const error = new Error('Email invitations are not configured yet.');
    error.status = 503;
    throw error;
  }
  const baseOrigin = APP_ORIGIN.endsWith('/') ? APP_ORIGIN.slice(0, -1) : APP_ORIGIN;
  const inviteUrl = baseOrigin + '/control/?moderator-invite=' + encodeURIComponent(token);
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: process.env.EMAIL_FROM,
      to: [email],
      subject: 'Your SexyPoint moderator invitation',
      html: '<p>You have been invited to join SexyPoint as a moderator.</p><p><a href="' + inviteUrl + '">Accept invitation and create your password</a></p><p>This single-use link expires in 24 hours. If you did not expect it, ignore this email.</p>'
    })
  });
  if (!response.ok) throw new Error('Email provider rejected the moderator invitation.');
}

async function sendAdminLoginCode(email, code) {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) {
    const error = new Error('Master email verification is not configured.');
    error.status = 503;
    throw error;
  }
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: process.env.EMAIL_FROM,
      to: [email],
      subject: 'SexyPoint secure account sign-in code',
      html: '<p>Your SexyPoint secure account sign-in code is:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">' + code + '</p><p>This code expires in 10 minutes. If you did not request it, secure your account immediately.</p>'
    })
  });
  if (!response.ok) throw new Error('Email provider rejected the Master sign-in code.');
}

app.get('/health', (req,res) => res.json({ ok: true, service: 'sexypoint-api', databaseConfigured: Boolean(process.env.DATABASE_URL), emailConfigured: Boolean(process.env.RESEND_API_KEY && process.env.EMAIL_FROM) }));
app.get('/api/config', (req,res) => res.json({ registrationEnabled: Boolean(process.env.DATABASE_URL && SESSION_SECRET && process.env.RESEND_API_KEY && process.env.EMAIL_FROM), emailVerificationRequired: true, identityVerificationRequiredForPublishing: true }));


app.post('/api/auth/admin/request-code', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const result = await pool.query("SELECT id,email,password_hash,full_name,role,status,email_verified_at FROM users WHERE email=$1 AND role='admin'", [email]);
  const user = result.rows[0];
  if (!user || user.status !== 'active' || !user.email_verified_at || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Invalid Master credentials.' });
  }
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  await pool.query("DELETE FROM admin_login_codes WHERE user_id=$1 OR expires_at<NOW()", [user.id]);
  await pool.query("INSERT INTO admin_login_codes(user_id,code_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL '10 minutes')", [user.id, hash(code)]);
  try { await sendAdminLoginCode(user.email, code); }
  catch (error) {
    await pool.query("DELETE FROM admin_login_codes WHERE user_id=$1", [user.id]);
    return res.status(error.status || 502).json({ error: error.message || 'Could not send Master verification code.' });
  }
  res.json({ message: 'A one-time Master verification code was sent to the registered email address.' });
}));
app.post('/api/auth/admin/verify-code', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const email = String(req.body?.email || '').trim().toLowerCase();
  const code = String(req.body?.code || '').trim();
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ error: 'Enter the six-digit verification code.' });
  const result = await pool.query(
    "SELECT u.id,u.email,u.full_name,u.role,u.status,u.email_verified_at,c.id AS code_id FROM users u JOIN admin_login_codes c ON c.user_id=u.id WHERE u.email=$1 AND u.role IN ('admin','moderator') AND u.status='active' AND u.email_verified_at IS NOT NULL AND c.code_hash=$2 AND c.expires_at>NOW() ORDER BY c.created_at DESC LIMIT 1",
    [email, hash(code)]
  );
  const user = result.rows[0];
  if (!user) return res.status(401).json({ error: 'The Master verification code is invalid or expired.' });
  await pool.query("DELETE FROM admin_login_codes WHERE user_id=$1", [user.id]);
  if (user.role === 'moderator') {
    return res.json({
      accessPending: true,
      user: { id:user.id,email:user.email,fullName:user.full_name,role:user.role },
      message: 'Moderator account verified. Its workspace and permissions will be enabled after the moderation rules are defined.'
    });
  }
  res.cookie('sp_session', signSession(user), cookieOptions);
  res.set('Cache-Control', 'no-store');
  res.json({ user: { id:user.id,email:user.email,fullName:user.full_name,role:user.role } });
}));


app.post('/api/moderator-invitations/accept', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const token = String(req.body?.token || '');
  const fullName = String(req.body?.fullName || '').trim().slice(0,160);
  const password = String(req.body?.password || '');
  if (token.length < 48 || !fullName) return res.status(400).json({ error: 'Invitation link and full name are required.' });
  if (password.length < 12 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) return res.status(400).json({ error: 'Password must be at least 12 characters and include letters and numbers.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query('SELECT id,email FROM moderator_invitations WHERE token_hash=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>NOW() FOR UPDATE', [hash(token)]);
    if (!found.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'This invitation is invalid, expired or already used.' }); }
    const invite = found.rows[0];
    const existing = await client.query('SELECT id FROM users WHERE email=$1', [invite.email]);
    if (existing.rowCount) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'An account already exists for this email address.' }); }
    const created = await client.query("INSERT INTO users(email,password_hash,full_name,country_code,city,role,status,email_verified_at) VALUES($1,$2,$3,'NL','Platform','moderator','active',NOW()) RETURNING id,email,full_name,role", [invite.email, await bcrypt.hash(password, 12), fullName]);
    await client.query('UPDATE moderator_invitations SET consumed_at=NOW() WHERE id=$1', [invite.id]);
    await client.query("INSERT INTO audit_events(event_type,entity_type,entity_id,metadata) VALUES('moderator.invitation_accepted','user',$1,$2)", [created.rows[0].id, JSON.stringify({ invitationId: invite.id })]);
    await client.query('COMMIT');
    res.status(201).json({ message: 'Moderator account created. Sign in with your email and password; email verification will be required.', user: { email: created.rows[0].email, fullName: created.rows[0].full_name, role: created.rows[0].role } });
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') return res.status(409).json({ error: 'This invitation has already been used or the account already exists.' });
    throw error;
  } finally { client.release(); }
}));

app.get('/api/admin/moderator-invitations', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  if (req.user.email !== 'jgsfilhos.be1976@gmail.com') return res.status(403).json({ error: 'Only the platform owner can manage moderator invitations.' });
  const result = await pool.query('SELECT id,email,expires_at,consumed_at,revoked_at,created_at FROM moderator_invitations ORDER BY created_at DESC LIMIT 100');
  res.json({ invitations: result.rows });
}));

app.post('/api/admin/moderator-invitations', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  if (req.user.email !== 'jgsfilhos.be1976@gmail.com') return res.status(403).json({ error: 'Only the platform owner can issue moderator invitations.' });
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!email || email.includes(' ') || email.indexOf('@') <= 0 || email.lastIndexOf('.') < email.indexOf('@') + 2) return res.status(400).json({ error: 'Enter a valid email address.' });
  const existing = await pool.query('SELECT id FROM users WHERE email=$1', [email]);
  if (existing.rowCount) return res.status(409).json({ error: 'An account already exists for this email address.' });
  const token = crypto.randomBytes(32).toString('hex');
  const inserted = await pool.query("INSERT INTO moderator_invitations(email,token_hash,invited_by,expires_at) VALUES($1,$2,$3,NOW()+INTERVAL '24 hours') RETURNING id,email,expires_at", [email, hash(token), req.user.id]);
  try { await sendModeratorInvitation(email, token); }
  catch (error) {
    await pool.query('DELETE FROM moderator_invitations WHERE id=$1', [inserted.rows[0].id]);
    return res.status(error.status || 502).json({ error: error.message || 'Could not send invitation email.' });
  }
  await pool.query("INSERT INTO audit_events(actor_id,event_type,entity_type,entity_id,metadata) VALUES($1,'moderator.invitation_sent','moderator_invitation',$2,$3)", [req.user.id, inserted.rows[0].id, JSON.stringify({ email })]);
  res.status(201).json({ invitation: inserted.rows[0], message: 'Invitation sent. The link expires in 24 hours and can be used once.' });
}));

app.delete('/api/admin/moderator-invitations/:id', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  if (req.user.email !== 'jgsfilhos.be1976@gmail.com') return res.status(403).json({ error: 'Only the platform owner can revoke moderator invitations.' });
  const result = await pool.query('UPDATE moderator_invitations SET revoked_at=NOW() WHERE id=$1 AND consumed_at IS NULL AND revoked_at IS NULL RETURNING id', [req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'Invitation not found or no longer active.' });
  await pool.query("INSERT INTO audit_events(actor_id,event_type,entity_type,entity_id) VALUES($1,'moderator.invitation_revoked','moderator_invitation',$2)", [req.user.id, req.params.id]);
  res.json({ ok: true });
}));

app.post('/api/auth/register', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const { email, password, fullName, dateOfBirth, phone='', countryCode, city, role='client', consents=[], professionalDetails={} } = req.body || {};
  const normalizedEmail = String(email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (typeof password !== 'string' || password.length < 12 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) return res.status(400).json({ error: 'Password must be at least 12 characters and include letters and numbers.' });
  if (!String(fullName || '').trim() || !adult(dateOfBirth)) return res.status(400).json({ error: 'A valid full name and date of birth confirming age 18+ are required.' });
  if (!['client','professional'].includes(role)) return res.status(400).json({ error: 'Invalid account type.' });
  if (role === 'professional' && !['blonde','brunette','redhead','black','asian'].includes(String(professionalDetails.appearance || ''))) return res.status(400).json({ error: 'Choose a professional appearance.' });
  if (!['NL','BE'].includes(String(countryCode || '').toUpperCase())) return res.status(400).json({ error: 'Registration is currently limited to the Netherlands and Belgium.' });
  if (!String(city || '').trim()) return res.status(400).json({ error: 'City is required.' });
  if (!Array.isArray(consents) || !['terms-v1','privacy-v1','safety-v1'].every(x => consents.includes(x))) return res.status(400).json({ error: 'Required terms and privacy consents must be accepted.' });
  const token = crypto.randomBytes(32).toString('hex');
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const inserted = await client.query(
      'INSERT INTO users(email,password_hash,full_name,date_of_birth,phone,country_code,city,professional_details,role,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id,email',
      [normalizedEmail, await bcrypt.hash(password, 12), String(fullName).trim(), dateOfBirth, String(phone).trim(), String(countryCode).toUpperCase(), String(city).trim(), role === 'professional' ? JSON.stringify({ displayName:String(professionalDetails.displayName || '').slice(0,100), category:String(professionalDetails.category || '').slice(0,30), appearance:String(professionalDetails.appearance || ''), businessNumber:String(professionalDetails.businessNumber || '').slice(0,80), profileCity:String(professionalDetails.profileCity || '').slice(0,100) }) : '{}', role, 'pending_email']
    );
    const user = inserted.rows[0];
    await client.query('INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL \'30 minutes\')', [user.id, hash(token)]);
    for (const consent of consents) await client.query('INSERT INTO consent_records(user_id,document_version,consent_type,accepted) VALUES($1,$2,$3,true)', [user.id, 'v1', consent]);
    await client.query('COMMIT');
    try { await sendVerificationEmail(normalizedEmail, token); }
    catch (error) {
      await pool.query('DELETE FROM users WHERE id=$1', [user.id]);
      return res.status(error.status || 502).json({ error: error.message || 'Could not send verification email. Please try again later.' });
    }
    res.status(201).json({ message: 'Account created. Check your email to verify the address before signing in.' });
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') return res.status(409).json({ error: 'An account with this email already exists.' });
    throw error;
  } finally { client.release(); }
}));

app.post('/api/auth/verify-email', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const token = String(req.body?.token || '');
  if (token.length < 32) return res.status(400).json({ error: 'Invalid verification link.' });
  const result = await pool.query('SELECT id,user_id FROM email_verification_tokens WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>NOW()', [hash(token)]);
  if (!result.rowCount) return res.status(400).json({ error: 'Verification link is invalid or expired.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const locked = await client.query('SELECT id,user_id FROM email_verification_tokens WHERE id=$1 AND consumed_at IS NULL AND expires_at>NOW() FOR UPDATE', [result.rows[0].id]);
    if (!locked.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Verification link is invalid or expired.' }); }
    const userId = locked.rows[0].user_id;
    await client.query('UPDATE email_verification_tokens SET consumed_at=NOW() WHERE id=$1', [locked.rows[0].id]);
    await client.query("UPDATE users SET email_verified_at=NOW(),status='pending_verification',updated_at=NOW() WHERE id=$1", [userId]);
    await client.query('COMMIT');
  } catch (e) { await client.query('ROLLBACK'); throw e; }
  finally { client.release(); }
  res.json({ message: 'Email verified. Account is awaiting required age and identity checks.' });
}));

app.post('/api/auth/login', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const result = await pool.query('SELECT id,email,password_hash,full_name,role,status,email_verified_at FROM users WHERE email=$1', [email]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Email or password is incorrect.' });
  }
  if (!user.email_verified_at) return res.status(403).json({ error: 'Verify your email address before signing in.' });
  if (['admin','moderator'].includes(user.role)) {
    if (user.status !== 'active') return res.status(403).json({ error: 'This administrator account is unavailable.' });
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    await pool.query("DELETE FROM admin_login_codes WHERE user_id=$1 OR expires_at<NOW()", [user.id]);
    await pool.query("INSERT INTO admin_login_codes(user_id,code_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL '10 minutes')", [user.id, hash(code)]);
    try { await sendAdminLoginCode(user.email, code); }
    catch (error) {
      await pool.query("DELETE FROM admin_login_codes WHERE user_id=$1", [user.id]);
      return res.status(error.status || 502).json({ error: error.message || 'Could not send the administrator verification code.' });
    }
    return res.status(202).json({
      requiresAdminCode: true,
      role: 'admin',
      email: user.email,
      message: 'A six-digit secure sign-in code was sent to your registered email address.'
    });
  }
  if (!['client','professional'].includes(user.role)) return res.status(403).json({ error: 'This account type is not permitted to sign in here.' });
  if (!['active','pending_verification'].includes(user.status)) return res.status(403).json({ error: 'This account is unavailable.' });
  res.cookie('sp_session', signSession(user), cookieOptions);
  res.set('Cache-Control', 'no-store');
  res.json({ user: { id:user.id,email:user.email,fullName:user.full_name,role:user.role } });
}));
app.post('/api/auth/logout', (req,res) => { res.clearCookie('sp_session', { ...cookieOptions, maxAge: undefined }); res.json({ ok:true }); });
app.get('/api/auth/me', authenticate, (req,res) => res.json({ user: req.user }));
app.get('/api/professional/app-access', authenticate, requireRole('professional'), (req,res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ allowed:true, role:'professional', appType:'pwa', platforms:['android','ios'], nativePackagesAvailable:false, message:'Professional PWA access confirmed.' });
});

app.get('/api/profiles', asyncRoute(async (req,res) => {
  if (!requireConfig(res)) return;
  const { country='NL', city, category, appearance } = req.query;
  const page = Math.max(1, Math.min(100000, Number.parseInt(req.query.page, 10) || 1));
  const limit = Math.max(1, Math.min(72, Number.parseInt(req.query.limit, 10) || 72));
  const countryCode = String(country).toUpperCase();
  if (!['NL','BE'].includes(countryCode)) return res.status(400).json({ error:'Unsupported country.' });
  if (category && !['women','men','trans','other'].includes(String(category).toLowerCase())) return res.status(400).json({ error:'Unsupported profile category.' });
  if (appearance && !['blonde','brunette','redhead','black','asian'].includes(String(appearance).toLowerCase())) return res.status(400).json({ error:'Unsupported appearance.' });
  const values = [countryCode];
  let where = "p.status='published' AND u.status='active' AND u.age_verified_at IS NOT NULL AND u.identity_verified_at IS NOT NULL AND p.country_code=$1";
  if (city) { values.push(String(city)); where += ' AND p.city=$' + values.length; }
  if (category) { values.push(String(category).toLowerCase()); where += ' AND p.category=$' + values.length; }
  if (appearance) { values.push(String(appearance).toLowerCase()); where += ' AND p.appearance=$' + values.length; }
  const count = await pool.query('SELECT COUNT(*)::int AS total FROM profiles p JOIN users u ON u.id=p.user_id WHERE ' + where, values);
  const total = count.rows[0]?.total || 0;
  const pageValues = [...values, limit, (page-1)*limit];
  const result = await pool.query(
    'SELECT p.id,p.display_name,p.category,p.country_code,p.city,p.description,p.appearance,p.is_online,p.created_at FROM profiles p JOIN users u ON u.id=p.user_id WHERE ' + where + ' ORDER BY p.created_at DESC LIMIT $' + (pageValues.length-1) + ' OFFSET $' + pageValues.length,
    pageValues
  );
  res.json({ profiles:result.rows, total, page, totalPages:Math.ceil(total/limit) });
}));
app.post('/api/profiles', authenticate, requireRole('professional'), asyncRoute(async (req,res) => {
  const { displayName, category, appearance, countryCode, city, description='' } = req.body || {};
  if (!req.user.age_verified_at || !req.user.identity_verified_at) return res.status(403).json({ error: 'Complete independent age and identity verification before creating a publishable profile.' });
  if (!String(displayName || '').trim() || !['women','men','trans','other'].includes(category) || !['blonde','brunette','redhead','black','asian'].includes(appearance) || !['NL','BE'].includes(String(countryCode).toUpperCase()) || !String(city || '').trim()) return res.status(400).json({ error: 'Profile details, including appearance, are incomplete or invalid.' });
  const result = await pool.query("INSERT INTO profiles(user_id,display_name,category,appearance,country_code,city,description,status) VALUES($1,$2,$3,$4,$5,$6,$7,'pending_review') ON CONFLICT(user_id) DO UPDATE SET display_name=EXCLUDED.display_name,category=EXCLUDED.category,appearance=EXCLUDED.appearance,country_code=EXCLUDED.country_code,city=EXCLUDED.city,description=EXCLUDED.description,status='pending_review',updated_at=NOW() RETURNING *", [req.user.id,String(displayName).trim(),category,appearance,String(countryCode).toUpperCase(),String(city).trim(),String(description).slice(0,3000)]);
  await pool.query("INSERT INTO audit_events(actor_id,event_type,entity_type,entity_id) VALUES($1,'profile.submitted','profile',$2)", [req.user.id,result.rows[0].id]);
  res.status(201).json({ profile: result.rows[0] });
}));
app.post('/api/bookings', authenticate, requireRole('client'), asyncRoute(async (req,res) => {
  const { profileId, requestedAt, durationHours, message='' } = req.body || {};
  if (!req.user.age_verified_at) return res.status(403).json({ error: 'Age verification is required before requesting a booking.' });
  const profile = await pool.query("SELECT id,user_id FROM profiles WHERE id=$1 AND status='published' AND is_online=true", [profileId]);
  if (!profile.rowCount) return res.status(404).json({ error: 'Profile is unavailable.' });
  const date = new Date(requestedAt);
  if (Number.isNaN(date.getTime()) || date <= new Date() || !Number.isInteger(Number(durationHours)) || Number(durationHours)<1 || Number(durationHours)>12) return res.status(400).json({ error: 'Choose a valid future date and duration.' });
  const result = await pool.query("INSERT INTO booking_requests(client_id,profile_id,requested_at,duration_hours,message) VALUES($1,$2,$3,$4,$5) RETURNING id,status,requested_at,duration_hours", [req.user.id,profileId,date,Number(durationHours),String(message).slice(0,1000)]);
  await pool.query("INSERT INTO audit_events(actor_id,event_type,entity_type,entity_id) VALUES($1,'booking.requested','booking',$2)", [req.user.id,result.rows[0].id]);
  res.status(201).json({ booking: result.rows[0], message: 'Request submitted. It is not confirmed until accepted.' });
}));
app.get('/api/bookings', authenticate, asyncRoute(async (req,res) => {
  const result = req.user.role === 'admin'
    ? await pool.query('SELECT b.*,p.display_name FROM booking_requests b JOIN profiles p ON p.id=b.profile_id ORDER BY b.created_at DESC LIMIT 200')
    : req.user.role === 'professional'
      ? await pool.query('SELECT b.*,p.display_name FROM booking_requests b JOIN profiles p ON p.id=b.profile_id WHERE p.user_id=$1 ORDER BY b.created_at DESC LIMIT 100',[req.user.id])
      : await pool.query('SELECT b.*,p.display_name FROM booking_requests b JOIN profiles p ON p.id=b.profile_id WHERE b.client_id=$1 ORDER BY b.created_at DESC LIMIT 100',[req.user.id]);
  res.json({ bookings: result.rows });
}));
app.patch('/api/bookings/:id/status', authenticate, requireRole('professional','admin'), asyncRoute(async (req,res) => {
  const status = req.body?.status;
  if (!['accepted','rejected','cancelled','completed'].includes(status)) return res.status(400).json({ error: 'Invalid booking status.' });
  const result = await pool.query("UPDATE booking_requests b SET status=$1,updated_at=NOW() FROM profiles p WHERE b.id=$2 AND b.profile_id=p.id AND ($3='admin' OR p.user_id=$4) RETURNING b.*", [status,req.params.id,req.user.role,req.user.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'Booking not found or not accessible.' });
  res.json({ booking: result.rows[0] });
}));
app.post('/api/reports', authenticate, asyncRoute(async (req,res) => {
  const { profileId, bookingId, reason, details='' } = req.body || {};
  if (!String(reason || '').trim()) return res.status(400).json({ error: 'A report reason is required.' });
  const result = await pool.query('INSERT INTO safety_reports(reporter_id,profile_id,booking_id,reason,details) VALUES($1,$2,$3,$4,$5) RETURNING id,status,created_at', [req.user.id,profileId || null,bookingId || null,String(reason).slice(0,200),String(details).slice(0,2000)]);
  res.status(201).json({ report: result.rows[0] });
}));
app.get('/api/admin/users', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  const result = await pool.query('SELECT id,email,full_name,role,status,email_verified_at,age_verified_at,identity_verified_at,created_at FROM users ORDER BY created_at DESC LIMIT 300');
  res.json({ users: result.rows });
}));
app.patch('/api/admin/users/:id/verification', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  const { ageVerified, identityVerified } = req.body || {};
  if (typeof ageVerified !== 'boolean' || typeof identityVerified !== 'boolean') return res.status(400).json({ error: 'Both verification decisions must be explicit booleans.' });
  const result = await pool.query("UPDATE users SET age_verified_at=CASE WHEN $1 THEN COALESCE(age_verified_at,NOW()) ELSE NULL END,identity_verified_at=CASE WHEN $2 THEN COALESCE(identity_verified_at,NOW()) ELSE NULL END,status=CASE WHEN email_verified_at IS NOT NULL AND $1 AND $2 THEN 'active' WHEN email_verified_at IS NOT NULL THEN 'pending_verification' ELSE 'pending_email' END,updated_at=NOW() WHERE id=$3 RETURNING id,email,role,status,age_verified_at,identity_verified_at", [ageVerified,identityVerified,req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'User not found.' });
  await pool.query("INSERT INTO audit_events(actor_id,event_type,entity_type,entity_id,metadata) VALUES($1,'user.verification_reviewed','user',$2,$3)", [req.user.id,req.params.id,JSON.stringify({ageVerified,identityVerified})]);
  res.json({ user: result.rows[0] });
}));

app.get('/api/admin/reports', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  const result = await pool.query('SELECT id,reporter_id,profile_id,booking_id,reason,details,status,created_at,resolved_at FROM safety_reports ORDER BY created_at DESC LIMIT 300');
  res.json({ reports: result.rows });
}));

app.get('/api/admin/overview', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  const [users,profiles,bookings,reports] = await Promise.all([
    pool.query('SELECT role,status,COUNT(*)::int AS count FROM users GROUP BY role,status'),
    pool.query('SELECT status,COUNT(*)::int AS count FROM profiles GROUP BY status'),
    pool.query('SELECT status,COUNT(*)::int AS count FROM booking_requests GROUP BY status'),
    pool.query('SELECT status,COUNT(*)::int AS count FROM safety_reports GROUP BY status')
  ]);
  res.json({ users:users.rows,profiles:profiles.rows,bookings:bookings.rows,reports:reports.rows });
}));
app.get('/api/admin/profiles', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  const result = await pool.query('SELECT p.*,u.email,u.full_name,u.age_verified_at,u.identity_verified_at FROM profiles p JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 200');
  res.json({ profiles:result.rows });
}));
app.patch('/api/admin/profiles/:id', authenticate, requireRole('admin'), asyncRoute(async (req,res) => {
  const { status, moderationNotes='' } = req.body || {};
  if (!['pending_verification','pending_review','published','rejected','suspended'].includes(status)) return res.status(400).json({ error: 'Invalid moderation status.' });
  const result = await pool.query("UPDATE profiles p SET status=$1,moderation_notes=$2,approved_by=$3,approved_at=CASE WHEN $1='published' THEN NOW() ELSE NULL END,updated_at=NOW() FROM users u WHERE p.id=$4 AND p.user_id=u.id AND ($1<>'published' OR (u.age_verified_at IS NOT NULL AND u.identity_verified_at IS NOT NULL)) RETURNING p.*", [status,String(moderationNotes).slice(0,2000),req.user.id,req.params.id]);
  if (!result.rowCount) return res.status(409).json({ error: 'Profile cannot be published before independent age and identity checks are complete.' });
  await pool.query("INSERT INTO audit_events(actor_id,event_type,entity_type,entity_id) VALUES($1,'profile.moderated','profile',$2)", [req.user.id,req.params.id]);
  res.json({ profile:result.rows[0] });
}));

app.use((err,req,res,next) => {
  console.error(err);
  const status = err.status || (err.message === 'Origin not allowed' ? 403 : 500);
  res.status(status).json({ error: status === 500 ? 'Unexpected server error.' : err.message });
});
app.use((req,res) => res.status(404).json({ error: 'Route not found.' }));

async function start() {
  if (process.env.DATABASE_URL) await migrate();
  if (production && process.env.DATABASE_URL && !SESSION_SECRET) throw new Error('SESSION_SECRET must be configured in production when the database is enabled.');
  app.listen(PORT, () => console.log('SexyPoint API listening on ' + PORT));
}
start().catch(error => { console.error('Startup failed:',error); process.exit(1); });
