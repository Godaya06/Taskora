require('dotenv').config();
const express = require('express'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), { Pool } = require('pg'), path = require('path'), fs = require('fs');

for (const k of ['JWT_SECRET', 'DATABASE_URL']) if (process.env[k]) process.env[k] = process.env[k].trim().replace(/^["']|["']$/g, ''); // remove stray spaces or quote marks
const SECRET = process.env.JWT_SECRET;
if (!SECRET || !process.env.DATABASE_URL) {
  console.error('MISSING environment variable(s): ' + [!SECRET && 'JWT_SECRET', !process.env.DATABASE_URL && 'DATABASE_URL'].filter(Boolean).join(' and '));
  console.error('Similar variable NAMES that do exist (values are never shown): ' + (Object.keys(process.env).filter(k => /jwt|secret|database|postgres|db_/i.test(k)).join(', ') || 'none'));
  console.error('Add the missing variable(s) on THIS web service under Environment, then redeploy.');
  process.exit(1);
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false } });
const app = express();
app.set('trust proxy', parseInt(process.env.TRUST_PROXY_HOPS || '1', 10)); // set TRUST_PROXY_HOPS=2 if Cloudflare's orange-cloud proxy is in front of Render
// // Render sits behind a proxy; needed so rate limits count each visitor separately
app.use(helmet({ contentSecurityPolicy: false }));
try { app.use(require('compression')()); } catch (e) { /* optional: run "npm i compression" to shrink pages for mobile users */ }
app.use(express.json({ limit: '50kb' }));

// The server starts listening straight away and runs the database setup in the background, so waking up is fast.
let ready = false;
app.get('/health', (_, res) => { pool.query('select 1').then(() => res.json({ ok: true, ready }), () => res.status(503).json({ ok: false })); }); // point UptimeRobot here: it keeps Render AND the database awake
app.use('/api', (req, res, next) => (ready || req.path.startsWith('/pay/hook/')) ? next() : res.status(503).json({ error: 'The server is starting up. Please wait a few seconds.', code: 'STARTING' }));

// ---------- helpers ----------
const bad = (m, s = 400) => Object.assign(new Error(m), { status: s });
const h = fn => (req, res) => fn(req, res).catch(e => { if (!e.status) console.error(e); res.status(e.status || 500).json({ error: e.status ? e.message : 'Server error' }); });
async function withTx(fn) {
  const c = await pool.connect();
  try { await c.query('begin'); const r = await fn(c); await c.query('commit'); return r; }
  catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
}
const getIp = req => String(req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
const getDev = req => String(req.headers['x-device-id'] || '').trim().slice(0, 64);
const auth = adminOnly => async (req, res, next) => {
  try {
    const { id } = jwt.verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''), SECRET);
    const { rows } = await pool.query('select * from users where id=$1', [id]);
    if (!rows[0]) throw 0;
    if (rows[0].suspended && !rows[0].is_admin) return res.status(403).json({ error: 'Account suspended. Contact support.' });
    if (adminOnly && !rows[0].is_admin && !(adminOnly === 'staff' && rows[0].is_staff)) return res.status(403).json({ error: 'Admins only' }); // auth('staff') lets reviewers in; auth(true) is admin only
    req.user = rows[0]; next();
  } catch { res.status(401).json({ error: 'Please log in' }); }
};
const tierOf = r => r >= 10 ? ['Platinum', null] : r >= 6 ? ['Gold', 'Platinum'] : r >= 3 ? ['Silver', 'Gold'] : ['Bronze', 'Silver'];
const phoneOk = p => /^(07|01|\+?254)\d{7,9}$/.test(String(p).replace(/\s/g, ''));
const log = (c, uid, text, amount) => c.query('insert into txs(user_id,text,amount) values($1,$2,$3)', [uid, text, amount]);
let ANNOUNCEMENT = ''; // banner text shown to every member; set by the admin
const reasonOf = req => String((req.body && req.body.reason) || '').trim().slice(0, 200) || null; // why a reviewer rejected something
const notify = (c, uid, type, title, body) => c.query('insert into notifications(user_id,type,title,body) values($1,$2,$3,$4)', [uid, type, title, body]);
const audit = (c, adminId, action, targetType, targetId, detail) => c.query('insert into audit_logs(admin_id,action,target_type,target_id,detail) values($1,$2,$3,$4,$5)', [adminId, action, targetType, targetId || null, detail || '']);

// OTP_MODE defined before init() so startup check works cleanly
const OTP_MODE = (process.env.AT_API_KEY && process.env.AT_USERNAME) ? 'sms' : (process.env.OTP_MODE === 'log' ? 'log' : 'off');

// ---------- database ----------
async function init() {
  await pool.query(`
  create table if not exists users(id serial primary key, name text not null, email text unique, phone text, pass_hash text not null,
    code text unique not null, referred_by int references users(id), ref_paid boolean default false, balance int default 0, pending int default 0,
    is_admin boolean default false, created_at timestamptz default now());
  create table if not exists tasks(id serial primary key, title text not null, description text, reward int not null, minutes int default 10, icon text default '📋', active boolean default true);
  create table if not exists submissions(id serial primary key, user_id int references users(id), task_id int references tasks(id), answer text,
    status text default 'Pending', created_at timestamptz default now(), unique(user_id, task_id));
  create table if not exists withdrawals(id serial primary key, user_id int references users(id), amount int not null, phone text not null, status text default 'Processing', created_at timestamptz default now());
  create table if not exists txs(id serial primary key, user_id int references users(id), text text, amount int, created_at timestamptz default now());
  create table if not exists videos(id serial primary key, title text not null, youtube_id text not null, reward int not null, unlock_fee int not null default 0, duration_secs int not null default 60, active boolean default true, created_at timestamptz default now());
  create table if not exists video_claims(id serial primary key, user_id int references users(id), video_id int references videos(id), status text default 'Unlocked', comment text, channel text,
    unlocked_at timestamptz default now(), submitted_at timestamptz, unique(user_id, video_id));
  create table if not exists payments(id serial primary key, user_id int references users(id), phone text, amount int, checkout_id text unique, receipt text, status text default 'Pending', note text, created_at timestamptz default now());
  create unique index if not exists payments_receipt_uq on payments(receipt) where receipt is not null;
  alter table users add column if not exists activated boolean default false;
  alter table users add column if not exists package text;
  alter table users add column if not exists package_until timestamptz;
  alter table payments add column if not exists purpose text default 'activation';
  alter table payments add column if not exists package text;
  alter table payments add column if not exists video_id int;
  alter table videos add column if not exists slots int;
  alter table users add column if not exists verified boolean default true;
  alter table users add column if not exists spin_available boolean default false;
  create table if not exists otps(id serial primary key, phone text not null, purpose text not null, code_hash text not null, attempts int default 0, used boolean default false, created_at timestamptz default now(), expires_at timestamptz not null);
  create index if not exists otps_lookup on otps(phone, purpose, id desc);
  alter table users add column if not exists w_ai int default 0;
  alter table users add column if not exists w_hotel int default 0;
  alter table users add column if not exists w_surveys int default 0;
  alter table users add column if not exists w_youtube int default 0;
  alter table users add column if not exists activated_at timestamptz;
  alter table users add column if not exists terms_at timestamptz;
  alter table users add column if not exists terms_version text;

  alter table users add column if not exists boost_until timestamptz;
  alter table users alter column email drop not null;
  alter table users add column if not exists username text;
  create unique index if not exists users_username_uq on users(username);
  alter table tasks add column if not exists boost_only boolean default false;
  alter table tasks add column if not exists category text default 'forex';
  alter table withdrawals add column if not exists wallet text default 'main';
  create table if not exists weekly_bonuses(user_id int references users(id), window_end timestamptz, amount int, primary key(user_id, window_end));
  create table if not exists manual_payments(id serial primary key, user_id int references users(id), purpose text, package text, video_id int, amount int, code text unique, phone text, status text default 'Pending', created_at timestamptz default now());
  create table if not exists surveys(id serial primary key, title text not null, description text, reward int not null, questions jsonb not null, active boolean default true, created_at timestamptz default now());
  create table if not exists survey_responses(id serial primary key, user_id int references users(id), survey_id int references surveys(id), answers jsonb, status text default 'Pending', created_at timestamptz default now(), unique(user_id, survey_id));

  -- New columns & tables for audit logs, notifications, check-ins, leaderboard, fraud checks & suspensions
  alter table users add column if not exists suspended boolean default false;
  alter table users add column if not exists signup_ip text;
  alter table users add column if not exists last_ip text;
  alter table users add column if not exists device_id text;
  alter table users add column if not exists checkin_streak int default 0;
  alter table users add column if not exists last_checkin_date date;
  alter table submissions add column if not exists reward_snapshot int;
  alter table video_claims add column if not exists reward_snapshot int;
  alter table survey_responses add column if not exists reward_snapshot int;
  alter table withdrawals add column if not exists fraud_flag text;
  create table if not exists notifications(id serial primary key, user_id int references users(id), type text, title text not null, body text, is_read boolean default false, created_at timestamptz default now());
  create index if not exists notifications_uid_idx on notifications(user_id, id desc);
  create table if not exists audit_logs(id serial primary key, admin_id int references users(id), action text not null, target_type text, target_id int, detail text, created_at timestamptz default now());
  create table if not exists leaderboard_prizes(user_id int references users(id), window_end timestamptz, amount int, primary key(window_end));`);

  try {
    for (const q of ['alter table users add column if not exists is_staff boolean default false',
      'alter table submissions add column if not exists reject_reason text',
      'alter table video_claims add column if not exists reject_reason text',
      'alter table survey_responses add column if not exists reject_reason text',
      'create table if not exists settings(key text primary key, value text)',
      'alter table users add column if not exists game_ack_at timestamptz',
      'alter table users add column if not exists game_excluded_until timestamptz',
      'create table if not exists game_spins(id serial primary key, user_id int references users(id), stake int not null, prize int not null, segment text, created_at timestamptz default now())',
      'create index if not exists game_spins_user on game_spins(user_id, id desc)',
      'create index if not exists users_referred_by_idx on users(referred_by)',
      'create index if not exists submissions_user_idx on submissions(user_id)',
      'create index if not exists txs_user_idx on txs(user_id, id desc)',
      'create index if not exists withdrawals_user_idx on withdrawals(user_id, id desc)',
      'create index if not exists payments_user_purpose_idx on payments(user_id, purpose, id desc)',
      'create index if not exists video_claims_video_idx on video_claims(video_id)',
      'create index if not exists survey_responses_user_idx on survey_responses(user_id, created_at)',
      'alter table game_spins add column if not exists payment_id int unique',
      'alter table game_spins add column if not exists seg_index int']) await pool.query(q);
  } catch (e) { console.error('Optional migration failed:', e.message); }
  // Boost levels: separate from the optional list above so an earlier failure there can never skip these columns
  for (const q of ['alter table users add column if not exists boost_level int default 0',
    'alter table payments add column if not exists level int',
    'alter table manual_payments add column if not exists level int']) await pool.query(q);
  await pool.query('create table if not exists app_flags(key text primary key)');
  if ((await pool.query(`insert into app_flags(key) values('sample_tasks_removed') on conflict do nothing returning key`)).rowCount)
    await pool.query(`update tasks set active=false where id in (select id from tasks order by id limit 3) and title in ('Product Survey – Laptops','Online Shopping Feedback','Mobile App Test')`);
  if (OTP_MODE === 'off') await pool.query('update users set verified=true where verified=false');
}

// ---------- auth ----------
const TERMS_VERSION = '2026-12-05b';
const actLimit = rateLimit({ windowMs: 60 * 1000, max: 15 });
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, max: 30 });
const token = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '30d' });

app.post('/api/auth/register', authLimit, h(async (req, res) => {
  const { name, password, phone, ref } = req.body, username = String(req.body.username || '').trim().toLowerCase();
  if (!name?.trim()) throw bad('Enter your full name');
  if (!/^[a-z0-9_]{3,20}$/.test(username)) throw bad('Choose a username of 3 to 20 letters, numbers or underscores (no spaces)');
  if ((password || '').length < 8) throw bad('Password must be at least 8 characters');
  if (req.body.terms !== true) throw bad('Please accept the Terms and Privacy Policy to create an account');
  if (!phoneOk(phone || '')) throw bad('Enter a valid M-Pesa phone number like 0712345678');
  const norm = normPhone(phone);
  if (process.env.ALLOW_DUP_PHONES !== 'true' && (await pool.query('select 1 from users where phone=$1 or phone=$2 or phone=$3', [norm, '0' + norm.slice(3), String(phone).trim()])).rowCount) throw bad('This phone number is already registered', 409);
  const refUser = ref ? (await pool.query('select id from users where code=$1', [ref])).rows[0] : null;
  const codeBase = (name.trim().split(' ')[0].replace(/\W/g, '') || 'user').slice(0, 20);
  let code = '';
  for (let i = 0; i < 10; i++) { // retry until the referral code is unused; use a longer number after a few tries
    const c = codeBase + (i < 4 ? Math.floor(100 + Math.random() * 900) : Math.floor(10000 + Math.random() * 90000));
    if (!(await pool.query('select 1 from users where code=$1', [c])).rowCount) { code = c; break; }
  }
  if (!code) throw bad('Please try again', 409);
  const adminName = (process.env.ADMIN_USERNAME || '').trim().toLowerCase();
  const isAdmin = !!adminName && username === adminName && !(await pool.query('select 1 from users where is_admin')).rowCount;
  if (username !== adminName && ['admin', 'administrator', 'taskora', 'support', 'help', 'staff', 'official', 'moderator', 'root'].includes(username)) throw bad('That username is not available. Try another.', 409);
  if ((await pool.query('select 1 from users where username=$1', [username])).rowCount) throw bad('That username is taken. Try another.', 409);
  const ip = getIp(req), dev = getDev(req);
  try {
    const { rows } = await pool.query(
      'insert into users(name,email,phone,pass_hash,code,referred_by,is_admin,activated,verified,terms_at,terms_version,username,signup_ip,last_ip,device_id) values($1,$2,$3,$4,$5,$6,$7,$7,$8,now(),$9,$10,$11,$11,$12) returning *',
      [name.trim(), null, norm, await bcrypt.hash(password, 10), code, refUser?.id || null, isAdmin, isAdmin || OTP_MODE === 'off', TERMS_VERSION, username, ip || null, dev || null]);
    let otpSent = false;
    if (!rows[0].verified) { try { await issueOtp(norm, 'signup'); otpSent = true; } catch (e) { console.error('OTP send failed:', e.message); } }
    res.json({ token: token(rows[0]), otpSent });
  } catch (e) { if (e.code === '23505') throw bad(/username/.test(e.constraint || '') ? 'That username is taken. Try another.' : 'Please try again', 409); throw e; }
}));

app.post('/api/auth/login', authLimit, h(async (req, res) => {
  const who = String(req.body.username || req.body.email || '').trim().toLowerCase();
  const { rows } = await pool.query('select * from users where username=$1 or email=$1', [who]);
  if (!rows[0] || !(await bcrypt.compare(req.body.password || '', rows[0].pass_hash))) throw bad('Wrong username or password', 401);
  if (rows[0].suspended && !rows[0].is_admin) throw bad('Your account has been suspended. Contact support.', 403);
  const ip = getIp(req), dev = getDev(req);
  await pool.query('update users set last_ip=coalesce($1,last_ip), device_id=coalesce(nullif($2,\'\'),device_id) where id=$3', [ip || null, dev, rows[0].id]);
  res.json({ token: token(rows[0]) });
}));

app.post('/api/auth/change-password', auth(), authLimit, h(async (req, res) => {
  const cur = String(req.body.currentPassword || ''), nxt = String(req.body.newPassword || '');
  if (!cur) throw bad('Enter your current password');
  if (nxt.length < 8) throw bad('New password must be at least 8 characters');
  if (cur === nxt) throw bad('New password must be different from your current password');
  if (!(await bcrypt.compare(cur, req.user.pass_hash))) throw bad('Current password is incorrect', 401);
  await pool.query('update users set pass_hash=$1 where id=$2', [await bcrypt.hash(nxt, 10), req.user.id]);
  res.json({ ok: true });
}));

// ---------- settings & constants ----------
const FEE = parseInt(process.env.ACTIVATION_FEE || '100', 10);
const PACKAGE_DAYS = parseInt(process.env.PACKAGE_DAYS || '30', 10);
const crypto = require('crypto');
const needActive = (req, res, next) => req.user.verified === false ? res.status(403).json({ error: 'Verify your phone number first', code: 'NOT_VERIFIED' })
  : (req.user.activated || req.user.is_admin) ? next() : res.status(402).json({ error: 'Activate your account first', code: 'NOT_ACTIVATED' });

const MIN_WITHDRAW = parseInt(process.env.MIN_WITHDRAW || '250', 10);
const REFERRAL_BONUS = parseInt(process.env.REFERRAL_BONUS || '50', 10);
const BOOST_PRICE = parseInt(process.env.BOOST_PRICE || '500', 10), BOOST_DAYS = parseInt(process.env.BOOST_DAYS || '30', 10);
const BOOST_REFERRAL_BONUS = parseInt(process.env.BOOST_REFERRAL_BONUS || '60', 10);
const boostOn = u => !!u.boost_until && new Date(u.boost_until) > new Date();

const DAILY_TASK_LIMIT = parseInt(process.env.DAILY_TASK_LIMIT || '10', 10);
const BOOST_DAILY_TASK_LIMIT = parseInt(process.env.BOOST_DAILY_TASK_LIMIT || '20', 10);
// Boost levels sell ACCESS only (a higher daily task limit and a better place in the review queue). Never a daily payout.
// Level 1 is the old flat Boost (BOOST_PRICE / BOOST_DAILY_TASK_LIMIT), so members who already bought it keep exactly what they had.
// Keep this table identical to the BOOST array in index.html.
const BOOST = [{ lv: 1, price: BOOST_PRICE, tasks: BOOST_DAILY_TASK_LIMIT }, { lv: 2, price: 1000, tasks: 25 }, { lv: 3, price: 2000, tasks: 30 },
  { lv: 4, price: 3500, tasks: 35 }, { lv: 5, price: 5000, tasks: 40 }, { lv: 6, price: 7500, tasks: 50 },
  { lv: 7, price: 10000, tasks: 60 }, { lv: 8, price: 15000, tasks: 75 }, { lv: 9, price: 20000, tasks: 100 }];
const boostLv = u => boostOn(u) ? Math.min(BOOST.length, Math.max(u.boost_level || 0, 1)) : 0; // an active Boost with no level saved counts as Level 1
const limitOf = u => u.is_admin ? 999 : (boostLv(u) ? BOOST[boostLv(u) - 1].tasks : DAILY_TASK_LIMIT);
const canBuyBoost = (u, lvl) => !boostOn(u) || lvl > boostLv(u) || (lvl === boostLv(u) && new Date(u.boost_until) - Date.now() < 72 * 3600e3); // upgrade any time, renew in the last 3 days
const CHECKIN_REWARD = parseInt(process.env.CHECKIN_REWARD || '5', 10);
const CHECKIN_DAY7_BONUS = parseInt(process.env.CHECKIN_DAY7_BONUS || '20', 10);

const WCOL = { main: 'balance', ai: 'w_ai', hotel: 'w_hotel', surveys: 'w_surveys', youtube: 'w_youtube' };
const CAT_WALLET = { forex: 'main', ai: 'ai', hotel: 'hotel' };
const UNLOCK_PCT = parseInt(process.env.UNLOCK_PCT || '0', 10);
const PAYBILL = process.env.PAYBILL_NUMBER && process.env.PAYBILL_ACCOUNT ? { number: process.env.PAYBILL_NUMBER, account: process.env.PAYBILL_ACCOUNT } : null;
const payMode = () => process.env.PAY_MODE === 'paybill' && PAYBILL ? 'paybill' : process.env.PAY_MODE === 'daraja' ? 'daraja' : darajaReady() ? 'daraja' : PAYBILL ? 'paybill' : 'daraja';

const WEEKLY_BONUS = parseInt(process.env.WEEKLY_BONUS || '500', 10), WEEKLY_TARGET = parseInt(process.env.WEEKLY_TARGET || '50', 10);
const LEADERBOARD_PRIZE = parseInt(process.env.LEADERBOARD_PRIZE || '100', 10);
const lastPayoutEnd = (now = Date.now()) => {
  const e = new Date(now + 3 * 3600e3);
  const sun = Date.UTC(e.getUTCFullYear(), e.getUTCMonth(), e.getUTCDate() - e.getUTCDay(), 22, 0, 0);
  return (sun > e.getTime() ? sun - 7 * 864e5 : sun) - 3 * 3600e3;
};

const SPIN_ON = process.env.SPIN_ENABLED !== 'false';
const SPIN = [{ label: 'Try again', prize: 0, w: 40 }, { label: 'KES 5', prize: 5, w: 30 }, { label: 'KES 10', prize: 10, w: 20 }, { label: 'KES 20', prize: 20, w: 8 }, { label: 'KES 50', prize: 50, w: 2 }];
const otpHash = (code, phone, purpose) => crypto.createHmac('sha256', SECRET).update(code + '|' + phone + '|' + purpose).digest('hex');
async function sendSms(to, message) {
  const base = process.env.AT_ENV === 'sandbox' ? 'https://api.sandbox.africastalking.com' : 'https://api.africastalking.com';
  const body = new URLSearchParams({ username: process.env.AT_USERNAME, to: '+' + to, message });
  if (process.env.AT_SENDER_ID) body.set('from', process.env.AT_SENDER_ID);
  const r = await fetch(base + '/version1/messaging', { method: 'POST', body, signal: AbortSignal.timeout(20000),
    headers: { apiKey: process.env.AT_API_KEY, Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' } });
  const j = await r.json().catch(() => ({}));
  const rec = j.SMSMessageData && j.SMSMessageData.Recipients && j.SMSMessageData.Recipients[0];
  if (!r.ok || !rec || !/success/i.test(rec.status || '')) { console.error('SMS error', r.status, JSON.stringify(j).slice(0, 300)); throw bad('Couldn’t send the code. Try again shortly.', 502); }
}
async function issueOtp(phone, purpose) {
  if (OTP_MODE === 'off') return;
  const last = (await pool.query('select created_at from otps where phone=$1 and purpose=$2 order by id desc limit 1', [phone, purpose])).rows[0];
  if (last && Date.now() - new Date(last.created_at) < 60000) throw bad('Please wait a minute before asking for another code', 429);
  const n = (await pool.query(`select count(*)::int c from otps where phone=$1 and created_at > now() - interval '1 hour'`, [phone])).rows[0].c;
  if (n >= 5) throw bad('Too many codes requested. Try again later.', 429);
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  await pool.query(`insert into otps(phone,purpose,code_hash,expires_at) values($1,$2,$3,now()+interval '10 minutes')`, [phone, purpose, otpHash(code, phone, purpose)]);
  if (OTP_MODE === 'log') console.log('TEST OTP for', phone, purpose, code);
  else await sendSms(phone, 'Your Taskora code is ' + code + '. It expires in 10 minutes. Never share it.');
}
async function checkOtp(phone, purpose, code) {
  const o = (await pool.query(`select * from otps where phone=$1 and purpose=$2 and not used and expires_at>now() order by id desc limit 1`, [phone, purpose])).rows[0];
  if (!o || o.attempts >= 5 || !/^\d{6}$/.test(code)) return false;
  const a = Buffer.from(otpHash(code, phone, purpose)), b = Buffer.from(o.code_hash);
  const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  await pool.query(ok ? 'update otps set used=true where id=$1' : 'update otps set attempts=attempts+1 where id=$1', [o.id]);
  return ok;
}
const cbSecret = crypto.createHmac('sha256', SECRET).update('mpesa-callback').digest('hex').slice(0, 32);
const darajaReady = () => ['DARAJA_CONSUMER_KEY', 'DARAJA_CONSUMER_SECRET', 'DARAJA_SHORTCODE', 'DARAJA_PASSKEY', 'BASE_URL'].every(k => process.env[k]);
const mBase = () => process.env.DARAJA_ENV === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke';
const stamp = () => new Date().toLocaleString('sv-SE', { timeZone: 'Africa/Nairobi' }).replace(/\D/g, '');
const normPhone = p => { const d = String(p).replace(/\D/g, ''); return d.startsWith('254') ? d : '254' + d.replace(/^0/, ''); };
async function darajaPost(reqPath, body) {
  const tr = await fetch(mBase() + '/oauth/v1/generate?grant_type=client_credentials', {
    headers: { Authorization: 'Basic ' + Buffer.from(process.env.DARAJA_CONSUMER_KEY + ':' + process.env.DARAJA_CONSUMER_SECRET).toString('base64') }, signal: AbortSignal.timeout(20000) });
  const t = (await tr.json().catch(() => ({}))).access_token;
  if (!t) throw bad('Payment service is unavailable. Try again shortly.', 502);
  const r = await fetch(mBase() + reqPath, { method: 'POST', headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(25000) });
  return r.json().catch(() => ({}));
}
const stkAuth = () => { const ts = stamp(); return { BusinessShortCode: process.env.DARAJA_SHORTCODE, Timestamp: ts,
  Password: Buffer.from(process.env.DARAJA_SHORTCODE + process.env.DARAJA_PASSKEY + ts).toString('base64') }; };

async function noDoublePush(uid, purpose) {
  if ((await pool.query(`select 1 from payments where user_id=$1 and purpose=$2 and status='Pending' and created_at > now() - interval '90 seconds'`, [uid, purpose])).rowCount)
    throw bad('A payment request is already on your phone. Finish it, or wait a minute and try again.', 429);
}
async function grantPurchase(c, p) {
  if (p.purpose === 'game') { await playGame(c, p); return; }
  if (p.purpose === 'boost') {
    const lvl = Math.min(BOOST.length, Math.max(parseInt(p.level, 10) || 1, 1));
    await c.query('update users set boost_until=greatest(coalesce(boost_until,now()),now())+make_interval(days => $2::int), boost_level=$3 where id=$1', [p.user_id, BOOST_DAYS, lvl]);
    await notify(c, p.user_id, 'payment', 'Payment confirmed', `Taskora Boost Level ${lvl} is active for ${BOOST_DAYS} days!`);
  } else if (p.purpose === 'package') {
    await c.query('update users set activated=true, package=$2, package_until=now()+make_interval(days => $3::int) where id=$1', [p.user_id, p.package, PACKAGE_DAYS]);
    await notify(c, p.user_id, 'payment', 'Payment confirmed', `Your ${p.package} survey package is active for ${PACKAGE_DAYS} days.`);
  } else if (p.purpose === 'video') {
    await c.query('insert into video_claims(user_id,video_id) values($1,$2) on conflict (user_id,video_id) do nothing', [p.user_id, p.video_id]);
    await notify(c, p.user_id, 'payment', 'Payment confirmed', 'Your video task has been unlocked.');
  } else if ((await c.query('update users set activated=true, activated_at=now(), spin_available=$2 where id=$1 and not activated returning id', [p.user_id, SPIN_ON])).rowCount) {
    await notify(c, p.user_id, 'payment', 'Payment confirmed', 'Your Taskora account is now active!');
    await payReferrer(c, p.user_id);
  }
}
async function activateFor(c, paymentId, receipt) {
  const p = (await c.query(`update payments set status='Success', receipt=$2 where id=$1 and status<>'Success' returning id,user_id,purpose,package,video_id,amount,level`, [paymentId, receipt || null])).rows[0];
  if (p) await grantPurchase(c, p);
}

app.post('/api/activation/pay', auth(), rateLimit({ windowMs: 60 * 1000, max: 5 }), h(async (req, res) => {
  if (req.user.verified === false) throw bad('Verify your phone number first', 403);
  if (req.user.activated) throw bad('Your account is already active');
  if (!phoneOk(req.body.phone)) throw bad('Enter a valid M-Pesa number like 0712345678');
  if (!darajaReady()) throw bad('Online payment isn’t set up yet. Please contact support.', 503);
  await noDoublePush(req.user.id, 'activation');
  const phone = normPhone(req.body.phone);
  const r = await darajaPost('/mpesa/stkpush/v1/processrequest', { ...stkAuth(),
    TransactionType: process.env.DARAJA_TRANSACTION_TYPE || 'CustomerPayBillOnline', Amount: FEE, PartyA: phone,
    PartyB: process.env.DARAJA_PARTYB || process.env.DARAJA_SHORTCODE, PhoneNumber: phone,
    CallBackURL: process.env.BASE_URL.replace(/\/$/, '') + '/api/pay/hook/' + cbSecret, AccountReference: 'Taskora', TransactionDesc: 'Account activation' });
  if (r.ResponseCode !== '0') { console.error('STK push error', r); throw bad('Couldn’t start the payment. Check the number and try again.' + (process.env.DARAJA_ENV === 'production' ? '' : ' [Safaricom: ' + (r.errorMessage || r.ResponseDescription || 'no details') + ']'), 502); }
  await pool.query('insert into payments(user_id,phone,amount,checkout_id) values($1,$2,$3,$4)', [req.user.id, phone, FEE, r.CheckoutRequestID]);
  res.json({ ok: true });
}));

app.get('/api/activation/status', auth(), h(async (req, res) => {
  if (req.user.activated) return res.json({ activated: true });
  const p = (await pool.query("select * from payments where user_id=$1 and coalesce(purpose,'activation')='activation' order by id desc limit 1", [req.user.id])).rows[0];
  if (p && await settle(p).then(st => (p.status = st)) === 'Success') return res.json({ activated: true });
  res.json({ activated: false, status: p ? p.status : 'None', message: p && p.status === 'Failed' ? 'The payment was cancelled or failed. Please try again.' : undefined });
}));

app.post('/api/pay/hook/:secret', h(async (req, res) => {
  const a = Buffer.from(req.params.secret), b = Buffer.from(cbSecret);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw bad('Not found', 404);
  const cb = req.body && req.body.Body && req.body.Body.stkCallback;
  if (cb && cb.CheckoutRequestID) {
    const items = Object.fromEntries(((cb.CallbackMetadata && cb.CallbackMetadata.Item) || []).map(i => [i.Name, i.Value]));
    try {
      await withTx(async c => {
        const p = (await c.query(`select * from payments where checkout_id=$1 and status<>'Success' for update`, [cb.CheckoutRequestID])).rows[0];
        if (!p || String(cb.ResultCode) === '4999') return;
        if (cb.ResultCode === 0 && Number(items.Amount) >= p.amount) await activateFor(c, p.id, items.MpesaReceiptNumber);
        else await c.query(`update payments set status='Failed', note=$2 where id=$1`, [p.id, String(cb.ResultDesc || 'Amount mismatch').slice(0, 200)]);
      });
    } catch (e) { console.error('callback error', e); }
  }
  res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
}));

// ---------- public payment proof endpoint ----------
app.get('/api/public/payouts', h(async (req, res) => {
  const { rows } = await pool.query(`select split_part(trim(u.name), ' ', 1) as first_name, w.amount, w.wallet, w.created_at
    from withdrawals w join users u on u.id=w.user_id where w.status='Paid' order by w.id desc limit 25`);
  res.json(rows.map(r => ({
    firstName: r.first_name ? r.first_name[0].toUpperCase() + r.first_name.slice(1).toLowerCase() : 'Member',
    amount: r.amount,
    wallet: r.wallet || 'main',
    createdAt: r.created_at
  })));
}));

// ---------- member routes ----------
const tasksDoneToday = (c, uid) => c.query(`select count(*)::int c from submissions where user_id=$1 and (created_at at time zone 'Africa/Nairobi')::date=(now() at time zone 'Africa/Nairobi')::date`, [uid]).then(r => r.rows[0].c);

app.get('/api/me', auth(), h(async (req, res) => {
  const u = req.user;
  const ip = getIp(req), dev = getDev(req);
  if (ip || dev) pool.query('update users set last_ip=coalesce($1,last_ip), device_id=coalesce(nullif($2,\'\'),device_id) where id=$3', [ip || null, dev, u.id]).catch(() => {});

  const [d, r, lf, iv, wk, mp, tToday, chkToday, unreadN] = await Promise.all([
    pool.query("select count(*)::int c from submissions where user_id=$1 and status='Approved'", [u.id]),
    pool.query('select count(*)::int c from users where referred_by=$1 and ref_paid', [u.id]),
    pool.query('select coalesce(sum(amount),0)::int s from txs where user_id=$1 and amount>0', [u.id]),
    pool.query('select count(*)::int c from users where referred_by=$1', [u.id]),
    pool.query('select count(*)::int c from users where referred_by=$1 and ref_paid and activated_at >= $2', [u.id, new Date(lastPayoutEnd())]),
    pool.query(`select purpose,package,video_id,level from manual_payments where user_id=$1 and status='Pending'`, [u.id]),
    tasksDoneToday(pool, u.id),
    pool.query(`select (last_checkin_date = (now() at time zone 'Africa/Nairobi')::date) as done from users where id=$1`, [u.id]),
    pool.query('select count(*)::int c from notifications where user_id=$1 and not is_read', [u.id])
  ]);
  const refs = r.rows[0].c, [tier, next] = tierOf(refs);
  const isBoost = boostOn(u);
  const taskLimit = limitOf(u);
  res.json({ id: u.id, name: u.name, email: u.email, username: u.username, phone: u.phone, isAdmin: u.is_admin, isStaff: !!u.is_staff, announcement: ANNOUNCEMENT, activated: u.activated, activationFee: FEE, verified: u.verified !== false, spin: !!u.spin_available && SPIN_ON, spinSegments: SPIN.map(x => ({ label: x.label, w: x.w })), minWithdraw: MIN_WITHDRAW, unlockPct: UNLOCK_PCT, mainPct: Math.min(100, Math.floor(u.balance * 100 / MIN_WITHDRAW)),
    wallets: { main: u.balance, ai: u.w_ai, hotel: u.w_hotel, surveys: u.w_surveys, youtube: u.w_youtube },
    boost: isBoost, boostLevel: boostLv(u), boostLevels: BOOST, boostUntil: u.boost_until, boostPrice: BOOST_PRICE, boostDays: BOOST_DAYS, boostRefBonus: BOOST_REFERRAL_BONUS,
    package: u.package, packageUntil: u.package_until,
    tasksToday: tToday, taskLimit,
    checkedInToday: !!chkToday.rows[0]?.done, checkinStreak: u.checkin_streak || 0, checkinReward: CHECKIN_REWARD, checkinDay7Bonus: CHECKIN_DAY7_BONUS,
    unreadNotifications: unreadN.rows[0].c,
    needUsername: !u.username, needTerms: u.terms_version !== TERMS_VERSION,
    leaderboardPrize: LEADERBOARD_PRIZE,
    payMode: payMode(), paybill: payMode() === 'paybill' ? PAYBILL : null, pendingManual: mp.rows, invites: iv.rows[0].c, weekCount: wk.rows[0].c, weeklyTarget: WEEKLY_TARGET, weeklyBonus: WEEKLY_BONUS, balance: u.balance, pending: u.pending,
    done: d.rows[0].c, lifetime: lf.rows[0].s, refs, refReward: refs * REFERRAL_BONUS, referralBonus: REFERRAL_BONUS, tier, nextTier: next, code: u.code,
    link: (process.env.BASE_URL || '') + '/?ref=' + u.code });
}));

// ---------- notifications ----------
app.get('/api/notifications', auth(), h(async (req, res) => {
  const rows = (await pool.query('select id,type,title,body,is_read,created_at from notifications where user_id=$1 order by id desc limit 40', [req.user.id])).rows;
  res.json(rows);
}));
app.post('/api/notifications/read', auth(), h(async (req, res) => {
  await pool.query('update notifications set is_read=true where user_id=$1 and not is_read', [req.user.id]);
  res.json({ ok: true });
}));

// ---------- daily check-in ----------
app.post('/api/checkin', auth(), needActive, actLimit, h(async (req, res) => {
  const out = await withTx(async c => {
    const u = (await c.query(`select id, checkin_streak, last_checkin_date,
      (now() at time zone 'Africa/Nairobi')::date as today,
      ((now() at time zone 'Africa/Nairobi')::date - interval '1 day')::date as yesterday
      from users where id=$1 for update`, [req.user.id])).rows[0];
    const lastStr = u.last_checkin_date ? new Date(u.last_checkin_date).toISOString().slice(0, 10) : null;
    const todayStr = new Date(u.today).toISOString().slice(0, 10);
    const yestStr = new Date(u.yesterday).toISOString().slice(0, 10);
    if (lastStr === todayStr) throw bad('You have already checked in today. Come back tomorrow!');
    const nextStreak = lastStr === yestStr ? (u.checkin_streak || 0) + 1 : 1;
    const bonus = nextStreak % 7 === 0 ? CHECKIN_DAY7_BONUS : 0;
    const total = CHECKIN_REWARD + bonus;
    await c.query(`update users set checkin_streak=$1, last_checkin_date=(now() at time zone 'Africa/Nairobi')::date, balance=balance+$2 where id=$3`, [nextStreak, total, req.user.id]);
    await log(c, req.user.id, bonus > 0 ? `Daily check-in (Day ${nextStreak} streak bonus!)` : `Daily check-in (Day ${nextStreak})`, total);
    return { streak: nextStreak, reward: total, day7Bonus: bonus > 0 };
  });
  res.json(out);
}));

// ---------- weekly referral leaderboard ----------
app.get('/api/leaderboard', auth(), h(async (req, res) => {
  const start = new Date(lastPayoutEnd());
  const { rows } = await pool.query(`select u.id, split_part(trim(u.name), ' ', 1) as first_name, u.username, count(*)::int as refs
    from users r join users u on u.id=r.referred_by
    where r.ref_paid and r.activated_at >= $1 and not u.suspended
    group by u.id, u.name, u.username
    order by refs desc, min(r.activated_at) asc limit 10`, [start]);
  const lastWinner = (await pool.query(`select split_part(trim(u.name), ' ', 1) as first_name, u.username, p.amount, p.window_end
    from leaderboard_prizes p join users u on u.id=p.user_id order by p.window_end desc limit 1`)).rows[0] || null;
  res.json({
    prize: LEADERBOARD_PRIZE,
    weekStart: start,
    leaders: rows.map((r, i) => ({ rank: i + 1, firstName: r.first_name || 'Member', username: r.username, refs: r.refs, isMe: r.id === req.user.id })),
    lastWinner
  });
}));

app.get('/api/tasks', auth(), needActive, h(async (req, res) => {
  const { rows } = await pool.query(`select id,title,description,reward,minutes,icon,category,boost_only from tasks t where active
    and not exists(select 1 from submissions s where s.task_id=t.id and s.user_id=$1) and (not coalesce(boost_only,false) or $2) order by id`, [req.user.id, boostOn(req.user)]);
  res.json(rows);
}));

app.post('/api/tasks/:id/submit', auth(), needActive, actLimit, h(async (req, res) => {
  const answer = String(req.body.answer || '').slice(0, 2000);
  await withTx(async c => {
    await c.query('select id from users where id=$1 for update', [req.user.id]);
    const limit = limitOf(req.user);
    if (await tasksDoneToday(c, req.user.id) >= limit)
      throw bad(`You have reached today's limit of ${limit} tasks. Come back tomorrow${boostOn(req.user) ? '' : ' or upgrade to Boost for more daily tasks'}.`);
    const t = (await c.query('select * from tasks where id=$1 and active', [req.params.id])).rows[0];
    if (!t) throw bad('Task not found', 404);
    if (t.boost_only && !boostOn(req.user)) throw bad('This task is only for Boost members', 403);
    try { await c.query('insert into submissions(user_id,task_id,answer,reward_snapshot) values($1,$2,$3,$4)', [req.user.id, t.id, answer, t.reward]); }
    catch (e) { if (e.code === '23505') throw bad('You already did this task', 409); throw e; }
    await c.query('update users set pending=pending+$1 where id=$2', [t.reward, req.user.id]);
  });
  res.json({ ok: true });
}));

app.get('/api/submissions', auth(), h(async (req, res) => {
  res.json((await pool.query(`select s.id,t.title,coalesce(s.reward_snapshot,t.reward) as reward,s.status,s.reject_reason,s.created_at from submissions s join tasks t on t.id=s.task_id
    where s.user_id=$1 order by s.id desc`, [req.user.id])).rows);
}));

app.get('/api/transactions', auth(), h(async (req, res) => {
  res.json((await pool.query('select text,amount,created_at from txs where user_id=$1 order by id desc limit 50', [req.user.id])).rows);
}));

app.post('/api/withdrawals', auth(), needActive, actLimit, h(async (req, res) => {
  const amount = parseInt(req.body.amount, 10), phone = String(req.body.phone || '').trim();
  const wallet = req.body.wallet || 'main', col = WCOL[wallet];
  if (!col) throw bad('Choose a wallet');
  if (!phoneOk(phone)) throw bad('Enter a valid M-Pesa number');
  if (!(amount >= MIN_WITHDRAW)) throw bad('Minimum withdrawal is KES ' + MIN_WITHDRAW);
  await withTx(async c => {
    const u = (await c.query('select id, balance, created_at, signup_ip, last_ip, device_id from users where id=$1 for update', [req.user.id])).rows[0];
    if (wallet !== 'main' && u.balance * 100 < MIN_WITHDRAW * UNLOCK_PCT)
      throw bad('Your Main wallet must reach ' + UNLOCK_PCT + '% (KES ' + Math.ceil(MIN_WITHDRAW * UNLOCK_PCT / 100) + ') before you can withdraw from this wallet.');
    const ok = await c.query(`update users set ${col}=${col}-$1 where id=$2 and ${col}>=$1 returning id`, [amount, req.user.id]);
    if (!ok.rowCount) throw bad('Amount is more than your balance in this wallet');

    const flags = [];
    if (Date.now() - new Date(u.created_at).getTime() < 24 * 3600e3) flags.push('New account (<24h)');
    const ip = getIp(req) || u.last_ip || u.signup_ip;
    if (ip) {
      const ipCnt = (await c.query('select count(*)::int c from users where id<>$1 and (signup_ip=$2 or last_ip=$2)', [u.id, ip])).rows[0].c;
      if (ipCnt > 0) flags.push(`Shared IP (${ipCnt + 1} accounts)`);
    }
    if (u.device_id) {
      const devCnt = (await c.query('select count(*)::int c from users where id<>$1 and device_id=$2', [u.id, u.device_id])).rows[0].c;
      if (devCnt > 0) flags.push(`Shared device (${devCnt + 1} accounts)`);
    }
    await c.query('insert into withdrawals(user_id,amount,phone,wallet,fraud_flag) values($1,$2,$3,$4,$5)', [req.user.id, amount, phone, wallet, flags.length ? flags.join(' · ') : null]);
    await log(c, req.user.id, 'Withdrawal request submitted (M-Pesa)', -amount);
  });
  res.json({ ok: true });
}));

app.get('/api/withdrawals', auth(), h(async (req, res) => {
  res.json((await pool.query('select amount,phone,status,created_at,wallet from withdrawals where user_id=$1 order by id desc', [req.user.id])).rows);
}));

// ---------- OTP, password reset, manual pay, spin ----------
app.post('/api/otp/verify', auth(), authLimit, h(async (req, res) => {
  if (req.user.verified !== false) return res.json({ ok: true });
  if (!(await checkOtp(normPhone(req.user.phone), 'signup', String(req.body.code || '').trim()))) throw bad('That code is wrong or has expired');
  await pool.query('update users set verified=true where id=$1', [req.user.id]);
  res.json({ ok: true });
}));
app.post('/api/otp/resend', auth(), h(async (req, res) => {
  if (req.user.verified !== false) return res.json({ ok: true });
  await issueOtp(normPhone(req.user.phone), 'signup');
  res.json({ ok: true });
}));
app.post('/api/auth/forgot', authLimit, h(async (req, res) => {
  if (OTP_MODE === 'off') throw bad('Password reset by SMS isn’t available yet. Please contact support.', 503);
  if (!phoneOk(req.body.phone || '')) throw bad('Enter the phone number you registered with');
  const norm = normPhone(req.body.phone);
  const u = (await pool.query('select id from users where phone=$1 or phone=$2', [norm, '0' + norm.slice(3)])).rows[0];
  if (u) { try { await issueOtp(norm, 'reset'); } catch (e) { if (e.status === 429) throw e; console.error('OTP send failed:', e.message); } }
  res.json({ ok: true });
}));
app.post('/api/auth/reset', authLimit, h(async (req, res) => {
  const { phone, code, password } = req.body;
  if (!phoneOk(phone || '')) throw bad('Enter your phone number');
  if ((password || '').length < 8) throw bad('Password must be at least 8 characters');
  const norm = normPhone(phone);
  if (!(await checkOtp(norm, 'reset', String(code || '').trim()))) throw bad('That code is wrong or has expired');
  const r = await pool.query('update users set pass_hash=$1 where phone=$2 or phone=$3', [await bcrypt.hash(password, 10), norm, '0' + norm.slice(3)]);
  if (!r.rowCount) throw bad('That code is wrong or has expired');
  res.json({ ok: true });
}));
app.post('/api/manual-pay', auth(), rateLimit({ windowMs: 60 * 1000, max: 6 }), h(async (req, res) => {
  const u = req.user;
  if (u.verified === false) throw bad('Verify your phone number first', 403);
  const code = String(req.body.code || '').replace(/\s/g, '').toUpperCase();
  if (!/^[A-Z0-9]{10}$/.test(code)) throw bad('Enter the 10-character M-Pesa confirmation code from your SMS, for example SLK1A2B3C4');
  const purpose = req.body.purpose || 'activation';
  let amount, pkg = null, vid = null, lvl = null;
  if (purpose === 'activation') { if (u.activated) throw bad('Your account is already active'); amount = FEE; }
  else {
    if (!(u.activated || u.is_admin)) throw bad('Activate your account first', 402);
    if (purpose === 'package') {
      const pk = PACKAGES[req.body.package];
      if (!pk) throw bad('Choose a package');
      if (pkgOf(u)) throw bad('You already have an active package');
      amount = pk.price; pkg = req.body.package;
    } else if (purpose === 'video') {
      vid = parseInt(req.body.videoId, 10);
      const v = (await pool.query('select * from videos where id=$1 and active', [vid])).rows[0];
      if (!v) throw bad('Video not available', 404);
      if ((await pool.query('select 1 from video_claims where user_id=$1 and video_id=$2', [u.id, vid])).rowCount) throw bad('You already unlocked this video', 409);
      if (v.slots != null) {
        const n = (await pool.query(`select (select count(*) from video_claims where video_id=$1) + (select count(*) from manual_payments where purpose='video' and video_id=$1 and status='Pending') as n`, [vid])).rows[0].n;
        if (Number(n) >= v.slots) throw bad('This video is full. Try another one.', 409);
      }
      amount = v.unlock_fee;
    } else if (purpose === 'boost') {
      lvl = parseInt(req.body.level, 10) || 1;
      if (!BOOST[lvl - 1]) throw bad('Choose a Boost level');
      if (!canBuyBoost(u, lvl)) throw bad('You already have this Boost level or a higher one. You can upgrade, or renew in the last 3 days.');
      amount = BOOST[lvl - 1].price;
    } else throw bad('Unknown payment type');
  }
  if ((await pool.query(`select 1 from manual_payments where user_id=$1 and purpose=$2 and coalesce(package,'')=coalesce($3,'') and coalesce(video_id,0)=coalesce($4,0) and coalesce(level,0)=coalesce($5,0) and status='Pending'`, [u.id, purpose, pkg, vid, lvl])).rowCount)
    throw bad('You already sent a code for this. Please wait while we confirm it.');
  await pool.query(`delete from manual_payments where code=$1 and user_id=$2 and status='Rejected'`, [code, u.id]);
  try { await pool.query('insert into manual_payments(user_id,purpose,package,video_id,level,amount,code,phone) values($1,$2,$3,$4,$5,$6,$7,$8)', [u.id, purpose, pkg, vid, lvl, amount, code, u.phone]); }
  catch (e) { if (e.code === '23505') throw bad('That code has already been used', 409); throw e; }
  res.json({ ok: true });
}));

app.post('/api/spin', auth(), needActive, h(async (req, res) => {
  const out = await withTx(async c => {
    if (!(await c.query('update users set spin_available=false where id=$1 and spin_available returning id', [req.user.id])).rowCount) throw bad('No free spin available');
    let r = crypto.randomInt(0, 100), i = 0;
    for (; i < SPIN.length - 1; i++) { if (r < SPIN[i].w) break; r -= SPIN[i].w; }
    if (SPIN[i].prize > 0) { await c.query('update users set balance=balance+$1 where id=$2', [SPIN[i].prize, req.user.id]); await log(c, req.user.id, 'Free spin bonus', SPIN[i].prize); }
    return { index: i, prize: SPIN[i].prize };
  });
  res.json(out);
}));

// ---------- survey packages and surveys ----------
const PACKAGES = { Bronze: { price: 500, daily: 3 }, Silver: { price: 1000, daily: 6 }, Gold: { price: 1500, daily: 9 }, Platinum: { price: 2000, daily: 12 } };
const pkgOf = u => (u.package && u.package_until && new Date(u.package_until) > new Date() && PACKAGES[u.package]) ? { name: u.package, until: u.package_until, daily: PACKAGES[u.package].daily } : null;
const effPkg = u => pkgOf(u) || (u.is_admin ? { name: 'Admin', until: new Date(Date.now() + 365 * 864e5), daily: 99 } : null);
const needPackage = (req, res, next) => (req.pkg = effPkg(req.user)) ? next() : res.status(402).json({ error: 'Buy a survey package first', code: 'NO_PACKAGE' });
const usedToday = (c, uid) => c.query(`select count(*)::int c from survey_responses where user_id=$1 and (created_at at time zone 'Africa/Nairobi')::date=(now() at time zone 'Africa/Nairobi')::date`, [uid]).then(r => r.rows[0].c);
async function stkPush(phone, amount, desc) {
  const r = await darajaPost('/mpesa/stkpush/v1/processrequest', { ...stkAuth(),
    TransactionType: process.env.DARAJA_TRANSACTION_TYPE || 'CustomerPayBillOnline', Amount: amount, PartyA: phone,
    PartyB: process.env.DARAJA_PARTYB || process.env.DARAJA_SHORTCODE, PhoneNumber: phone,
    CallBackURL: process.env.BASE_URL.replace(/\/$/, '') + '/api/pay/hook/' + cbSecret, AccountReference: 'Taskora', TransactionDesc: desc });
  if (r.ResponseCode !== '0') { console.error('STK push error', r); throw bad('Couldn’t start the payment. Check the number and try again.' + (process.env.DARAJA_ENV === 'production' ? '' : ' [Safaricom: ' + (r.errorMessage || r.ResponseDescription || 'no details') + ']'), 502); }
  return r.CheckoutRequestID;
}

app.get('/api/surveys', auth(), needActive, h(async (req, res) => {
  const pkg = effPkg(req.user);
  const list = pkg ? (await pool.query(`select s.id,s.title,s.description,s.reward,jsonb_array_length(s.questions)::int as count from surveys s
    where s.active and not exists(select 1 from survey_responses r where r.survey_id=s.id and r.user_id=$1) order by s.id`, [req.user.id])).rows : [];
  res.json({ package: pkg && pkg.name, until: pkg && pkg.until, daily: pkg ? pkg.daily : 0, used: await usedToday(pool, req.user.id), surveys: list,
    packages: Object.entries(PACKAGES).map(([name, p]) => ({ name, price: p.price, daily: p.daily })), days: PACKAGE_DAYS });
}));

app.get('/api/surveys/:id', auth(), needActive, needPackage, h(async (req, res) => {
  const s = (await pool.query('select id,title,description,reward,questions from surveys where id=$1 and active', [req.params.id])).rows[0];
  if (!s) throw bad('Survey not found', 404);
  res.json(s);
}));

app.post('/api/surveys/:id/submit', auth(), needActive, actLimit, needPackage, h(async (req, res) => {
  const answers = Array.isArray(req.body.answers) ? req.body.answers.map(a => String(a || '').trim().slice(0, 1000)) : [];
  await withTx(async c => {
    await c.query('select id from users where id=$1 for update', [req.user.id]);
    const s = (await c.query('select * from surveys where id=$1 and active', [req.params.id])).rows[0];
    if (!s) throw bad('Survey not found', 404);
    if (answers.length !== s.questions.length || answers.some(a => !a)) throw bad('Please answer every question');
    if (await usedToday(c, req.user.id) >= req.pkg.daily) throw bad('You have reached today’s limit for your package. Come back tomorrow.');
    try { await c.query('insert into survey_responses(user_id,survey_id,answers,reward_snapshot) values($1,$2,$3,$4)', [req.user.id, s.id, JSON.stringify(answers), s.reward]); }
    catch (e) { if (e.code === '23505') throw bad('You already answered this survey', 409); throw e; }
    await c.query('update users set pending=pending+$1 where id=$2', [s.reward, req.user.id]);
  });
  res.json({ ok: true });
}));

app.post('/api/packages/buy', auth(), needActive, rateLimit({ windowMs: 60 * 1000, max: 5 }), h(async (req, res) => {
  const pk = PACKAGES[req.body.package];
  if (!pk) throw bad('Choose a package');
  if (pkgOf(req.user)) throw bad('You already have an active package');
  if (!phoneOk(req.body.phone)) throw bad('Enter a valid M-Pesa number like 0712345678');
  if (!darajaReady()) throw bad('Online payment isn’t set up yet. Please contact support.', 503);
  await noDoublePush(req.user.id, 'package');
  const phone = normPhone(req.body.phone);
  const checkout = await stkPush(phone, pk.price, req.body.package + ' package');
  await pool.query('insert into payments(user_id,phone,amount,checkout_id,purpose,package) values($1,$2,$3,$4,$5,$6)', [req.user.id, phone, pk.price, checkout, 'package', req.body.package]);
  res.json({ ok: true });
}));

app.get('/api/packages/status', auth(), h(async (req, res) => {
  if (pkgOf(req.user)) return res.json({ active: true });
  const p = (await pool.query(`select * from payments where user_id=$1 and purpose='package' order by id desc limit 1`, [req.user.id])).rows[0];
  if (p && await settle(p).then(st => (p.status = st)) === 'Success') return res.json({ active: true });
  res.json({ active: false, status: p ? p.status : 'None', message: p && p.status === 'Failed' ? 'The payment was cancelled or failed. Please try again.' : undefined });
}));

app.post('/api/boost/buy', auth(), needActive, rateLimit({ windowMs: 60 * 1000, max: 5 }), h(async (req, res) => {
  const lvl = parseInt(req.body.level, 10) || 1, b = BOOST[lvl - 1];
  if (!b) throw bad('Choose a Boost level');
  if (!canBuyBoost(req.user, lvl)) throw bad('You already have this Boost level or a higher one. You can upgrade, or renew in the last 3 days.');
  if (!phoneOk(req.body.phone)) throw bad('Enter a valid M-Pesa number like 0712345678');
  if (!darajaReady()) throw bad('Online payment isn’t set up yet. Please contact support.', 503);
  await noDoublePush(req.user.id, 'boost');
  const phone = normPhone(req.body.phone);
  const checkout = await stkPush(phone, b.price, 'Taskora Boost');
  await pool.query(`insert into payments(user_id,phone,amount,checkout_id,purpose,level) values($1,$2,$3,$4,'boost',$5)`, [req.user.id, phone, b.price, checkout, lvl]);
  res.json({ ok: true });
}));
app.get('/api/boost/status', auth(), h(async (req, res) => {
  const p = (await pool.query(`select * from payments where user_id=$1 and purpose='boost' order by id desc limit 1`, [req.user.id])).rows[0];
  const st = p ? await settle(p) : 'None';
  if (st === 'Success') return res.json({ active: true });
  res.json({ active: false, status: st, message: st === 'Failed' ? 'The payment was cancelled or failed. Please try again.' : undefined });
}));

// ---------- YouTube video tasks ----------
const ytId = u => { const m = String(u || '').match(/(?:youtu\.be\/|v=|shorts\/|embed\/)([A-Za-z0-9_-]{11})/); return m ? m[1] : null; };
async function payReferrer(c, uid) {
  const u = (await c.query('select referred_by,ref_paid from users where id=$1 for update', [uid])).rows[0];
  if (u && u.referred_by && !u.ref_paid && REFERRAL_BONUS > 0) {
    await c.query('update users set ref_paid=true where id=$1', [uid]);
    const rb = (await c.query('select boost_until from users where id=$1', [u.referred_by])).rows[0], bonus = rb && boostOn(rb) ? BOOST_REFERRAL_BONUS : REFERRAL_BONUS;
    await c.query('update users set balance=balance+$1 where id=$2', [bonus, u.referred_by]);
    await log(c, u.referred_by, 'Referral bonus: a friend you invited activated', bonus);
  }
}

async function settle(p) {
  if (p.status !== 'Pending' || Date.now() - new Date(p.created_at) < 15000 || !darajaReady() || !p.checkout_id) return p.status;
  const q = await darajaPost('/mpesa/stkpushquery/v1/query', { ...stkAuth(), CheckoutRequestID: p.checkout_id });
  if (q.ResultCode === undefined || String(q.ResultCode) === '4999') return 'Pending';
  if (String(q.ResultCode) === '0') { await withTx(c => activateFor(c, p.id, null)); return 'Success'; }
  await pool.query(`update payments set status='Failed', note=$2 where id=$1 and status='Pending'`, [p.id, String(q.ResultDesc || '').slice(0, 200)]);
  return 'Failed';
}

app.get('/api/videos', auth(), needActive, h(async (req, res) => {
  const { rows } = await pool.query(`select v.id,v.title,v.reward,v.unlock_fee,v.duration_secs,v.youtube_id,v.slots,c.status,
      (select count(*)::int from video_claims where video_id=v.id) as taken,
      greatest(0, v.duration_secs - extract(epoch from (now()-c.unlocked_at))::int) as wait_left
    from videos v left join video_claims c on c.video_id=v.id and c.user_id=$1
    where v.active or c.id is not null order by v.id desc`, [req.user.id]);
  res.json(rows.map(r => ({ id: r.id, title: r.title, reward: r.reward, unlockFee: r.unlock_fee, duration: r.duration_secs,
    status: r.status || 'Locked', waitLeft: r.status === 'Unlocked' ? r.wait_left : 0, youtubeId: r.status ? r.youtube_id : null,
    slotsLeft: r.slots == null ? null : Math.max(0, r.slots - r.taken) })));
}));

app.post('/api/videos/:id/pay', auth(), needActive, rateLimit({ windowMs: 60 * 1000, max: 5 }), h(async (req, res) => {
  if (!phoneOk(req.body.phone)) throw bad('Enter a valid M-Pesa number like 0712345678');
  if (!darajaReady()) throw bad('Online payment isn’t set up yet. Please contact support.', 503);
  await noDoublePush(req.user.id, 'video');
  const phone = normPhone(req.body.phone);
  const r = await withTx(async c => {
    const v = (await c.query('select * from videos where id=$1 and active for update', [req.params.id])).rows[0];
    if (!v) throw bad('Video not available', 404);
    if ((await c.query('select 1 from video_claims where user_id=$1 and video_id=$2', [req.user.id, v.id])).rowCount) throw bad('You already unlocked this video', 409);
    if (v.slots != null) {
      const n = (await c.query(`select (select count(*) from video_claims where video_id=$1) + (select count(*) from payments where purpose='video' and video_id=$1 and status='Pending' and created_at > now() - interval '10 minutes') as n`, [v.id])).rows[0].n;
      if (Number(n) >= v.slots) throw bad('This video is full. Try another one.', 409);
    }
    if (v.unlock_fee <= 0) { await c.query('insert into video_claims(user_id,video_id) values($1,$2)', [req.user.id, v.id]); return { free: true }; }
    const id = (await c.query(`insert into payments(user_id,phone,amount,purpose,video_id) values($1,$2,$3,'video',$4) returning id`, [req.user.id, phone, v.unlock_fee, v.id])).rows[0].id;
    return { id, fee: v.unlock_fee };
  });
  if (r.free) return res.json({ unlocked: true });
  try {
    const checkout = await stkPush(phone, r.fee, 'Video access');
    await pool.query('update payments set checkout_id=$1 where id=$2', [checkout, r.id]);
  } catch (e) { await pool.query(`update payments set status='Failed', note='STK not sent' where id=$1`, [r.id]); throw e; }
  res.json({ ok: true });
}));

app.get('/api/videos/:id/status', auth(), h(async (req, res) => {
  if ((await pool.query('select 1 from video_claims where user_id=$1 and video_id=$2', [req.user.id, req.params.id])).rowCount) return res.json({ unlocked: true });
  const p = (await pool.query(`select * from payments where user_id=$1 and purpose='video' and video_id=$2 order by id desc limit 1`, [req.user.id, req.params.id])).rows[0];
  const st = p ? await settle(p) : 'None';
  if (st === 'Success') return res.json({ unlocked: true });
  res.json({ unlocked: false, status: st, message: st === 'Failed' ? 'The payment was cancelled or failed. Please try again.' : undefined });
}));

app.post('/api/videos/:id/proof', auth(), needActive, actLimit, h(async (req, res) => {
  const comment = String(req.body.comment || '').trim().slice(0, 500), channel = String(req.body.channel || '').trim().slice(0, 100);
  if (comment.length < 5) throw bad('Paste the comment you posted on the video');
  if (channel.length < 2) throw bad('Enter your YouTube channel name');
  await withTx(async c => {
    const r = (await c.query(`select c.id,c.status,v.reward,v.duration_secs,extract(epoch from (now()-c.unlocked_at))::int as secs
      from video_claims c join videos v on v.id=c.video_id where c.user_id=$1 and c.video_id=$2 for update of c`, [req.user.id, req.params.id])).rows[0];
    if (!r) throw bad('Unlock the video first', 404);
    if (r.status !== 'Unlocked') throw bad('Proof already submitted');
    if (r.secs < r.duration_secs) throw bad('Watch the whole video first. ' + (r.duration_secs - r.secs) + ' seconds left.');
    await c.query(`update video_claims set status='Pending', comment=$1, channel=$2, reward_snapshot=$3, submitted_at=now() where id=$4`, [comment, channel, r.reward, r.id]);
    await c.query('update users set pending=pending+$1 where id=$2', [r.reward, req.user.id]);
  });
  res.json({ ok: true });
}));

// ---------- admin routes ----------
app.get('/api/admin/stats', auth(true), h(async (req, res) => {
  const [members, activeMembers, stkIn, manualIn, pendingOwed, wdPaid, flaggedUsers] = await Promise.all([
    pool.query('select count(*)::int c from users where not is_admin'),
    pool.query('select count(*)::int c from users where not is_admin and activated'),
    pool.query("select coalesce(sum(amount),0)::int s from payments where status='Success'"),
    pool.query("select coalesce(sum(amount),0)::int s from manual_payments where status='Approved'"),
    pool.query('select coalesce(sum(pending),0)::int s from users'),
    pool.query("select coalesce(sum(amount),0)::int s from withdrawals where status='Paid'"),
    pool.query(`select count(*)::int c from users u where not is_admin and (
      (u.signup_ip is not null and (select count(*) from users x where x.signup_ip=u.signup_ip or x.last_ip=u.signup_ip) > 1)
      or (u.device_id is not null and (select count(*) from users x where x.device_id=u.device_id) > 1)
    )`)
  ]);
  res.json({
    members: members.rows[0].c,
    activations: activeMembers.rows[0].c,
    moneyIn: stkIn.rows[0].s + manualIn.rows[0].s,
    pendingOwed: pendingOwed.rows[0].s,
    withdrawalsPaid: wdPaid.rows[0].s,
    flaggedAccounts: flaggedUsers.rows[0].c
  });
}));

app.get('/api/admin/audit', auth(true), h(async (req, res) => {
  res.json((await pool.query(`select a.id, coalesce(u.username, u.name, 'Admin') as admin, a.action, a.target_type, a.target_id, a.detail, a.created_at
    from audit_logs a left join users u on u.id=a.admin_id order by a.id desc limit 60`)).rows);
}));

app.get('/api/admin/fraud-clusters', auth(true), h(async (req, res) => {
  const byIp = (await pool.query(`select ip, count(*)::int as count, array_agg(username order by id) as usernames, array_agg(id order by id) as ids
    from (select id, coalesce(username, name) as username, coalesce(last_ip, signup_ip) as ip from users where not is_admin and coalesce(last_ip, signup_ip) is not null) t
    group by ip having count(*) > 1 order by count(*) desc limit 15`)).rows;
  const byDev = (await pool.query(`select device_id, count(*)::int as count, array_agg(coalesce(username, name) order by id) as usernames, array_agg(id order by id) as ids
    from users where not is_admin and device_id is not null and device_id <> ''
    group by device_id having count(*) > 1 order by count(*) desc limit 15`)).rows;
  res.json({ byIp, byDev });
}));

app.get('/api/admin/members-list', auth(true), h(async (req, res) => {
  const st = ['active', 'inactive'].includes(req.query.status) ? req.query.status : 'all';
  const q = String(req.query.q || '').trim().toLowerCase().slice(0, 40);
  const digits = q.replace(/\D/g, '').replace(/^0+/, '');
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 25, 1), 5000), offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
  const where = `not u.is_admin and ($1::text = 'all' or ($1::text = 'active' and u.activated) or ($1::text = 'inactive' and not u.activated))
    and ($2::text = '' or lower(coalesce(u.username,'')) like '%'||$2::text||'%' or lower(u.name) like '%'||$2::text||'%' or ($3::text <> '' and u.phone like '%'||$3::text||'%'))`;
  const [rows, total, counts] = await Promise.all([
    pool.query(`select u.id,u.name,u.username,u.phone,u.activated,u.suspended,u.created_at,u.activated_at,
        (u.balance+u.w_ai+u.w_hotel+u.w_surveys+u.w_youtube)::int as wallets,
        (select count(*)::int from users r where r.referred_by=u.id and r.ref_paid) as refs
      from users u where ${where} order by u.id desc limit $4::int offset $5::int`, [st, q, digits, limit, offset]),
    pool.query(`select count(*)::int c from users u where ${where}`, [st, q, digits]),
    pool.query(`select count(*)::int as "all", (count(*) filter (where activated))::int as active, (count(*) filter (where not activated))::int as inactive from users where not is_admin`)]);
  res.json({ rows: rows.rows, total: total.rows[0].c, counts: counts.rows[0] });
}));

app.get('/api/admin/cashflow', auth(true), h(async (req, res) => {
  const days = ['7', '30', '90'].includes(String(req.query.days)) ? parseInt(req.query.days, 10) : 0;
  const since = days ? new Date(Date.now() - days * 864e5) : new Date(0);
  const moneyIn = `select coalesce(purpose,'activation') as purpose, amount, created_at from payments where status='Success'
    union all select coalesce(purpose,'activation'), amount, created_at from manual_payments where status='Approved'`;
  const [inn, out, owed, pend, mem, daily, gm] = await Promise.all([
    pool.query(`select purpose, sum(amount)::int s, count(*)::int n from (${moneyIn}) x where created_at >= $1 group by purpose order by s desc`, [since]),
    pool.query(`select coalesce(sum(amount),0)::int s, count(*)::int n from withdrawals where status='Paid' and created_at >= $1`, [since]),
    pool.query(`select coalesce(sum(balance+w_ai+w_hotel+w_surveys+w_youtube),0)::int s, coalesce(sum(pending),0)::int p from users where not is_admin`),
    pool.query(`select coalesce(sum(amount),0)::int s, count(*)::int n from withdrawals where status='Processing'`),
    pool.query(`select (count(*) filter (where created_at >= $1))::int joined, (count(*) filter (where activated_at >= $1))::int activated from users where not is_admin`, [since]),
    pool.query(`select to_char(g.d::date,'YYYY-MM-DD') as day,
        coalesce((select sum(amount) from (${moneyIn}) p where (p.created_at at time zone 'Africa/Nairobi')::date = g.d::date),0)::int as money_in,
        coalesce((select sum(amount) from withdrawals w where w.status='Paid' and (w.created_at at time zone 'Africa/Nairobi')::date = g.d::date),0)::int as money_out
      from generate_series((now() at time zone 'Africa/Nairobi')::date - 13, (now() at time zone 'Africa/Nairobi')::date, interval '1 day') as g(d) order by g.d desc`),
    pool.query(`select coalesce(sum(stake),0)::int staked, coalesce(sum(prize),0)::int paid from game_spins where created_at >= $1`, [since]).catch(() => ({ rows: [{ staked: 0, paid: 0 }] }))]);
  const totalIn = inn.rows.reduce((a, r) => a + r.s, 0);
  res.json({ days, moneyIn: totalIn, byPurpose: inn.rows, moneyOut: out.rows[0].s, withdrawalsPaid: out.rows[0].n, net: totalIn - out.rows[0].s,
    walletsOwed: owed.rows[0].s, pendingRewards: owed.rows[0].p, unpaidWithdrawals: pend.rows[0].s, unpaidCount: pend.rows[0].n,
    joined: mem.rows[0].joined, activated: mem.rows[0].activated, daily: daily.rows, game: gm.rows[0] });
}));

app.get('/api/admin/member-search', auth(true), h(async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  if (!q) return res.json([]);
  const digits = q.replace(/\D/g, '');
  const { rows } = await pool.query(`select id, name, username, email, phone, activated, suspended, is_admin, balance, w_ai, w_hotel, w_surveys, w_youtube, pending, package, package_until, boost_until, signup_ip, last_ip, device_id, created_at
    from users where lower(coalesce(username,'')) like $1 or lower(name) like $1 or phone like $2 or ($3 <> '' and phone like $3)
    order by id desc limit 20`, ['%' + q + '%', '%' + q + '%', digits ? '%' + digits + '%' : '']);
  res.json(rows);
}));

app.get('/api/admin/member/:id', auth(true), h(async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const u = (await pool.query(`select id, name, username, email, phone, code, activated, suspended, is_admin, balance, w_ai, w_hotel, w_surveys, w_youtube, pending, package, package_until, boost_until, signup_ip, last_ip, device_id, checkin_streak, created_at from users where id=$1`, [id])).rows[0];
  if (!u) throw bad('Member not found', 404);
  const [txs, wds, subs, refs, sameIp, sameDev] = await Promise.all([
    pool.query('select text, amount, created_at from txs where user_id=$1 order by id desc limit 25', [id]),
    pool.query('select id, amount, wallet, phone, status, fraud_flag, created_at from withdrawals where user_id=$1 order by id desc limit 15', [id]),
    pool.query('select s.id, t.title, coalesce(s.reward_snapshot, t.reward) as reward, s.status, s.created_at from submissions s join tasks t on t.id=s.task_id where s.user_id=$1 order by s.id desc limit 15', [id]),
    pool.query('select count(*)::int c from users where referred_by=$1 and ref_paid', [id]),
    (u.last_ip || u.signup_ip) ? pool.query('select id, coalesce(username,name) as username from users where id<>$1 and (signup_ip=$2 or last_ip=$2)', [id, u.last_ip || u.signup_ip]) : Promise.resolve({ rows: [] }),
    u.device_id ? pool.query('select id, coalesce(username,name) as username from users where id<>$1 and device_id=$2', [id, u.device_id]) : Promise.resolve({ rows: [] })
  ]);
  res.json({ user: u, refs: refs.rows[0].c, txs: txs.rows, withdrawals: wds.rows, submissions: subs.rows, sharedIpUsers: sameIp.rows, sharedDeviceUsers: sameDev.rows });
}));

app.post('/api/admin/member/:id/suspend', auth(true), h(async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const suspend = req.body.suspend !== false;
  await withTx(async c => {
    const u = (await c.query('select id, username, name, is_admin from users where id=$1 for update', [id])).rows[0];
    if (!u) throw bad('Member not found', 404);
    if (u.is_admin) throw bad('Cannot suspend an admin account');
    await c.query('update users set suspended=$1 where id=$2', [suspend, id]);
    await audit(c, req.user.id, suspend ? 'Suspended member' : 'Unsuspended member', 'user', id, `@${u.username || u.name}`);
  });
  res.json({ ok: true });
}));

app.post('/api/admin/member/:id/fix', auth(true), h(async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { action, wallet, amount, note } = req.body;
  await withTx(async c => {
    const u = (await c.query('select * from users where id=$1 for update', [id])).rows[0];
    if (!u) throw bad('Member not found', 404);
    if (action === 'activate') {
      if (u.activated) throw bad('Member is already active');
      await c.query('update users set activated=true, activated_at=now(), spin_available=$2 where id=$1', [id, SPIN_ON]);
      await notify(c, id, 'payment', 'Payment confirmed', 'Your Taskora account has been activated.');
      await payReferrer(c, id);
      await audit(c, req.user.id, 'Activated member', 'user', id, `@${u.username || u.name}`);
    } else if (action === 'verify') {
      await c.query('update users set verified=true where id=$1', [id]);
      await audit(c, req.user.id, 'Verified phone manually', 'user', id, `@${u.username || u.name}`);
    } else if (action === 'adjust') {
      const col = WCOL[wallet || 'main'];
      const delta = parseInt(amount, 10);
      if (!col || !delta || isNaN(delta)) throw bad('Enter a valid non-zero KES amount and wallet');
      const r = await c.query(`update users set ${col}=${col}+$1 where id=$2 and ${col}+$1 >= 0 returning id`, [delta, id]);
      if (!r.rowCount) throw bad('Adjustment would make wallet balance negative');
      const reason = String(note || 'Admin wallet adjustment').trim().slice(0, 120);
      await log(c, id, reason, delta);
      await audit(c, req.user.id, `Adjusted ${wallet || 'main'} wallet (${delta > 0 ? '+' : ''}${delta} KES)`, 'user', id, `@${u.username || u.name}: ${reason}`);
    } else if (action === 'clear_pending') {
      await c.query('update users set pending=0 where id=$1', [id]);
      await audit(c, req.user.id, 'Reset pending balance to 0', 'user', id, `@${u.username || u.name}`);
    } else throw bad('Unknown fix action');
  });
  res.json({ ok: true });
}));

app.post('/api/admin/tasks', auth(true), h(async (req, res) => {
  const { title, description, reward, minutes, icon } = req.body, category = CAT_WALLET[req.body.category] ? req.body.category : 'forex';
  if (!title || !(reward > 0)) throw bad('Title and reward are required');
  const row = (await pool.query('insert into tasks(title,description,reward,minutes,icon,category,boost_only) values($1,$2,$3,$4,$5,$6,$7) returning *',
    [title, description || '', reward, minutes || 10, icon || '📋', category, req.body.boostOnly === true])).rows[0];
  await audit(pool, req.user.id, 'Added task', 'task', row.id, `${title} (KES ${reward})`);
  res.json(row);
}));

app.get('/api/admin/submissions', auth('staff'), h(async (req, res) => {
  res.json((await pool.query(`select s.id,u.name,coalesce(u.username,u.email) as email,t.title,coalesce(s.reward_snapshot,t.reward) as reward,s.answer,s.status,coalesce(u.boost_until>now(),false) as boost from submissions s
    join users u on u.id=s.user_id join tasks t on t.id=s.task_id where s.status=$1 order by (case when u.boost_until>now() then greatest(coalesce(u.boost_level,0),1) else 0 end) desc, s.id`, [req.query.status || 'Pending'])).rows);
}));

app.post('/api/admin/submissions/:id/:action', auth('staff'), h(async (req, res) => {
  const approve = req.params.action === 'approve';
  if (!approve && req.params.action !== 'reject') throw bad('Unknown action', 404);
  await withTx(async c => {
    const s = (await c.query(`select s.*,coalesce(s.reward_snapshot,t.reward) as eff_reward,t.title,t.category,u.username,u.name as uname from submissions s join tasks t on t.id=s.task_id join users u on u.id=s.user_id where s.id=$1 and s.status='Pending' for update of s`, [req.params.id])).rows[0];
    if (!s) throw bad('Submission not found or already reviewed', 404);
    if (s.user_id === req.user.id && !req.user.is_admin) throw bad('You cannot review your own work', 403);
    await c.query('update submissions set status=$1, reject_reason=$3 where id=$2', [approve ? 'Approved' : 'Rejected', s.id, approve ? null : reasonOf(req)]);
    const col = WCOL[CAT_WALLET[s.category] || 'main'];
    await c.query(`update users set pending=greatest(0,pending-$1), ${col}=${col}+$2 where id=$3`, [s.eff_reward, approve ? s.eff_reward : 0, s.user_id]);
    await log(c, s.user_id, (approve ? 'Task approved: ' : 'Task rejected: ') + s.title, approve ? s.eff_reward : 0);
    if (approve) await notify(c, s.user_id, 'task', 'Task approved', `You earned KES ${s.eff_reward} for "${s.title}".`);
    if (!approve) await notify(c, s.user_id, 'task', 'Task rejected', `"${s.title}" was not approved.` + (reasonOf(req) ? ' Reason: ' + reasonOf(req) : ''));
    await audit(c, req.user.id, approve ? 'Approved task' : 'Rejected task', 'submission', s.id, `@${s.username || s.uname} — ${s.title} (KES ${s.eff_reward})`);
  });
  res.json({ ok: true });
}));

app.get('/api/admin/withdrawals', auth(true), h(async (req, res) => {
  res.json((await pool.query(`select w.id,u.name,coalesce(u.username,u.email) as email,w.amount,w.phone,w.status,w.wallet,w.fraud_flag,coalesce(u.boost_until>now(),false) as boost from withdrawals w join users u on u.id=w.user_id
    where w.status=$1 order by (case when u.boost_until>now() then greatest(coalesce(u.boost_level,0),1) else 0 end) desc, w.id`, [req.query.status || 'Processing'])).rows);
}));

app.post('/api/admin/withdrawals/:id/:action', auth(true), h(async (req, res) => {
  const paid = req.params.action === 'paid';
  let sms = null;
  if (!paid && req.params.action !== 'reject') throw bad('Unknown action', 404);
  await withTx(async c => {
    const w = (await c.query(`select w.*, u.username, u.name as uname from withdrawals w join users u on u.id=w.user_id where w.id=$1 and w.status='Processing' for update of w`, [req.params.id])).rows[0];
    if (!w) throw bad('Withdrawal not found or already handled', 404);
    await c.query('update withdrawals set status=$1 where id=$2', [paid ? 'Paid' : 'Rejected', w.id]);
    if (paid) {
      await notify(c, w.user_id, 'withdrawal', 'Withdrawal paid', `Your withdrawal of KES ${w.amount} to ${w.phone} has been paid.`);
      sms = { phone: w.phone, amount: w.amount };
    } else {
      const col = WCOL[w.wallet] || 'balance';
      await c.query(`update users set ${col}=${col}+$1 where id=$2`, [w.amount, w.user_id]);
      await log(c, w.user_id, 'Withdrawal refunded', w.amount);
    }
    await audit(c, req.user.id, paid ? 'Marked withdrawal paid' : 'Rejected withdrawal', 'withdrawal', w.id, `@${w.username || w.uname} — KES ${w.amount} (${w.phone})`);
  });
  if (sms && OTP_MODE === 'sms') sendSms(normPhone(sms.phone), 'Taskora: your withdrawal of KES ' + sms.amount + ' has been sent to your M-Pesa.').catch(e => console.error('Paid SMS failed:', e.message));
  res.json({ ok: true });
}));

app.post('/api/admin/videos', auth(true), h(async (req, res) => {
  const { title, url, reward, unlockFee, duration, slots } = req.body, yt = ytId(url);
  if (!title || !yt) throw bad('Enter a title and a valid YouTube link');
  if (!(reward > 0) || !(unlockFee >= 0) || !(duration >= 10) || !(slots >= 1)) throw bad('Check the reward, unlock fee, video length (10+ seconds) and number of slots');
  const row = (await pool.query('insert into videos(title,youtube_id,reward,unlock_fee,duration_secs,slots) values($1,$2,$3,$4,$5,$6) returning id',
    [title, yt, reward, unlockFee, duration, slots])).rows[0];
  await audit(pool, req.user.id, 'Added video', 'video', row.id, `${title} (KES ${reward})`);
  res.json(row);
}));

app.get('/api/admin/claims', auth('staff'), h(async (req, res) => {
  res.json((await pool.query(`select c.id,u.name,coalesce(u.username,u.email) as email,v.title,v.youtube_id,coalesce(c.reward_snapshot,v.reward) as reward,c.comment,c.channel from video_claims c
    join users u on u.id=c.user_id join videos v on v.id=c.video_id where c.status=$1 order by c.id`, [req.query.status || 'Pending'])).rows);
}));

app.post('/api/admin/claims/:id/:action', auth('staff'), h(async (req, res) => {
  const approve = req.params.action === 'approve';
  if (!approve && req.params.action !== 'reject') throw bad('Unknown action', 404);
  await withTx(async c => {
    const r = (await c.query(`select c.*,coalesce(c.reward_snapshot,v.reward) as eff_reward,v.title,u.username,u.name as uname from video_claims c join videos v on v.id=c.video_id join users u on u.id=c.user_id where c.id=$1 and c.status='Pending' for update of c`, [req.params.id])).rows[0];
    if (!r) throw bad('Proof not found or already reviewed', 404);
    if (r.user_id === req.user.id && !req.user.is_admin) throw bad('You cannot review your own work', 403);
    await c.query('update video_claims set status=$1, reject_reason=$3 where id=$2', [approve ? 'Approved' : 'Rejected', r.id, approve ? null : reasonOf(req)]);
    await c.query('update users set pending=greatest(0,pending-$1), w_youtube=w_youtube+$2 where id=$3', [r.eff_reward, approve ? r.eff_reward : 0, r.user_id]);
    await log(c, r.user_id, (approve ? 'Video approved: ' : 'Video rejected: ') + r.title, approve ? r.eff_reward : 0);
    if (approve) await notify(c, r.user_id, 'task', 'Task approved', `You earned KES ${r.eff_reward} for watching "${r.title}".`);
    if (!approve) await notify(c, r.user_id, 'task', 'Video proof rejected', `Your proof for "${r.title}" was not approved.` + (reasonOf(req) ? ' Reason: ' + reasonOf(req) : ''));
    await audit(c, req.user.id, approve ? 'Approved video proof' : 'Rejected video proof', 'video_claim', r.id, `@${r.username || r.uname} — ${r.title} (KES ${r.eff_reward})`);
  });
  res.json({ ok: true });
}));

app.post('/api/admin/surveys', auth(true), h(async (req, res) => {
  const { title, description, reward, questions } = req.body;
  const qs = (Array.isArray(questions) ? questions : []).filter(q => q && String(q.q || '').trim())
    .map(q => ({ q: String(q.q).trim().slice(0, 300), options: Array.isArray(q.options) ? q.options.map(o => String(o).trim()).filter(Boolean).slice(0, 8) : [] }));
  if (!title || !(reward > 0) || !qs.length) throw bad('Add a title, a reward and at least one question');
  const row = (await pool.query('insert into surveys(title,description,reward,questions) values($1,$2,$3,$4) returning id', [title, description || '', reward, JSON.stringify(qs)])).rows[0];
  await audit(pool, req.user.id, 'Added survey', 'survey', row.id, `${title} (KES ${reward})`);
  res.json(row);
}));

app.get('/api/admin/survey-responses', auth('staff'), h(async (req, res) => {
  res.json((await pool.query(`select r.id,u.name,coalesce(u.username,u.email) as email,s.title,coalesce(r.reward_snapshot,s.reward) as reward,s.questions,r.answers from survey_responses r
    join users u on u.id=r.user_id join surveys s on s.id=r.survey_id where r.status=$1 order by r.id`, [req.query.status || 'Pending'])).rows);
}));

app.post('/api/admin/survey-responses/:id/:action', auth('staff'), h(async (req, res) => {
  const approve = req.params.action === 'approve';
  if (!approve && req.params.action !== 'reject') throw bad('Unknown action', 404);
  await withTx(async c => {
    const r = (await c.query(`select r.*,coalesce(r.reward_snapshot,s.reward) as eff_reward,s.title,u.username,u.name as uname from survey_responses r join surveys s on s.id=r.survey_id join users u on u.id=r.user_id where r.id=$1 and r.status='Pending' for update of r`, [req.params.id])).rows[0];
    if (!r) throw bad('Response not found or already reviewed', 404);
    if (r.user_id === req.user.id && !req.user.is_admin) throw bad('You cannot review your own work', 403);
    await c.query('update survey_responses set status=$1, reject_reason=$3 where id=$2', [approve ? 'Approved' : 'Rejected', r.id, approve ? null : reasonOf(req)]);
    await c.query('update users set pending=greatest(0,pending-$1), w_surveys=w_surveys+$2 where id=$3', [r.eff_reward, approve ? r.eff_reward : 0, r.user_id]);
    await log(c, r.user_id, (approve ? 'Survey approved: ' : 'Survey rejected: ') + r.title, approve ? r.eff_reward : 0);
    if (approve) await notify(c, r.user_id, 'task', 'Task approved', `You earned KES ${r.eff_reward} for survey "${r.title}".`);
    if (!approve) await notify(c, r.user_id, 'task', 'Survey rejected', `Your answers for "${r.title}" were not approved.` + (reasonOf(req) ? ' Reason: ' + reasonOf(req) : ''));
    await audit(c, req.user.id, approve ? 'Approved survey' : 'Rejected survey', 'survey_response', r.id, `@${r.username || r.uname} — ${r.title} (KES ${r.eff_reward})`);
  });
  res.json({ ok: true });
}));

app.get('/api/admin/manual-payments', auth(true), h(async (req, res) => {
  res.json((await pool.query(`select m.id,u.name,coalesce(u.username,u.email) as email,m.purpose,m.package,m.level,m.amount,m.code,v.title as video from manual_payments m
    join users u on u.id=m.user_id left join videos v on v.id=m.video_id where m.status='Pending' order by m.id`)).rows);
}));
app.post('/api/admin/manual-payments/:id/:action', auth(true), h(async (req, res) => {
  const approve = req.params.action === 'approve';
  if (!approve && req.params.action !== 'reject') throw bad('Unknown action', 404);
  await withTx(async c => {
    const p = (await c.query(`update manual_payments set status=$2 where id=$1 and status='Pending' returning *`, [req.params.id, approve ? 'Approved' : 'Rejected'])).rows[0];
    if (!p) throw bad('Payment not found or already handled', 404);
    const u = (await c.query('select username, name from users where id=$1', [p.user_id])).rows[0];
    if (approve) await grantPurchase(c, p);
    await audit(c, req.user.id, approve ? 'Confirmed Paybill payment' : 'Rejected Paybill payment', 'manual_payment', p.id, `@${u?.username || u?.name} — ${p.purpose} KES ${p.amount} (${p.code})`);
  });
  res.json({ ok: true });
}));

app.get('/api/admin/tasks', auth(true), h(async (req, res) => {
  res.json((await pool.query('select id,title,reward,minutes,icon,category from tasks where active order by id desc')).rows);
}));
app.post('/api/admin/tasks/:id/remove', auth(true), h(async (req, res) => {
  const t = (await pool.query('update tasks set active=false where id=$1 returning id, title', [req.params.id])).rows[0];
  if (!t) throw bad('Task not found', 404);
  await audit(pool, req.user.id, 'Removed task', 'task', t.id, t.title);
  res.json({ ok: true });
}));

app.get('/api/admin/users', auth(true), h(async (req, res) => {
  res.json((await pool.query('select id,name,coalesce(username,email) as email,phone,created_at from users where not activated order by id desc limit 30')).rows);
}));
app.post('/api/admin/users/:id/activate', auth(true), h(async (req, res) => {
  await withTx(async c => {
    const u = (await c.query('update users set activated=true, activated_at=now(), spin_available=$2 where id=$1 and not activated returning id, username, name', [req.params.id, SPIN_ON])).rows[0];
    if (!u) throw bad('Member not found or already active', 404);
    await notify(c, parseInt(req.params.id, 10), 'payment', 'Payment confirmed', 'Your Taskora account has been activated.');
    await payReferrer(c, parseInt(req.params.id, 10));
    await audit(c, req.user.id, 'Activated member', 'user', u.id, `@${u.username || u.name}`);
  });
  res.json({ ok: true });
}));

// ---------- one-time screens for older members ----------
app.post('/api/me/username', auth(), h(async (req, res) => {
  if (req.user.username) throw bad('You already have a username');
  const u = String(req.body.username || '').trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(u)) throw bad('Choose a username of 3 to 20 letters, numbers or underscores (no spaces)');
  if (!req.user.is_admin && ['admin', 'administrator', 'taskora', 'support', 'help', 'staff', 'official', 'moderator', 'root'].includes(u)) throw bad('That username is not available. Try another.', 409);
  try { await pool.query('update users set username=$1 where id=$2', [u, req.user.id]); }
  catch (e) { if (e.code === '23505') throw bad('That username is taken. Try another.', 409); throw e; }
  res.json({ ok: true });
}));
app.post('/api/terms/accept', auth(), h(async (req, res) => {
  await pool.query('update users set terms_at=now(), terms_version=$1 where id=$2', [TERMS_VERSION, req.user.id]);
  res.json({ ok: true });
}));

// ---------- staff accounts and announcement banner ----------
app.get('/api/admin/staff', auth(true), h(async (req, res) => {
  res.json((await pool.query('select id,name,username from users where is_staff order by id')).rows);
}));
app.post('/api/admin/staff/add', auth(true), h(async (req, res) => {
  const u = String(req.body.username || '').trim().toLowerCase();
  const r = await pool.query('update users set is_staff=true, activated=true where username=$1 and not is_admin returning id', [u]);
  if (!r.rowCount) throw bad('No member found with that username', 404);
  await audit(pool, req.user.id, 'Added staff', 'user', r.rows[0].id, '@' + u);
  res.json({ ok: true });
}));
app.post('/api/admin/staff/:id/remove', auth(true), h(async (req, res) => {
  if (!(await pool.query('update users set is_staff=false where id=$1 returning id', [req.params.id])).rowCount) throw bad('Member not found', 404);
  await audit(pool, req.user.id, 'Removed staff', 'user', parseInt(req.params.id, 10), '');
  res.json({ ok: true });
}));
app.post('/api/admin/announcement', auth(true), h(async (req, res) => {
  const t = String(req.body.text || '').trim().slice(0, 300);
  await pool.query(`insert into settings(key,value) values('announcement',$1) on conflict (key) do update set value=excluded.value`, [t]);
  ANNOUNCEMENT = t;
  await audit(pool, req.user.id, 'Updated announcement', 'settings', null, t.slice(0, 80));
  res.json({ ok: true });
}));

// ---------- Lucky Wheel ----------
const GAME_LICENCE = (process.env.GAME_LICENCE || '').trim();
const GAME_STAKES = (process.env.GAME_STAKES || '10,20,50,100').split(',').map(x => parseInt(x, 10)).filter(x => x > 0 && x % 2 === 0);
const GAME_DAILY_LOSS = parseInt(process.env.GAME_DAILY_LOSS || '500', 10);
const GAME_SEGMENTS = [{ label: 'No win', mult: 0, w: 535 }, { label: '0.5×', mult: 0.5, w: 200 }, { label: '1×', mult: 1, w: 150 }, { label: '2×', mult: 2, w: 100 }, { label: '5×', mult: 5, w: 10 }, { label: '10×', mult: 10, w: 5 }];
const GAME_TOTAL = GAME_SEGMENTS.reduce((a, x) => a + x.w, 0);
const GAME_RTP = Math.round(GAME_SEGMENTS.reduce((a, x) => a + x.mult * x.w, 0) / GAME_TOTAL * 1000) / 10;
const todayLoss = (c, uid) => c.query(`select coalesce(sum(stake-prize),0)::int l from game_spins where user_id=$1 and (created_at at time zone 'Africa/Nairobi')::date=(now() at time zone 'Africa/Nairobi')::date`, [uid]).then(r => r.rows[0].l);
app.get('/api/game/config', auth(), needActive, h(async (req, res) => {
  const u = req.user, ex = u.game_excluded_until && new Date(u.game_excluded_until) > new Date() ? u.game_excluded_until : null;
  res.json({ enabled: !!GAME_LICENCE && GAME_STAKES.length > 0, licence: GAME_LICENCE, stakes: GAME_STAKES, segments: GAME_SEGMENTS, rtp: GAME_RTP,
    dailyLossLimit: GAME_DAILY_LOSS, todayLoss: await todayLoss(pool, u.id), acked: !!u.game_ack_at, excludedUntil: ex });
}));
app.post('/api/game/ack', auth(), needActive, h(async (req, res) => {
  await pool.query('update users set game_ack_at=now() where id=$1', [req.user.id]);
  res.json({ ok: true });
}));
app.post('/api/game/exclude', auth(), needActive, h(async (req, res) => {
  const days = parseInt(req.body.days, 10);
  if (![7, 30, 90, 180].includes(days)) throw bad('Choose 7, 30, 90 or 180 days');
  await pool.query('update users set game_excluded_until=greatest(coalesce(game_excluded_until,now()), now()+make_interval(days => $1::int)) where id=$2', [days, req.user.id]);
  res.json({ ok: true });
}));
function drawGame(stake) {
  let r = crypto.randomInt(0, GAME_TOTAL), i = 0;
  for (; i < GAME_SEGMENTS.length - 1; i++) { if (r < GAME_SEGMENTS[i].w) break; r -= GAME_SEGMENTS[i].w; }
  return { i, prize: Math.round(stake * GAME_SEGMENTS[i].mult) };
}
async function playGame(c, p) {
  const { i, prize } = drawGame(p.amount), seg = GAME_SEGMENTS[i].label;
  const ins = await c.query('insert into game_spins(user_id,stake,prize,segment,payment_id,seg_index) values($1,$2,$3,$4,$5,$6) on conflict (payment_id) do nothing returning id', [p.user_id, p.amount, prize, seg, p.id, i]);
  if (!ins.rowCount) return;
  if (prize > 0) { await c.query('update users set balance=balance+$1 where id=$2', [prize, p.user_id]); await log(c, p.user_id, 'Lucky Wheel prize (' + seg + ')', prize); }
  await notify(c, p.user_id, 'game', 'Lucky Wheel', prize > 0 ? `You won KES ${prize} (${seg}) on a KES ${p.amount} spin. It is in your Main wallet.` : `No win on your KES ${p.amount} spin. Better luck next time.`);
}
app.post('/api/game/play', auth(), needActive, rateLimit({ windowMs: 60 * 1000, max: 6 }), h(async (req, res) => {
  if (!GAME_LICENCE) throw bad('The Lucky Wheel is not available yet', 503);
  if (!darajaReady()) throw bad('Online payment isn’t set up yet. Please contact support.', 503);
  const stake = parseInt(req.body.stake, 10), u = req.user;
  if (!GAME_STAKES.includes(stake)) throw bad('Choose one of the allowed stakes');
  if (!phoneOk(req.body.phone)) throw bad('Enter a valid M-Pesa number like 0712345678');
  if (!u.game_ack_at) throw bad('Please confirm you are 18 or older first');
  if (u.game_excluded_until && new Date(u.game_excluded_until) > new Date()) throw bad('You have paused the Lucky Wheel for yourself');
  if ((await todayLoss(pool, u.id)) + stake > GAME_DAILY_LOSS) throw bad('This stake would pass your daily limit of KES ' + GAME_DAILY_LOSS + '. Try again tomorrow.');
  if ((await pool.query(`select 1 from payments where user_id=$1 and purpose='game' and status='Pending' and created_at > now() - interval '3 minutes'`, [u.id])).rowCount) throw bad('You already have a spin payment in progress. Finish it or wait 3 minutes.');
  const phone = normPhone(req.body.phone);
  const id = (await pool.query(`insert into payments(user_id,phone,amount,purpose) values($1,$2,$3,'game') returning id`, [u.id, phone, stake])).rows[0].id;
  try { await pool.query('update payments set checkout_id=$1 where id=$2', [await stkPush(phone, stake, 'Lucky Wheel'), id]); }
  catch (e) { await pool.query(`update payments set status='Failed', note='STK not sent' where id=$1`, [id]); throw e; }
  res.json({ ok: true });
}));
app.get('/api/game/status', auth(), h(async (req, res) => {
  const p = (await pool.query(`select * from payments where user_id=$1 and purpose='game' order by id desc limit 1`, [req.user.id])).rows[0];
  if (!p) return res.json({ status: 'None' });
  const st = await settle(p);
  if (st === 'Success') {
    const g = (await pool.query('select seg_index,stake,prize from game_spins where payment_id=$1', [p.id])).rows[0];
    if (g) return res.json({ status: 'Done', result: { index: g.seg_index, stake: g.stake, prize: g.prize } });
    return res.json({ status: 'Pending' });
  }
  res.json({ status: st, message: st === 'Failed' ? 'The payment was cancelled or failed. Please try again.' : undefined });
}));

// ---------- frontend ----------
const FRONTEND_FILE = ['index-v2_2.html', 'index.html'].map(f => path.join(__dirname, f)).find(f => fs.existsSync(f)) || path.join(__dirname, 'index.html');
app.get('/', (_, res) => res.sendFile(FRONTEND_FILE));
app.use('/api', (_, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => { // bad JSON or oversized bodies get a clean JSON answer instead of an HTML error page
  if (res.headersSent) return next(err);
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) return res.status(400).json({ error: 'Invalid request' });
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

async function payWeeklyBonus(endMs) {
  const end = new Date(endMs), start = new Date(endMs - 7 * 864e5);
  const winners = (await pool.query(`select referred_by as uid, count(*)::int n from users where referred_by is not null and ref_paid
    and activated_at >= $1 and activated_at < $2 group by referred_by having count(*) >= $3`, [start, end, WEEKLY_TARGET])).rows;
  for (const w of winners) await withTx(async c => {
    if ((await c.query('insert into weekly_bonuses(user_id,window_end,amount) values($1,$2,$3) on conflict do nothing returning user_id', [w.uid, end, WEEKLY_BONUS])).rowCount) {
      await c.query('update users set balance=balance+$1 where id=$2', [WEEKLY_BONUS, w.uid]);
      await log(c, w.uid, 'Weekly referral bonus: ' + WEEKLY_TARGET + ' activated referrals', WEEKLY_BONUS);
    }
  });
}

async function payLeaderboardWinner(endMs) {
  if (!(LEADERBOARD_PRIZE > 0)) return;
  const end = new Date(endMs), start = new Date(endMs - 7 * 864e5);
  const top = (await pool.query(`select r.referred_by as uid, count(*)::int n from users r join users u on u.id=r.referred_by
    where r.referred_by is not null and r.ref_paid and r.activated_at >= $1 and r.activated_at < $2 and not u.suspended
    group by r.referred_by order by count(*) desc, min(r.activated_at) asc limit 1`, [start, end])).rows[0];
  if (!top) return;
  await withTx(async c => {
    if ((await c.query('insert into leaderboard_prizes(user_id,window_end,amount) values($1,$2,$3) on conflict do nothing returning user_id', [top.uid, end, LEADERBOARD_PRIZE])).rowCount) {
      await c.query('update users set balance=balance+$1 where id=$2', [LEADERBOARD_PRIZE, top.uid]);
      await log(c, top.uid, `Weekly referral leaderboard #1 prize (${top.n} referrals)`, LEADERBOARD_PRIZE);
      await notify(c, top.uid, 'task', 'Leaderboard winner!', `You topped the weekly referral leaderboard and won KES ${LEADERBOARD_PRIZE}!`);
    }
  });
}

const runWeekly = () => {
  const e = lastPayoutEnd();
  return Promise.all([
    payWeeklyBonus(e).then(() => payWeeklyBonus(e - 7 * 864e5)),
    payLeaderboardWinner(e)
  ]).catch(err => console.error('Weekly bonus error:', err.message));
};
let checking = false;
async function recheckPayments() {
  if (checking || !darajaReady()) return;
  checking = true;
  try {
    const { rows } = await pool.query(`select * from payments where status='Pending' and checkout_id is not null
      and created_at between now() - interval '24 hours' and now() - interval '1 minute' order by random() limit 10`);
    for (const p of rows) {
      try { await settle(p); } catch (e) { console.error('Recheck failed for payment', p.id, e.message); }
      await new Promise(r => setTimeout(r, 3000));
    }
  } catch (e) { console.error('Recheck error:', e.message); } finally { checking = false; }
}
app.listen(process.env.PORT || 3000, () => console.log('Taskora listening (setting up database in the background)'));
init().then(async () => { try { ANNOUNCEMENT = (await pool.query("select value from settings where key='announcement'")).rows[0]?.value || ''; } catch (e) { console.error(e.message); } })
  .then(() => { ready = true; console.log('Taskora ready'); runWeekly(); setInterval(runWeekly, 10 * 60 * 1000); setInterval(recheckPayments, 2 * 60 * 1000); })
  .catch(e => { console.error(e); process.exit(1); });
