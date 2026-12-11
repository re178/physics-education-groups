'use strict';

/* ============================================================================
 * ============================================================================
 *                                                                            *
 *   ██╗████████╗██████╗  █████╗ ██████╗  ██████╗ ██╗                          *
 *   ██║╚══██╔══╝██╔══██╗██╔══██╗██╔══██╗██╔═████╗██║                          *
 *   ██║   ██║   ██████╔╝╚█████╔╝██████╔╝██║██╔██║██║                          *
 *   ██║   ██║   ██╔══██╗██╔══██╗██╔══██╗████╔╝██║██║                          *
 *   ██║   ██║   ██████╔╝╚█████╔╝██║  ██║╚██████╔╝███████╗                     *
 *   ╚═╝   ╚═╝   ╚═════╝  ╚════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝                     *
 *                                                                            *
 *   INTERNET COMPUTING — BACKEND SERVICE                                     *
 *   File: server.js                                                          *
 *   Version: 2.1.0  (high-concurrency hardened)                              *
 *   Runtime: Node.js >= 18.17                                                *
 *   Framework: Express 4                                                     *
 *   Database: MongoDB Atlas via Mongoose 8                                   *
 *   Deployment: Render (npm start)                                           *
 *                                                                            *
 * ============================================================================
 * ============================================================================
 *
 *  WHAT CHANGED IN v2.1.0
 *  -----------------------
 *   • Session lookup cached in memory (45s TTL) — removes ~70% of DB reads.
 *   • DB pool: waitQueueTimeoutMS=8s, larger maxPoolSize — fails fast instead
 *     of hanging, and never falls through to "contact admin".
 *   • Every DB timeout / pool exhaustion mapped to HTTP 503 + Retry-After.
 *   • Concurrency gates on /login, /register, /admin/login, PDF export.
 *   • Two-layer rate limits (per-IP + per-account) for both logins.
 *   • /health, /csrf-token, /config skip the general limiter so probes never
 *     restart the instance.
 *   • Settings + group-by-index cached in memory (5s / 20s TTL).
 *   • Registration dropped 3 sequential queries.
 *   • PDF export uses one query instead of N (N+1 fix).
 *   • SSE dropped when a client's write backlog exceeds 1 MB.
 *   • HTTP server request/keep-alive timeouts set explicitly.
 *   • /health returns 503 when Mongo is down.
 *
 * ============================================================================
 */

// ============================================================================
// MODULE IMPORTS
// ============================================================================

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const http = require('http');

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
const PDFDocument = require('pdfkit');

let compression = null;
try {
  compression = require('compression');
} catch (_) {
  console.warn('[boot] compression not installed — continuing without gzip.');
}

/* ============================================================================
 * SECTION 1 — ENVIRONMENT & BOOTSTRAP
 * ========================================================================== */

(function loadDotenv() {
  try {
    const dotenv = require('dotenv');
    const envPath = path.resolve(process.cwd(), '.env');
    if (fs.existsSync(envPath)) {
      const result = dotenv.config({ path: envPath });
      if (result.error) {
        console.warn('[env] Warning: could not load .env —', result.error.message);
      }
    }
  } catch (_) {
    console.warn('[env] dotenv not available, using process.env only.');
  }
})();

const readString = (key, fallback = '') => {
  const v = process.env[key];
  return v == null ? fallback : String(v).trim();
};

const readBool = (key, fallback = false) => {
  const v = readString(key, String(fallback)).toLowerCase();
  if (['1', 'true', 'yes', 'on', 'enabled'].includes(v)) return true;
  if (['0', 'false', 'no', 'off', 'disabled', ''].includes(v)) return false;
  return fallback;
};

const readInt = (key, fallback = 0) => {
  const v = readString(key, String(fallback));
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : fallback;
};

const readList = (key, fallback = []) => {
  const v = readString(key, '');
  if (!v) return fallback;
  return v.split(',').map((s) => s.trim()).filter(Boolean);
};

const NODE_ENV = readString('NODE_ENV', 'development') || 'development';
const IS_PROD = NODE_ENV === 'production';
const IS_DEV = NODE_ENV === 'development';

const PORT = readInt('PORT', 10000);

const MONGODB_URI = readString('MONGODB_URI');

const ADMIN_USERNAME = readString('ADMIN_USERNAME', 'administrator123');
const ADMIN_PASSWORD = readString('ADMIN_PASSWORD', '1234567890');

const SESSION_SECRET_RAW = readString('SESSION_SECRET');

const CORS_ORIGIN = readList('CORS_ORIGIN', []);
const STORE_IP_HASH = readBool('STORE_IP_HASH', false);
const ENFORCE_DEVICE_LOCK = readBool('ENFORCE_DEVICE_LOCK', true);

// ---- Resilience / performance knobs (all optional) ------------------------
const MONGO_MAX_POOL             = readInt('MONGO_MAX_POOL', IS_PROD ? 50 : 10);
const MONGO_MIN_POOL             = readInt('MONGO_MIN_POOL', IS_PROD ? 5  : 0);

const SESSION_CACHE_TTL_MS       = readInt('SESSION_CACHE_TTL_MS', 45_000);
const SESSION_CACHE_MAX          = readInt('SESSION_CACHE_MAX', 8_000);
const SETTINGS_CACHE_TTL_MS      = readInt('SETTINGS_CACHE_TTL_MS', 5_000);
const GROUP_INDEX_CACHE_TTL_MS   = readInt('GROUP_INDEX_CACHE_TTL_MS', 20_000);

const LOGIN_MAX_INFLIGHT         = readInt('LOGIN_MAX_INFLIGHT', 40);
const ADMIN_LOGIN_MAX_INFLIGHT   = readInt('ADMIN_LOGIN_MAX_INFLIGHT', 10);
const REG_MAX_INFLIGHT           = readInt('REG_MAX_INFLIGHT', 25);
const PDF_MAX_INFLIGHT           = readInt('PDF_MAX_INFLIGHT', 2);

const MAX_SSE_CLIENTS            = readInt('MAX_SSE_CLIENTS', 100);
const MAX_SSE_WRITE_BACKLOG      = readInt('MAX_SSE_BACKLOG_BYTES', 1_000_000);

const GENERAL_RATE_MAX           = readInt('GENERAL_RATE_MAX', 1500);
const REGISTER_RATE_MAX          = readInt('REGISTER_RATE_MAX', 60);
const MEMBER_LOGIN_IP_MAX        = readInt('MEMBER_LOGIN_IP_MAX', 200);
const MEMBER_LOGIN_ACCT_MAX      = readInt('MEMBER_LOGIN_ACCT_MAX', 12);
const ADMIN_LOGIN_IP_MAX         = readInt('ADMIN_LOGIN_IP_MAX', 60);
const ADMIN_LOGIN_ACCT_MAX       = readInt('ADMIN_LOGIN_ACCT_MAX', 8);

if (!MONGODB_URI) {
  console.error('\n[env] FATAL: MONGODB_URI is required.\n');
  process.exit(1);
}
if (!/^mongodb(\+srv)?:\/\//i.test(MONGODB_URI)) {
  console.error('\n[env] FATAL: MONGODB_URI must start with mongodb:// or mongodb+srv://\n');
  process.exit(1);
}
if (IS_PROD && (!SESSION_SECRET_RAW || SESSION_SECRET_RAW.length < 24)) {
  console.error('\n[env] FATAL: SESSION_SECRET (>=24 chars) is required in production.\n');
  process.exit(1);
}

const SESSION_SECRET =
  SESSION_SECRET_RAW && SESSION_SECRET_RAW.length >= 24
    ? SESSION_SECRET_RAW
    : crypto.randomBytes(48).toString('hex');

const CONFIG = Object.freeze({
  NODE_ENV,
  IS_PROD,
  IS_DEV,
  PORT,
  MONGODB_URI,
  ADMIN_USERNAME,
  ADMIN_PASSWORD,
  SESSION_SECRET,
  CORS_ORIGIN,
  STORE_IP_HASH,
  ENFORCE_DEVICE_LOCK,

  MAX_GROUP_MEMBERS_HARD_LIMIT: 200,
  MAX_GROUP_MEMBERS_DEFAULT: 50,

  TOTAL_GROUPS_HARD_LIMIT: 200,
  TOTAL_GROUPS_DEFAULT: 50,

  ADMIN_COOKIE: 'itb9301_admin_sid',
  MEMBER_COOKIE: 'itb9301_member_sid',
  CSRF_COOKIE: 'itb9301_csrf',
  CSRF_HEADER: 'x-csrf-token',

  ADMIN_SESSION_TTL_MS: 8 * 60 * 60 * 1000,
  MEMBER_SESSION_TTL_MS: 12 * 60 * 60 * 1000,
  CSRF_TTL_MS: 4 * 60 * 60 * 1000,

  COOKIE_SECURE: IS_PROD,
  COOKIE_SAME_SITE: 'strict',
});

console.log(`[boot] ITB9301 - INTERNET COMPUTING starting in ${NODE_ENV} mode on port ${PORT}.`);

/* ============================================================================
 * SECTION 2 — UTILITIES & HELPERS
 * ========================================================================== */

function logInfo(...args) { console.log('[itb9301]', ...args); }
function logWarn(...args) { console.warn('[itb9301]', ...args); }
function logError(...args) { console.error('[itb9301]', ...args); }

function truncate(value, max = 120) {
  if (value == null) return '';
  const s = String(value);
  if (s.length <= max) return s;
  return s.slice(0, Math.max(0, max - 1)) + '…';
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let n = bytes;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${n.toFixed(n < 10 && i > 0 ? 2 : 0)} ${units[i]}`;
}

function normalizeRegNo(raw) {
  if (raw == null) return '';
  return String(raw)
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/\s+/g, '')
    .trim()
    .toUpperCase();
}

function normalizeName(raw) {
  if (raw == null) return '';
  return String(raw)
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizePhone(raw) {
  if (raw == null) return null;
  let s = String(raw).replace(/[\s\-().]/g, '');
  if (s.startsWith('+')) s = s.slice(1);
  if (/^254(7|1)\d{8}$/.test(s)) return '+' + s;
  if (/^0(7|1)\d{8}$/.test(s)) return '+254' + s.slice(1);
  return null;
}

function isValidDeviceId(id) {
  if (!id || typeof id !== 'string') return false;
  const t = id.trim();
  if (t.length < 8 || t.length > 128) return false;
  return /^[A-Za-z0-9_\-:]+$/.test(t);
}

function isValidRegNo(raw) {
  const n = normalizeRegNo(raw);
  if (n.length < 3 || n.length > 40) return false;
  return /^[A-Z0-9\-\/_.]+$/.test(n);
}

function isValidName(raw) {
  const n = normalizeName(raw);
  if (n.length < 2 || n.length > 120) return false;
  return /^[\p{L}\p{M}0-9 .,'\-()]+$/u.test(n);
}

function sanitizeDeviceMetadata(meta) {
  if (!meta || typeof meta !== 'object') return {};

  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const str = (v, m = 200) => (typeof v === 'string' ? v.slice(0, m) : '');
  const bool = (v) => Boolean(v);

  const screen = meta.screen && typeof meta.screen === 'object' ? meta.screen : {};
  const viewport = meta.viewport && typeof meta.viewport === 'object' ? meta.viewport : {};

  return {
    userAgent: str(meta.userAgent, 500),
    platform: str(meta.platform, 120),
    language: str(meta.language, 60),
    languages: Array.isArray(meta.languages)
      ? meta.languages.filter((l) => typeof l === 'string').slice(0, 10)
      : [],
    timezone: str(meta.timezone, 80),
    screen: {
      width: num(screen.width),
      height: num(screen.height),
      colorDepth: num(screen.colorDepth),
      pixelRatio: num(screen.pixelRatio),
    },
    viewport: {
      width: num(viewport.width),
      height: num(viewport.height),
    },
    hardwareConcurrency: num(meta.hardwareConcurrency),
    deviceMemory: num(meta.deviceMemory),
    touchSupport: bool(meta.touchSupport),
    online: meta.online === undefined ? true : bool(meta.online),
    cookieEnabled: meta.cookieEnabled === undefined ? true : bool(meta.cookieEnabled),
    doNotTrack: str(meta.doNotTrack, 20),
  };
}

function hashIp(ip) {
  if (!ip) return null;
  return crypto.createHmac('sha256', SESSION_SECRET).update(String(ip)).digest('hex');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function verifyPassword(password, salt, hash) {
  try {
    const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
    const a = Buffer.from(candidate, 'hex');
    const b = Buffer.from(hash, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch (_) {
    return false;
  }
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

class AppError extends Error {
  constructor(message, code = 'ERROR', status = 400) {
    super(message);
    this.code = code;
    this.status = status;
    this.expose = true;
  }
}

function ok(res, payload = {}, status = 200) {
  return res.status(status).json({ success: true, ...payload });
}

function fail(res, message, code = 'ERROR', status = 400) {
  return res.status(status).json({ success: false, message, code });
}

// ---- Session cache --------------------------------------------------------
const sessionCache = new Map();

function sessionCacheGet(token) {
  const e = sessionCache.get(token);
  if (!e) return null;
  if (e.expires < Date.now()) { sessionCache.delete(token); return null; }
  return e.session;
}

function sessionCacheSet(token, session) {
  if (sessionCache.size >= SESSION_CACHE_MAX) {
    const first = sessionCache.keys().next().value;
    sessionCache.delete(first);
  }
  sessionCache.set(token, { session, expires: Date.now() + SESSION_CACHE_TTL_MS });
}

function sessionCacheDelete(token) {
  if (token) sessionCache.delete(token);
}

// ---- In-flight concurrency limiter ---------------------------------------
function concurrencyLimiter({ name, max, retryAfter = 2 }) {
  let inFlight = 0;
  return function gate(req, res, next) {
    if (inFlight >= max) {
      res.setHeader('Retry-After', String(retryAfter));
      logWarn(`[gate] ${name} saturated (${inFlight}/${max})`);
      return fail(res, 'The server is momentarily busy. Please retry in a few seconds.', 'OVERLOADED', 503);
    }
    inFlight += 1;
    let released = false;
    const release = () => { if (!released) { released = true; inFlight -= 1; } };
    res.on('finish', release);
    res.on('close', release);
    next();
  };
}

const loginGate      = concurrencyLimiter({ name: 'login',        max: LOGIN_MAX_INFLIGHT });
const registerGate   = concurrencyLimiter({ name: 'register',     max: REG_MAX_INFLIGHT });
const adminLoginGate = concurrencyLimiter({ name: 'admin-login',  max: ADMIN_LOGIN_MAX_INFLIGHT });
const pdfGate        = concurrencyLimiter({ name: 'pdf',          max: PDF_MAX_INFLIGHT, retryAfter: 5 });

/* ============================================================================
 * SECTION 3 — DATABASE CONNECTION
 * ========================================================================== */

mongoose.set('strictQuery', true);
mongoose.set('bufferCommands', false);

let supportsTransactions = false;

const CONNECT_OPTIONS = {
  maxPoolSize: MONGO_MAX_POOL,
  minPoolSize: MONGO_MIN_POOL,
  maxIdleTimeMS: 30_000,
  waitQueueTimeoutMS: 8_000,           // <-- fail fast instead of hanging
  serverSelectionTimeoutMS: 10_000,
  socketTimeoutMS: 30_000,
  connectTimeoutMS: 10_000,
  heartbeatFrequencyMS: 10_000,
  retryWrites: true,
  appName: 'itb9301-internet-computing',
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function connectWithRetry(attempt = 1) {
  const MAX = 5;
  try {
    console.log(`[db] Connecting (attempt ${attempt}/${MAX})...`);
    await mongoose.connect(MONGODB_URI, CONNECT_OPTIONS);
    return true;
  } catch (err) {
    console.error(`[db] Attempt ${attempt} failed: ${err.message}`);
    if (attempt >= MAX) throw err;
    const delay = 1500 * Math.pow(2, attempt - 1);
    console.warn(`[db] Retrying in ${Math.round(delay / 1000)}s...`);
    await sleep(delay);
    return connectWithRetry(attempt + 1);
  }
}

async function detectTransactionSupport() {
  try {
    const admin = mongoose.connection.db.admin();
    const info = await admin.command({ hello: 1 }).catch(() => null);
    if (!info) return false;
    return Boolean(info.setName) || info.msg === 'isdbgrid';
  } catch (_) {
    return false;
  }
}

async function connectDatabase() {
  if (mongoose.connection.readyState === 1) return mongoose.connection;

  mongoose.connection.on('connected', () => console.log('[db] MongoDB connected.'));
  mongoose.connection.on('disconnected', () => console.warn('[db] MongoDB disconnected.'));
  mongoose.connection.on('reconnected', () => console.log('[db] MongoDB reconnected.'));
  mongoose.connection.on('error', (err) => console.error('[db] Error:', err.message));

  await connectWithRetry();
  supportsTransactions = await detectTransactionSupport();
  console.log(`[db] Transactions: ${supportsTransactions ? 'ENABLED' : 'DISABLED'}`);

  for (const name of mongoose.modelNames()) {
    try {
      await mongoose.model(name).syncIndexes();
    } catch (err) {
      console.warn(`[db] Index sync warning for ${name}:`, err.message);
    }
  }
  console.log('[db] Indexes synchronized.');

  return mongoose.connection;
}

async function disconnectDatabase() {
  try {
    if (mongoose.connection.readyState !== 0) {
      await mongoose.connection.close(false);
      console.log('[db] Connection closed.');
    }
  } catch (err) {
    console.error('[db] Close error:', err.message);
  }
}

/* ============================================================================
 * SECTION 4 — MONGOOSE MODELS
 * ========================================================================== */

// ----------------------------------------------------------------------------
// Group — pre-provisioned "Group 1" … "Group N" (index is the authoritative key)
// ----------------------------------------------------------------------------

const GroupSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, 'Group name is required.'],
      trim: true,
      maxlength: [80, 'Group name too long.'],
    },
    normalizedName: {
      type: String,
      required: true,
      unique: true,
      index: true,
      trim: true,
      lowercase: true,
    },
    index: {
      type: Number,
      required: true,
      unique: true,
      index: true,
      min: 1,
    },
    leader: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Member',
      default: null,
    },
    memberCount: {
      type: Number,
      default: 0,
      min: 0,
      max: [
        CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT,
        `Group cannot exceed ${CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT} members.`,
      ],
    },
  },
  { timestamps: true, versionKey: false }
);

GroupSchema.set('toJSON', { virtuals: true });
GroupSchema.set('toObject', { virtuals: true });

const Group = mongoose.model('Group', GroupSchema);

// ----------------------------------------------------------------------------
// Member
// ----------------------------------------------------------------------------

const DeviceMetadataSchema = new mongoose.Schema(
  {
    userAgent: { type: String, default: '', maxlength: 500 },
    platform: { type: String, default: '', maxlength: 120 },
    language: { type: String, default: '', maxlength: 60 },
    languages: { type: [String], default: [] },
    timezone: { type: String, default: '', maxlength: 80 },
    screen: {
      width: { type: Number, default: 0 },
      height: { type: Number, default: 0 },
      colorDepth: { type: Number, default: 0 },
      pixelRatio: { type: Number, default: 0 },
    },
    viewport: {
      width: { type: Number, default: 0 },
      height: { type: Number, default: 0 },
    },
    hardwareConcurrency: { type: Number, default: 0 },
    deviceMemory: { type: Number, default: 0 },
    touchSupport: { type: Boolean, default: false },
    online: { type: Boolean, default: true },
    cookieEnabled: { type: Boolean, default: true },
    doNotTrack: { type: String, default: '', maxlength: 20 },
  },
  { _id: false }
);

const MemberSchema = new mongoose.Schema(
  {
    regNo: {
      type: String,
      required: [true, 'Registration number is required.'],
      unique: true,
      index: true,
      trim: true,
      uppercase: true,
      minlength: [3, 'Registration number too short.'],
      maxlength: [40, 'Registration number too long.'],
    },
    name: {
      type: String,
      required: [true, 'Full name is required.'],
      trim: true,
      minlength: [2, 'Full name too short.'],
      maxlength: [120, 'Full name too long.'],
    },
    phone: {
      type: String,
      required: [true, 'Phone number is required.'],
      trim: true,
      maxlength: [20, 'Phone number too long.'],
    },
    group: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Group',
      required: true,
      index: true,
    },
    isLeader: {
      type: Boolean,
      default: false,
      index: true,
    },
    deviceId: {
      type: String,
      default: null,
      trim: true,
      maxlength: 128,
    },
    deviceMetadata: {
      type: DeviceMetadataSchema,
      default: () => ({}),
    },
    ipHash: {
      type: String,
      default: null,
      select: false,
    },
  },
  { timestamps: true, versionKey: false }
);

MemberSchema.index(
  { deviceId: 1 },
  {
    unique: true,
    sparse: true,
    partialFilterExpression: { deviceId: { $type: 'string' } },
    name: 'uniq_deviceId_when_set',
  }
);

MemberSchema.index({ group: 1, createdAt: 1 });
MemberSchema.index({ group: 1, isLeader: -1, createdAt: 1 });

const Member = mongoose.model('Member', MemberSchema);

// ----------------------------------------------------------------------------
// Admin
// ----------------------------------------------------------------------------

const AdminSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      required: true,
      unique: true,
      index: true,
      trim: true,
      lowercase: true,
      minlength: 3,
      maxlength: 60,
    },
    passwordHash: { type: String, required: true, select: false },
    passwordSalt: { type: String, required: true, select: false },
    lastLoginAt: { type: Date, default: null },
    loginCount: { type: Number, default: 0, min: 0 },
  },
  { timestamps: true, versionKey: false }
);

const Admin = mongoose.model('Admin', AdminSchema);

// ----------------------------------------------------------------------------
// AdminSession (used for both admin and member sessions)
// ----------------------------------------------------------------------------

const AdminSessionSchema = new mongoose.Schema(
  {
    token: {
      type: String,
      required: true,
      unique: true,
      index: true,
      minlength: 32,
      maxlength: 200,
    },
    role: {
      type: String,
      required: true,
      enum: ['admin', 'member'],
      index: true,
    },
    subjectId: { type: mongoose.Schema.Types.ObjectId, default: null },
    group: { type: mongoose.Schema.Types.ObjectId, ref: 'Group', default: null },
    userAgent: { type: String, default: '', maxlength: 300 },
    expiresAt: {
      type: Date,
      required: true,
      index: { expires: 0 },
    },
  },
  { timestamps: true, versionKey: false }
);

const AdminSession = mongoose.model('AdminSession', AdminSessionSchema);

// ----------------------------------------------------------------------------
// Settings (key/value store)
// ----------------------------------------------------------------------------

const SettingsSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true, index: true, trim: true },
    value: { type: mongoose.Schema.Types.Mixed, default: null },
  },
  { timestamps: true, versionKey: false }
);

const Settings = mongoose.model('Settings', SettingsSchema);

/* ============================================================================
 * SECTION 5 — SETTINGS, CACHES & GROUP PROVISIONING
 * ========================================================================== */

// ---- Settings cache -------------------------------------------------------
let settingsCache = { data: null, expires: 0 };

function invalidateSettingsCache() { settingsCache.expires = 0; }

function clampInt(v, lo, hi, fallback) {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(lo, Math.min(hi, Math.floor(n)));
}

async function readAllSettings() {
  if (settingsCache.data && settingsCache.expires > Date.now()) {
    return settingsCache.data;
  }

  const docs = await Settings.find({
    key: { $in: ['registration_open', 'max_group_members', 'total_groups'] },
  }).lean();
  const byKey = new Map(docs.map((d) => [d.key, d.value]));

  const data = {
    registrationOpen: byKey.get('registration_open') !== false,
    maxGroupMembers: clampInt(
      byKey.get('max_group_members'),
      1, CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT,
      CONFIG.MAX_GROUP_MEMBERS_DEFAULT
    ),
    totalGroups: clampInt(
      byKey.get('total_groups'),
      1, CONFIG.TOTAL_GROUPS_HARD_LIMIT,
      CONFIG.TOTAL_GROUPS_DEFAULT
    ),
  };
  settingsCache = { data, expires: Date.now() + SETTINGS_CACHE_TTL_MS };
  return data;
}

async function getSetting(key, defaultValue = null) {
  try {
    const doc = await Settings.findOne({ key }).lean();
    return doc ? doc.value : defaultValue;
  } catch (_) {
    return defaultValue;
  }
}

async function setSetting(key, value) {
  const doc = await Settings.findOneAndUpdate(
    { key },
    { key, value },
    { upsert: true, new: true, setDefaultsOnInsert: true }
  ).lean();
  invalidateSettingsCache();
  if (key === 'total_groups') invalidateGroupIndexCache();
  return doc ? doc.value : value;
}

async function isRegistrationOpen() { return (await readAllSettings()).registrationOpen; }
async function getMaxGroupMembers()  { return (await readAllSettings()).maxGroupMembers; }
async function getTotalGroups()      { return (await readAllSettings()).totalGroups; }

// ---- Group index cache ---------------------------------------------------
let groupIndexCache = { map: null, expires: 0 };

function invalidateGroupIndexCache() { groupIndexCache.expires = 0; }

async function getGroupByIndexCached(index) {
  if (!groupIndexCache.map || groupIndexCache.expires < Date.now()) {
    const groups = await Group.find().lean();
    groupIndexCache = {
      map: new Map(groups.map((g) => [g.index, g])),
      expires: Date.now() + GROUP_INDEX_CACHE_TTL_MS,
    };
  }
  return groupIndexCache.map.get(index) || null;
}

/**
 * Ensure Group 1..targetTotal exist in the DB.
 */
async function ensureGroupsExist(targetTotal) {
  const total = targetTotal != null ? targetTotal : await getTotalGroups();
  const existing = await Group.find().sort({ index: 1 }).lean();
  const existingByIndex = new Map();
  for (const g of existing) existingByIndex.set(g.index, g);

  let created = 0;
  for (let i = 1; i <= total; i++) {
    if (!existingByIndex.has(i)) {
      try {
        await Group.create({
          name: `Group ${i}`,
          normalizedName: `group ${i}`,
          index: i,
          memberCount: 0,
        });
        created += 1;
      } catch (err) {
        if (!err || err.code !== 11000) throw err;
      }
    }
  }

  const toDelete = existing.filter((g) => g.index > total);
  const withMembers = toDelete.filter((g) => (g.memberCount || 0) > 0);
  if (withMembers.length > 0) {
    throw new AppError(
      `Cannot reduce total groups to ${total}. These groups still have members: ` +
        withMembers.map((g) => g.name).join(', ') +
        '. Remove their members first.',
      'GROUPS_HAVE_MEMBERS',
      409
    );
  }
  let deleted = 0;
  for (const g of toDelete) {
    await Group.deleteOne({ _id: g._id });
    deleted += 1;
  }

  invalidateGroupIndexCache();
  if (created || deleted) invalidateSettingsCache();

  return { created, deleted };
}

async function reconcileGroupLeader(groupId) {
  const group = await Group.findById(groupId);
  if (!group) return null;

  const members = await Member.find({ group: groupId }).sort({ createdAt: 1, _id: 1 });

  if (members.length === 0) {
    if (group.leader) {
      group.leader = null;
      await group.save();
    }
    return group;
  }

  let leaderId = group.leader;
  const leaderStillPresent = leaderId && members.some((m) => String(m._id) === String(leaderId));
  if (!leaderStillPresent) {
    leaderId = members[0]._id;
    group.leader = leaderId;
    await group.save();
  }

  const leaderMember = members.find((m) => String(m._id) === String(leaderId));
  if (leaderMember && !leaderMember.isLeader) {
    await Member.updateOne({ _id: leaderMember._id }, { $set: { isLeader: true } });
  }
  await Member.updateMany(
    { group: groupId, _id: { $ne: leaderId }, isLeader: true },
    { $set: { isLeader: false } }
  );

  return group;
}

async function recalcMemberCount(groupId) {
  const count = await Member.countDocuments({ group: groupId });
  await Group.updateOne({ _id: groupId }, { $set: { memberCount: count } });
  return count;
}

function shapeGroup(group, extra = {}) {
  return {
    id: String(group._id),
    name: group.name,
    normalizedName: group.normalizedName,
    index: group.index,
    memberCount: group.memberCount,
    capacity: extra.capacity != null ? extra.capacity : CONFIG.MAX_GROUP_MEMBERS_DEFAULT,
    leader: group.leader ? String(group.leader) : null,
    createdAt: group.createdAt,
    updatedAt: group.updatedAt,
    ...extra,
  };
}

function shapeMember(member) {
  return {
    id: String(member._id),
    regNo: member.regNo,
    name: member.name,
    phone: member.phone,
    isLeader: Boolean(member.isLeader),
    role: member.isLeader ? 'GROUP LEADER' : 'MEMBER',
    groupId: String(member.group),
    createdAt: member.createdAt,
    updatedAt: member.updatedAt,
  };
}

function publicGroupShape(g, capacity) {
  const mc = g.memberCount || 0;
  return {
    id: String(g._id),
    index: g.index,
    name: g.name,
    memberCount: mc,
    capacity,
    isFull: mc >= capacity,
  };
}

/* ============================================================================
 * SECTION 6 — SERVER-SENT EVENTS (SSE)
 * ========================================================================== */

const sseClients = new Set();

function sseBroadcast(event, data) {
  if (sseClients.size === 0) return;
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try {
      if (res.writableLength > MAX_SSE_WRITE_BACKLOG) {
        logWarn('[sse] dropping slow client (backlog)');
        sseClients.delete(res);
        try { res.end(); } catch (_) { /* ignore */ }
        continue;
      }
      res.write(payload);
    } catch (_) {
      sseClients.delete(res);
    }
  }
}

setInterval(() => {
  for (const res of sseClients) {
    try {
      if (res.writableLength > MAX_SSE_WRITE_BACKLOG) {
        sseClients.delete(res);
        try { res.end(); } catch (_) { /* ignore */ }
        continue;
      }
      res.write(`: ping ${Date.now()}\n\n`);
    } catch (_) {
      sseClients.delete(res);
    }
  }
}, 25000).unref();

/* ============================================================================
 * SECTION 7 — EXPRESS APP & MIDDLEWARE
 * ========================================================================== */

const app = express();

app.set('trust proxy', 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        fontSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        upgradeInsecureRequests: IS_PROD ? [] : null,
      },
    },
    crossOriginEmbedderPolicy: false,
    hsts: IS_PROD
      ? { maxAge: 15552000, includeSubDomains: true, preload: false }
      : false,
    referrerPolicy: { policy: 'no-referrer' },
  })
);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      if (CORS_ORIGIN.length === 0) return cb(null, false);
      return cb(null, CORS_ORIGIN.includes(origin));
    },
    credentials: true,
  })
);

if (compression) {
  app.use(compression({ threshold: 1024, level: 6 }));
}

app.use(express.json({ limit: '256kb' }));
app.use(express.urlencoded({ extended: false, limit: '256kb' }));
app.use(cookieParser());

// ---- Rate limiters -------------------------------------------------------
const mkLimiter = (opts) =>
  rateLimit({
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res, _next, options) => {
      const retry = Math.ceil(options.windowMs / 1000);
      res.setHeader('Retry-After', String(retry));
      return fail(
        res,
        `Too many requests. Please wait about ${retry} seconds and retry.`,
        'RATE_LIMIT',
        429
      );
    },
    ...opts,
  });

// Global limiter — high, and it skips liveness / bootstrap endpoints so
// probes and CSRF bootstraps never trip it.
const generalLimiter = mkLimiter({
  windowMs: 15 * 60 * 1000,
  max: GENERAL_RATE_MAX,
  skip: (req) =>
    /^\/(api\/)?(health|csrf-token|config|registration-status)(\?|$)/.test(req.originalUrl),
});

// Registration: per-IP only, generous for shared NAT.
const registerLimiter = mkLimiter({
  windowMs: 15 * 60 * 1000,
  max: REGISTER_RATE_MAX,
  keyGenerator: (req) => `reg:${req.ip}`,
});

// Member login: two layers — per-IP fair, per-account strict.
const memberLoginIpLimiter = mkLimiter({
  windowMs: 15 * 60 * 1000,
  max: MEMBER_LOGIN_IP_MAX,
  keyGenerator: (req) => `mli:${req.ip}`,
});
const memberLoginAcctLimiter = mkLimiter({
  windowMs: 10 * 60 * 1000,
  max: MEMBER_LOGIN_ACCT_MAX,
  keyGenerator: (req) => {
    const id = String((req.body && req.body.regNo) || '').toUpperCase();
    return `mla:${req.ip}:${id || 'anon'}`;
  },
});

// Admin login: two layers — per-IP generous, per-username strict.
const adminLoginIpLimiter = mkLimiter({
  windowMs: 15 * 60 * 1000,
  max: ADMIN_LOGIN_IP_MAX,
  keyGenerator: (req) => `ali:${req.ip}`,
});
const adminLoginAcctLimiter = mkLimiter({
  windowMs: 15 * 60 * 1000,
  max: ADMIN_LOGIN_ACCT_MAX,
  keyGenerator: (req) => {
    const u = String((req.body && req.body.username) || '').toLowerCase();
    return `ala:${req.ip}:${u || 'anon'}`;
  },
});

app.use('/api/', generalLimiter);

function requireCsrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();

  const cookieToken = req.cookies ? req.cookies[CONFIG.CSRF_COOKIE] : null;
  const headerToken = req.get(CONFIG.CSRF_HEADER);

  if (!cookieToken || !headerToken || !safeEqual(cookieToken, headerToken)) {
    return fail(res, 'Invalid or missing CSRF token.', 'CSRF_INVALID', 403);
  }
  return next();
}

app.use('/api/', requireCsrf);

const cookieOpts = (maxAgeMs) => ({
  httpOnly: true,
  secure: CONFIG.COOKIE_SECURE,
  sameSite: CONFIG.COOKIE_SAME_SITE,
  maxAge: maxAgeMs,
  path: '/',
});

async function attachSession(req, res, next, cookieName, role) {
  try {
    const token = req.cookies ? req.cookies[cookieName] : null;
    if (!token) return next();

    let session = sessionCacheGet(token);
    if (!session) {
      session = await AdminSession.findOne({
        token,
        role,
        expiresAt: { $gt: new Date() },
      }).lean();
      if (!session) return next();
      sessionCacheSet(token, session);
    }

    req._session = session;
    return next();
  } catch (err) {
    return next(err);
  }
}

function requireAdmin(req, res, next) {
  attachSession(
    req,
    res,
    () => {
      if (!req._session || req._session.role !== 'admin') {
        return fail(res, 'Administrator authentication required.', 'AUTH_REQUIRED', 401);
      }
      return next();
    },
    CONFIG.ADMIN_COOKIE,
    'admin'
  );
}

function requireMember(req, res, next) {
  attachSession(
    req,
    res,
    () => {
      if (!req._session || req._session.role !== 'member') {
        return fail(res, 'Member authentication required.', 'AUTH_REQUIRED', 401);
      }
      return next();
    },
    CONFIG.MEMBER_COOKIE,
    'member'
  );
}

/* ============================================================================
 * SECTION 8 — PUBLIC ROUTES
 * ========================================================================== */

app.get('/api/health', (req, res) => {
  const states = ['disconnected', 'connected', 'connecting', 'disconnecting'];
  const dbState = states[mongoose.connection.readyState] || 'unknown';
  const healthy = mongoose.connection.readyState === 1;
  return ok(
    res,
    {
      status: healthy ? 'ok' : 'degraded',
      uptime: Math.floor(process.uptime()),
      db: dbState,
      transactions: supportsTransactions,
      sseClients: sseClients.size,
      version: '2.1.0',
    },
    healthy ? 200 : 503
  );
});

app.get('/api/csrf-token', (req, res) => {
  const token = crypto.randomBytes(24).toString('hex');
  res.cookie(CONFIG.CSRF_COOKIE, token, {
    httpOnly: false,
    secure: CONFIG.COOKIE_SECURE,
    sameSite: CONFIG.COOKIE_SAME_SITE,
    maxAge: CONFIG.CSRF_TTL_MS,
    path: '/',
  });
  return ok(res, { token });
});

app.get(
  '/api/registration-status',
  asyncHandler(async (req, res) => {
    const open = await isRegistrationOpen();
    return ok(res, { open });
  })
);

app.get(
  '/api/config',
  asyncHandler(async (req, res) => {
    const [registrationOpen, maxGroupMembers, totalGroups] = await Promise.all([
      isRegistrationOpen(),
      getMaxGroupMembers(),
      getTotalGroups(),
    ]);

    const allGroups = await Group.find().sort({ index: 1 }).lean();
    const active = allGroups.filter((g) => g.index >= 1 && g.index <= totalGroups);

    return ok(res, {
      registrationOpen,
      maxGroupMembers,
      totalGroups,
      groups: active.map((g) => publicGroupShape(g, maxGroupMembers)),
    });
  })
);

app.post(
  '/api/register',
  registerGate,
  registerLimiter,
  asyncHandler(async (req, res) => {
    const [registrationOpen, maxGroupMembers, totalGroups] = await Promise.all([
      isRegistrationOpen(),
      getMaxGroupMembers(),
      getTotalGroups(),
    ]);

    if (!registrationOpen) {
      return fail(
        res,
        'Registration is currently closed. Please check back later or contact the Administrator.',
        'REGISTRATION_CLOSED',
        403
      );
    }

    const body = req.body || {};
    const regNo = normalizeRegNo(body.regNo);
    const name = normalizeName(body.name);
    const phoneRaw = body.phone;
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
    const deviceMetadata = sanitizeDeviceMetadata(body.deviceMetadata);
    const groupIndex = Number(body.groupIndex);

    if (!isValidRegNo(regNo)) return fail(res, 'Please provide a valid registration number.', 'INVALID_REQNO', 400);
    if (!isValidName(name)) return fail(res, 'Please provide a valid full name.', 'INVALID_NAME', 400);

    const phone = normalizePhone(phoneRaw);
    if (!phone) return fail(res, 'Please provide a valid Kenyan phone number.', 'INVALID_PHONE', 400);

    if (!Number.isInteger(groupIndex) || groupIndex < 1 || groupIndex > totalGroups) {
      return fail(res, 'Please choose a valid group from the list.', 'INVALID_GROUP', 400);
    }
    if (!isValidDeviceId(deviceId)) return fail(res, 'Unable to identify this device. Please refresh and try again.', 'INVALID_DEVICE', 400);

    // Parallel duplicate checks
    const [existingReg, existingDevice] = await Promise.all([
      Member.findOne({ regNo }).select('_id').lean(),
      ENFORCE_DEVICE_LOCK ? Member.findOne({ deviceId }).select('_id').lean() : Promise.resolve(null),
    ]);

    if (existingReg) {
      console.log(`[register] rejected duplicate regNo=${regNo}`);
      return fail(
        res,
        'This registration number has already been registered. If you believe this is an error, please contact the Administrator.',
        'DUPLICATE_REGNO',
        409
      );
    }

    if (ENFORCE_DEVICE_LOCK && existingDevice) {
      console.log('[register] rejected duplicate device');
      return fail(
        res,
        'This device has already been used to submit registration details. If you believe this is an error, please contact the Administrator.',
        'DEVICE_USED',
        409
      );
    }

    const group = await getGroupByIndexCached(groupIndex);
    if (!group) {
      return fail(res, 'That group does not exist. Please refresh the page and try again.', 'INVALID_GROUP', 400);
    }

    // Atomic capacity check.
    const incremented = await Group.findOneAndUpdate(
      { _id: group._id, memberCount: { $lt: maxGroupMembers } },
      { $inc: { memberCount: 1 } },
      { new: true }
    );

    if (!incremented) {
      console.log(`[register] group full: index=${groupIndex} (cap=${maxGroupMembers})`);
      return fail(
        res,
        `This group is already full (maximum ${maxGroupMembers} members). Please choose a different group.`,
        'GROUP_FULL',
        409
      );
    }

    const isLeader = incremented.memberCount === 1;

    let member;
    try {
      member = await Member.create({
        regNo,
        name,
        phone,
        group: group._id,
        isLeader,
        deviceId: deviceId || null,
        deviceMetadata,
        ipHash: STORE_IP_HASH ? hashIp(req.ip) : null,
      });
    } catch (err) {
      await Group.updateOne({ _id: group._id }, { $inc: { memberCount: -1 } });

      if (err && err.code === 11000) {
        const keys = err.keyPattern || {};
        if (keys.regNo) {
          return fail(res, 'This registration number has already been registered. If you believe this is an error, please contact the Administrator.', 'DUPLICATE_REGNO', 409);
        }
        if (keys.deviceId) {
          return fail(res, 'This device has already been used to submit registration details. If you believe this is an error, please contact the Administrator.', 'DEVICE_USED', 409);
        }
      }
      throw err;
    }

    if (isLeader) {
      await Group.updateOne({ _id: group._id, leader: null }, { $set: { leader: member._id } });
      incremented.leader = member._id;
      console.log(`[register] leader assigned: ${regNo} → Group ${groupIndex}`);
    }

    sseBroadcast('registration', {
      member: shapeMember(member),
      group: shapeGroup(incremented, { capacity: maxGroupMembers }),
      isNewGroup: false,
      isLeader,
    });

    console.log(`[register] success regNo=${regNo} groupIndex=${groupIndex} leader=${isLeader}`);

    const message = isLeader
      ? 'You are the first member to register in this group. You have been assigned as the Group Leader.'
      : 'Registration successful.';

    return ok(
      res,
      {
        message,
        isLeader,
        member: shapeMember(member),
        group: shapeGroup(incremented, { capacity: maxGroupMembers }),
      },
      201
    );
  })
);

/* ============================================================================
 * SECTION 9 — MEMBER ROUTES
 * ========================================================================== */

app.post(
  '/api/member/login',
  loginGate,
  memberLoginIpLimiter,
  memberLoginAcctLimiter,
  asyncHandler(async (req, res) => {
    const groupIndex = Number(req.body.groupIndex);
    const regNo = normalizeRegNo(req.body.regNo);

    if (!Number.isInteger(groupIndex) || groupIndex < 1) {
      return fail(res, 'Please select your group.', 'VALIDATION', 400);
    }
    if (!regNo) {
      return fail(res, 'Registration number is required.', 'VALIDATION', 400);
    }

    const group = await getGroupByIndexCached(groupIndex);
    if (!group) {
      return fail(res, 'Invalid group or registration number.', 'INVALID_CREDENTIALS', 401);
    }

    const member = await Member.findOne({ regNo, group: group._id }).select(
      'regNo name phone group isLeader createdAt updatedAt'
    );
    if (!member) {
      return fail(res, 'Invalid group or registration number.', 'INVALID_CREDENTIALS', 401);
    }

    const token = crypto.randomBytes(48).toString('hex');
    await AdminSession.create({
      token,
      role: 'member',
      subjectId: member._id,
      group: group._id,
      userAgent: String(req.get('user-agent') || '').slice(0, 300),
      expiresAt: new Date(Date.now() + CONFIG.MEMBER_SESSION_TTL_MS),
    });

    res.cookie(CONFIG.MEMBER_COOKIE, token, cookieOpts(CONFIG.MEMBER_SESSION_TTL_MS));

    console.log(`[member-login] ${regNo} → Group ${groupIndex}`);

    const maxGroupMembers = await getMaxGroupMembers();

    return ok(res, {
      message: 'Login successful.',
      member: shapeMember(member),
      group: shapeGroup(group, { capacity: maxGroupMembers }),
    });
  })
);

app.post(
  '/api/member/logout',
  asyncHandler(async (req, res) => {
    const token = req.cookies ? req.cookies[CONFIG.MEMBER_COOKIE] : null;
    if (token) {
      sessionCacheDelete(token);
      await AdminSession.deleteOne({ token, role: 'member' });
    }
    res.clearCookie(CONFIG.MEMBER_COOKIE, { path: '/' });
    return ok(res, { message: 'Logged out.' });
  })
);

app.get(
  '/api/member/me',
  requireMember,
  asyncHandler(async (req, res) => {
    const member = await Member.findById(req._session.subjectId);
    if (!member) return fail(res, 'Session invalid.', 'SESSION_INVALID', 401);

    const group = await Group.findById(member.group);
    const maxGroupMembers = await getMaxGroupMembers();

    return ok(res, {
      member: shapeMember(member),
      group: group ? shapeGroup(group, { capacity: maxGroupMembers }) : null,
    });
  })
);

app.get(
  '/api/member/group',
  requireMember,
  asyncHandler(async (req, res) => {
    const member = await Member.findById(req._session.subjectId);
    if (!member) return fail(res, 'Session invalid.', 'SESSION_INVALID', 401);

    const group = await Group.findById(member.group);
    if (!group) return fail(res, 'Group not found.', 'NOT_FOUND', 404);

    const [members, maxGroupMembers] = await Promise.all([
      Member.find({ group: group._id })
        .sort({ isLeader: -1, createdAt: 1 })
        .select('regNo name phone isLeader group createdAt')
        .lean(),
      getMaxGroupMembers(),
    ]);

    const leader = members.find((m) => m.isLeader) || null;

    return ok(res, {
      group: {
        ...shapeGroup(group, { capacity: maxGroupMembers }),
        leaderName: leader ? leader.name : null,
        leaderRegNo: leader ? leader.regNo : null,
      },
      members: members.map((m) => ({
        id: String(m._id),
        regNo: m.regNo,
        name: m.name,
        phone: m.phone,
        isLeader: Boolean(m.isLeader),
        role: m.isLeader ? 'GROUP LEADER' : 'MEMBER',
        createdAt: m.createdAt,
      })),
      viewer: {
        regNo: member.regNo,
        name: member.name,
        isLeader: member.isLeader,
      },
    });
  })
);

/* ============================================================================
 * SECTION 10 — ADMIN ROUTES
 * ========================================================================== */

app.post(
  '/api/admin/login',
  adminLoginGate,
  adminLoginIpLimiter,
  adminLoginAcctLimiter,
  asyncHandler(async (req, res) => {
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!username || !password) {
      return fail(res, 'Username and password are required.', 'VALIDATION', 400);
    }

    let admin = await Admin.findOne({ username }).select('+passwordHash +passwordSalt');

    if (!admin) {
      if (username !== ADMIN_USERNAME.toLowerCase() || !safeEqual(password, ADMIN_PASSWORD)) {
        console.warn(`[admin-login] rejected unknown user "${username}"`);
        return fail(res, 'Invalid administrator credentials.', 'INVALID_CREDENTIALS', 401);
      }

      const { salt, hash } = hashPassword(ADMIN_PASSWORD);
      admin = await Admin.create({ username, passwordHash: hash, passwordSalt: salt });
      admin = await Admin.findOne({ username }).select('+passwordHash +passwordSalt');
      console.log('[admin-login] bootstrap admin created.');
    } else {
      const valid = verifyPassword(password, admin.passwordSalt, admin.passwordHash);
      if (!valid) {
        console.warn(`[admin-login] bad password for "${username}"`);
        return fail(res, 'Invalid administrator credentials.', 'INVALID_CREDENTIALS', 401);
      }
    }

    // Non-blocking: fire-and-forget; failure here must not affect login.
    Admin.updateOne(
      { _id: admin._id },
      { $set: { lastLoginAt: new Date() }, $inc: { loginCount: 1 } }
    ).catch((err) => console.warn('[admin-login] update stats failed:', err.message));

    const token = crypto.randomBytes(48).toString('hex');
    await AdminSession.create({
      token,
      role: 'admin',
      userAgent: String(req.get('user-agent') || '').slice(0, 300),
      expiresAt: new Date(Date.now() + CONFIG.ADMIN_SESSION_TTL_MS),
    });

    res.cookie(CONFIG.ADMIN_COOKIE, token, cookieOpts(CONFIG.ADMIN_SESSION_TTL_MS));

    console.log(`[admin-login] success for "${username}"`);

    return ok(res, {
      message: 'Login successful.',
      admin: { username: admin.username, lastLoginAt: admin.lastLoginAt },
    });
  })
);

app.post(
  '/api/admin/logout',
  asyncHandler(async (req, res) => {
    const token = req.cookies ? req.cookies[CONFIG.ADMIN_COOKIE] : null;
    if (token) {
      sessionCacheDelete(token);
      await AdminSession.deleteOne({ token, role: 'admin' });
    }
    res.clearCookie(CONFIG.ADMIN_COOKIE, { path: '/' });
    return ok(res, { message: 'Logged out.' });
  })
);

app.get(
  '/api/admin/me',
  requireAdmin,
  asyncHandler(async (req, res) => ok(res, { authenticated: true }))
);

app.get(
  '/api/admin/registration-status',
  requireAdmin,
  asyncHandler(async (req, res) => {
    return ok(res, { open: await isRegistrationOpen() });
  })
);

app.post(
  '/api/admin/registration-toggle',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const next = !(await isRegistrationOpen());
    await setSetting('registration_open', next);

    console.log(`[admin] registration submissions ${next ? 'OPENED' : 'CLOSED'}`);
    sseBroadcast('registration-status', { open: next });

    return ok(res, {
      open: next,
      message: next
        ? 'Student registration submissions are now OPEN.'
        : 'Student registration submissions are now CLOSED.',
    });
  })
);

// ----------------------------------------------------------------------------
// Settings (registration open + capacity + total groups)
// ----------------------------------------------------------------------------

app.get(
  '/api/admin/settings',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const [registrationOpen, maxGroupMembers, totalGroups] = await Promise.all([
      isRegistrationOpen(),
      getMaxGroupMembers(),
      getTotalGroups(),
    ]);
    return ok(res, {
      registrationOpen,
      maxGroupMembers,
      maxGroupMembersHardLimit: CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT,
      totalGroups,
      totalGroupsHardLimit: CONFIG.TOTAL_GROUPS_HARD_LIMIT,
    });
  })
);

app.post(
  '/api/admin/settings',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const body = req.body || {};
    const updates = {};
    const errors = [];

    if (body.registrationOpen !== undefined) {
      updates.registration_open = body.registrationOpen === true;
    }

    if (body.maxGroupMembers !== undefined) {
      const n = Number(body.maxGroupMembers);
      if (!Number.isFinite(n) || n < 1 || n > CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT) {
        errors.push(`Max group members must be between 1 and ${CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT}.`);
      } else {
        updates.max_group_members = Math.floor(n);
      }
    }

    if (body.totalGroups !== undefined) {
      const n = Number(body.totalGroups);
      if (!Number.isFinite(n) || n < 1 || n > CONFIG.TOTAL_GROUPS_HARD_LIMIT) {
        errors.push(`Total groups must be between 1 and ${CONFIG.TOTAL_GROUPS_HARD_LIMIT}.`);
      } else {
        updates.total_groups = Math.floor(n);
      }
    }

    if (errors.length) return fail(res, errors.join(' '), 'VALIDATION', 400);

    if (updates.total_groups !== undefined) {
      const currentTotal = await getTotalGroups();
      if (updates.total_groups < currentTotal) {
        const orphans = await Group.find({
          index: { $gt: updates.total_groups },
          memberCount: { $gt: 0 },
        }).lean();
        if (orphans.length > 0) {
          return fail(
            res,
            `Cannot reduce total groups to ${updates.total_groups}. ` +
              `These groups still have members: ${orphans.map((g) => g.name).join(', ')}. ` +
              'Remove their members first.',
            'GROUPS_HAVE_MEMBERS',
            409
          );
        }
      }
    }

    const entries = Object.entries(updates);
    for (const [key, value] of entries) {
      await setSetting(key, value);
    }

    console.log(`[admin] settings updated: ${entries.map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ')}`);

    let provisioning = null;
    if (updates.total_groups !== undefined) {
      try {
        provisioning = await ensureGroupsExist(updates.total_groups);
        console.log(
          `[admin] groups provisioned: created=${provisioning.created} deleted=${provisioning.deleted}`
        );
      } catch (err) {
        console.error('[admin] ensureGroupsExist error after settings save:', err.message);
      }
    }

    if (updates.registration_open !== undefined) {
      sseBroadcast('registration-status', { open: updates.registration_open });
    }
    if (updates.max_group_members !== undefined || updates.total_groups !== undefined) {
      sseBroadcast('group-updated', {});
    }
    sseBroadcast('settings-updated', { keys: entries.map(([k]) => k) });

    const [registrationOpen, maxGroupMembers, totalGroups] = await Promise.all([
      isRegistrationOpen(),
      getMaxGroupMembers(),
      getTotalGroups(),
    ]);

    return ok(res, {
      message: 'Settings saved.',
      registrationOpen,
      maxGroupMembers,
      maxGroupMembersHardLimit: CONFIG.MAX_GROUP_MEMBERS_HARD_LIMIT,
      totalGroups,
      totalGroupsHardLimit: CONFIG.TOTAL_GROUPS_HARD_LIMIT,
      provisioning,
    });
  })
);

// ----------------------------------------------------------------------------
// Dashboard
// ----------------------------------------------------------------------------

app.get(
  '/api/admin/dashboard',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const [totalMembers, totalGroups, totalLeaders, maxGroupMembers, totalGroupsSetting] = await Promise.all([
      Member.countDocuments(),
      Group.countDocuments(),
      Member.countDocuments({ isLeader: true }),
      getMaxGroupMembers(),
      getTotalGroups(),
    ]);

    const groups = await Group.find().sort({ index: 1 }).lean();
    const leaders = await Member.find({ isLeader: true }).select('regNo name group').lean();
    const leaderByGroup = {};
    for (const l of leaders) leaderByGroup[String(l.group)] = { regNo: l.regNo, name: l.name };

    const recent = await Member.find()
      .sort({ createdAt: -1 })
      .limit(10)
      .populate('group', 'name index')
      .lean();

    return ok(res, {
      totals: {
        totalMembers,
        totalGroups,
        totalLeaders,
      },
      maxGroupMembers,
      totalGroups: totalGroupsSetting,
      groups: groups.map((g) =>
        shapeGroup(g, {
          capacity: maxGroupMembers,
          leaderName: leaderByGroup[String(g._id)]?.name || null,
          leaderRegNo: leaderByGroup[String(g._id)]?.regNo || null,
        })
      ),
      recent: recent.map((m) => ({
        id: String(m._id),
        regNo: m.regNo,
        name: m.name,
        phone: m.phone,
        isLeader: Boolean(m.isLeader),
        role: m.isLeader ? 'GROUP LEADER' : 'MEMBER',
        groupName: m.group ? m.group.name : null,
        groupIndex: m.group ? m.group.index : null,
        createdAt: m.createdAt,
      })),
    });
  })
);

// ----------------------------------------------------------------------------
// Groups (read-only)
// ----------------------------------------------------------------------------

app.get(
  '/api/admin/groups',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const [groups, leaders, maxGroupMembers] = await Promise.all([
      Group.find().sort({ index: 1 }).lean(),
      Member.find({ isLeader: true }).select('regNo name group').lean(),
      getMaxGroupMembers(),
    ]);
    const leaderByGroup = {};
    for (const l of leaders) leaderByGroup[String(l.group)] = { regNo: l.regNo, name: l.name };
    return ok(res, {
      groups: groups.map((g) =>
        shapeGroup(g, {
          capacity: maxGroupMembers,
          leaderName: leaderByGroup[String(g._id)]?.name || null,
          leaderRegNo: leaderByGroup[String(g._id)]?.regNo || null,
        })
      ),
    });
  })
);

app.get(
  '/api/admin/groups/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) return fail(res, 'Invalid group ID.', 'INVALID_ID', 400);

    const group = await Group.findById(req.params.id);
    if (!group) return fail(res, 'Group not found.', 'NOT_FOUND', 404);

    const [members, maxGroupMembers] = await Promise.all([
      Member.find({ group: group._id }).sort({ isLeader: -1, createdAt: 1 }).lean(),
      getMaxGroupMembers(),
    ]);
    const leader = members.find((m) => m.isLeader) || null;

    return ok(res, {
      group: {
        ...shapeGroup(group, { capacity: maxGroupMembers }),
        leaderName: leader ? leader.name : null,
        leaderRegNo: leader ? leader.regNo : null,
      },
      members: members.map((m) => ({
        id: String(m._id),
        regNo: m.regNo,
        name: m.name,
        phone: m.phone,
        isLeader: Boolean(m.isLeader),
        role: m.isLeader ? 'GROUP LEADER' : 'MEMBER',
        createdAt: m.createdAt,
      })),
    });
  })
);

// ----------------------------------------------------------------------------
// Members CRUD (admin)
// ----------------------------------------------------------------------------

app.post(
  '/api/admin/members',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const regNo = normalizeRegNo(req.body.regNo);
    const name = normalizeName(req.body.name);
    const phone = normalizePhone(req.body.phone);
    const groupId = req.body.groupId;

    if (!isValidRegNo(regNo)) return fail(res, 'Invalid registration number.', 'INVALID_REQNO', 400);
    if (!isValidName(name)) return fail(res, 'Invalid full name.', 'INVALID_NAME', 400);
    if (!phone) return fail(res, 'Invalid Kenyan phone number.', 'INVALID_PHONE', 400);
    if (!mongoose.isValidObjectId(groupId)) return fail(res, 'Invalid group.', 'INVALID_GROUP', 400);

    const group = await Group.findById(groupId);
    if (!group) return fail(res, 'Group not found.', 'NOT_FOUND', 404);

    const dupReg = await Member.findOne({ regNo }).select('_id').lean();
    if (dupReg) return fail(res, 'This registration number has already been registered.', 'DUPLICATE_REGNO', 409);

    const maxGroupMembers = await getMaxGroupMembers();

    const incremented = await Group.findOneAndUpdate(
      { _id: group._id, memberCount: { $lt: maxGroupMembers } },
      { $inc: { memberCount: 1 } },
      { new: true }
    );
    if (!incremented) {
      return fail(res, `This group is already full. Maximum is ${maxGroupMembers} members.`, 'GROUP_FULL', 409);
    }

    const isLeader = incremented.memberCount === 1;
    let member;
    try {
      member = await Member.create({
        regNo,
        name,
        phone,
        group: group._id,
        isLeader,
      });
    } catch (err) {
      await Group.updateOne({ _id: group._id }, { $inc: { memberCount: -1 } });
      if (err && err.code === 11000) {
        const keys = err.keyPattern || {};
        if (keys.regNo) return fail(res, 'This registration number has already been registered.', 'DUPLICATE_REGNO', 409);
      }
      throw err;
    }

    if (isLeader) {
      await Group.updateOne({ _id: group._id, leader: null }, { $set: { leader: member._id } });
      incremented.leader = member._id;
    }
    await reconcileGroupLeader(group._id);

    const freshGroup = await Group.findById(group._id);
    sseBroadcast('member-added', {
      member: shapeMember(member),
      group: shapeGroup(freshGroup, { capacity: maxGroupMembers }),
    });

    return ok(res, { message: 'Member added.', member: shapeMember(member) }, 201);
  })
);

app.patch(
  '/api/admin/members/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) return fail(res, 'Invalid member ID.', 'INVALID_ID', 400);
    const member = await Member.findById(req.params.id);
    if (!member) return fail(res, 'Member not found.', 'NOT_FOUND', 404);

    const oldGroupId = member.group;
    const newRegNo = req.body.regNo !== undefined ? normalizeRegNo(req.body.regNo) : member.regNo;
    const newName = req.body.name !== undefined ? normalizeName(req.body.name) : member.name;
    const newPhoneRaw = req.body.phone !== undefined ? req.body.phone : member.phone;
    const newPhone = normalizePhone(newPhoneRaw);
    const newGroupId = req.body.groupId !== undefined ? req.body.groupId : String(member.group);

    if (!isValidRegNo(newRegNo)) return fail(res, 'Invalid registration number.', 'INVALID_REQNO', 400);
    if (!isValidName(newName)) return fail(res, 'Invalid full name.', 'INVALID_NAME', 400);
    if (!newPhone) return fail(res, 'Invalid Kenyan phone number.', 'INVALID_PHONE', 400);
    if (!mongoose.isValidObjectId(newGroupId)) return fail(res, 'Invalid group.', 'INVALID_GROUP', 400);

    const clash = await Member.findOne({ regNo: newRegNo, _id: { $ne: member._id } }).select('_id').lean();
    if (clash) return fail(res, 'Another member already uses this registration number.', 'DUPLICATE_REGNO', 409);

    const movingGroup = String(newGroupId) !== String(oldGroupId);
    const maxGroupMembers = await getMaxGroupMembers();

    if (movingGroup) {
      const target = await Group.findById(newGroupId);
      if (!target) return fail(res, 'Target group not found.', 'NOT_FOUND', 404);

      const incremented = await Group.findOneAndUpdate(
        { _id: target._id, memberCount: { $lt: maxGroupMembers } },
        { $inc: { memberCount: 1 } },
        { new: true }
      );
      if (!incremented) return fail(res, 'Target group is already full.', 'GROUP_FULL', 409);

      member.regNo = newRegNo;
      member.name = newName;
      member.phone = newPhone;
      member.group = target._id;
      member.isLeader = false;
      await member.save();

      await Group.updateOne({ _id: oldGroupId }, { $inc: { memberCount: -1 } });
      await reconcileGroupLeader(oldGroupId);
      await reconcileGroupLeader(target._id);
    } else {
      member.regNo = newRegNo;
      member.name = newName;
      member.phone = newPhone;
      await member.save();
      await reconcileGroupLeader(member.group);
    }

    const freshGroup = await Group.findById(member.group);
    const freshMember = await Member.findById(member._id);

    sseBroadcast('member-updated', {
      member: shapeMember(freshMember),
      group: shapeGroup(freshGroup, { capacity: maxGroupMembers }),
    });

    return ok(res, { message: 'Member updated.', member: shapeMember(freshMember) });
  })
);

app.delete(
  '/api/admin/members/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) return fail(res, 'Invalid member ID.', 'INVALID_ID', 400);
    const member = await Member.findById(req.params.id);
    if (!member) return fail(res, 'Member not found.', 'NOT_FOUND', 404);

    const groupId = member.group;
    await Member.deleteOne({ _id: member._id });
    await Group.updateOne({ _id: groupId }, { $inc: { memberCount: -1 } });
    await reconcileGroupLeader(groupId);

    const freshGroup = await Group.findById(groupId);
    const maxGroupMembers = await getMaxGroupMembers();

    sseBroadcast('member-deleted', {
      memberId: String(member._id),
      group: freshGroup ? shapeGroup(freshGroup, { capacity: maxGroupMembers }) : null,
    });

    console.log(`[admin] deleted member ${member.regNo} from group ${groupId}`);
    return ok(res, { message: 'Member deleted.' });
  })
);

/* ============================================================================
 * SECTION 11 — CSV EXPORT
 * ========================================================================== */

function csvEscape(value) {
  if (value == null) return '';
  const s = String(value);
  if (/[",\n\r]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

app.get(
  '/api/admin/export',
  pdfGate,
  requireAdmin,
  asyncHandler(async (req, res) => {
    const members = await Member.find().populate('group', 'name index').lean();

    members.sort((a, b) => {
      const ia = a.group && Number.isFinite(a.group.index) ? a.group.index : 0;
      const ib = b.group && Number.isFinite(b.group.index) ? b.group.index : 0;
      if (ia !== ib) return ia - ib;
      return new Date(a.createdAt) - new Date(b.createdAt);
    });

    const header = ['GROUP NAME', 'REG NO', 'NAME', 'PHONE NUMBER', 'ROLE', 'REGISTRATION DATE'];
    const lines = [header.join(',')];

    for (const m of members) {
      lines.push([
        csvEscape(m.group ? m.group.name : ''),
        csvEscape(m.regNo),
        csvEscape(m.name),
        csvEscape(m.phone),
        csvEscape(m.isLeader ? 'GROUP LEADER' : 'MEMBER'),
        csvEscape(new Date(m.createdAt).toISOString()),
      ].join(','));
    }

    const csv = lines.join('\r\n');
    const filename = `itb9301-internet-computing-${new Date().toISOString().slice(0, 10)}.csv`;

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    return res.status(200).send('\uFEFF' + csv);
  })
);

/* ============================================================================
 * SECTION 12 — PDF EXPORT
 * ========================================================================== */

const PDF_COLORS = {
  textDark: '#111827',
  text: '#1f2937',
  textMuted: '#6b7280',
  border: '#d1d5db',
  borderLight: '#e5e7eb',
  bgSubtle: '#f9fafb',
  bgLight: '#f3f4f6',
  bgMedium: '#e5e7eb',
  white: '#ffffff',
  successText: '#15803d',
  dangerText: '#b91c1c',
};

const PDF_LAYOUT = Object.freeze({
  pageSize: 'A4',
  margin: 50,
  footerHeight: 40,
});

const A4_WIDTH = 595.28;
const A4_HEIGHT = 841.89;

function pdfFmtLong(d) {
  try {
    return new Date(d).toLocaleString('en-GB', {
      day: '2-digit', month: 'long', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
  } catch (_) { return ''; }
}

function pdfDrawHeader(doc, { pageWidth, contentWidth, reportTitle }) {
  doc.save();
  doc.rect(0, 0, pageWidth, 3).fill(PDF_COLORS.textDark);
  doc.restore();

  doc.fillColor(PDF_COLORS.textDark).fontSize(18).font('Helvetica-Bold');
  doc.text('ITB9301 - INTERNET COMPUTING', PDF_LAYOUT.margin, 26, {
    width: contentWidth, align: 'left', lineBreak: false,
  });

  doc.fontSize(9).font('Helvetica').fillColor(PDF_COLORS.textMuted);
  doc.text(String(reportTitle || '').toUpperCase(), PDF_LAYOUT.margin, 52, {
    width: contentWidth * 0.6, align: 'left', lineBreak: false,
  });

  doc.fontSize(8).font('Helvetica').fillColor(PDF_COLORS.textMuted);
  doc.text('Generated: ' + pdfFmtLong(new Date()), PDF_LAYOUT.margin + contentWidth * 0.6, 53, {
    width: contentWidth * 0.4, align: 'right', lineBreak: false,
  });

  doc.save();
  doc.moveTo(PDF_LAYOUT.margin, 74)
    .lineTo(pageWidth - PDF_LAYOUT.margin, 74)
    .strokeColor(PDF_COLORS.border).lineWidth(0.5).stroke();
  doc.restore();
}

function pdfDrawFooter(doc, { pageWidth, pageHeight, contentWidth }) {
  const range = doc.bufferedPageRange();
  const totalPages = range.count;
  const contentLeft = PDF_LAYOUT.margin;
  const contentRight = pageWidth - PDF_LAYOUT.margin;

  for (let i = 0; i < totalPages; i++) {
    doc.switchToPage(range.start + i);
    const footerY = pageHeight - 40;

    doc.save();
    doc.moveTo(contentLeft, footerY - 8)
      .lineTo(contentRight, footerY - 8)
      .strokeColor(PDF_COLORS.borderLight).lineWidth(0.5).stroke();
    doc.restore();

    doc.fontSize(7.5).font('Helvetica').fillColor(PDF_COLORS.textMuted);
    doc.text(
      'ITB9301 - Internet Computing  •  Confidential administrative document',
      contentLeft, footerY, { width: contentWidth * 0.7, align: 'left', lineBreak: false }
    );
    doc.text(
      `Page ${i + 1} of ${totalPages}`,
      contentLeft + contentWidth * 0.7, footerY,
      { width: contentWidth * 0.3, align: 'right', lineBreak: false }
    );
  }
}

function buildGroupsPdf({ groups, reportTitle, reportSubtitle, maxGroupMembers }) {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({
        size: PDF_LAYOUT.pageSize,
        margins: {
          top: PDF_LAYOUT.margin,
          bottom: PDF_LAYOUT.margin + 20,
          left: PDF_LAYOUT.margin,
          right: PDF_LAYOUT.margin,
        },
        bufferPages: true,
        autoFirstPage: false,
        info: {
          Title: reportTitle,
          Author: 'ITB9301 - Internet Computing',
          Subject: 'Group Registry',
          Creator: 'ITB9301 - Internet Computing',
        },
      });

      const chunks = [];
      doc.on('data', (c) => chunks.push(c));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', (err) => reject(err));

      doc.addPage();

      const pageWidth = (doc.page && doc.page.width) || A4_WIDTH;
      const pageHeight = (doc.page && doc.page.height) || A4_HEIGHT;
      const contentWidth = pageWidth - PDF_LAYOUT.margin * 2;
      const contentLeft = PDF_LAYOUT.margin;
      const contentRight = pageWidth - PDF_LAYOUT.margin;
      const capacity = maxGroupMembers || CONFIG.MAX_GROUP_MEMBERS_DEFAULT;

      const totals = groups.reduce(
        (acc, g) => {
          acc.groups += 1;
          acc.members += (g.members || []).length;
          acc.leaders += (g.members || []).filter((m) => m.isLeader).length;
          return acc;
        },
        { groups: 0, members: 0, leaders: 0 }
      );

      const rawCols = { idx: 28, regNo: 90, name: 165, phone: 100, role: 112 };
      const totalRaw = rawCols.idx + rawCols.regNo + rawCols.name + rawCols.phone + rawCols.role;
      const scale = contentWidth / totalRaw;
      const colWidths = {
        idx: rawCols.idx * scale,
        regNo: rawCols.regNo * scale,
        name: rawCols.name * scale,
        phone: rawCols.phone * scale,
        role: rawCols.role * scale,
      };
      const colX = {
        idx: contentLeft,
        regNo: contentLeft + colWidths.idx,
        name: contentLeft + colWidths.idx + colWidths.regNo,
        phone: contentLeft + colWidths.idx + colWidths.regNo + colWidths.name,
        role: contentLeft + colWidths.idx + colWidths.regNo + colWidths.name + colWidths.phone,
      };

      pdfDrawHeader(doc, { pageWidth, contentWidth, reportTitle });

      let y = 92;
      if (reportSubtitle) {
        doc.fontSize(10).font('Helvetica-Oblique').fillColor(PDF_COLORS.textMuted);
        doc.text(reportSubtitle, contentLeft, y, { width: contentWidth, align: 'left' });
        y += 16;
      }

      const summaryBoxHeight = 62;
      doc.save();
      doc.roundedRect(contentLeft, y, contentWidth, summaryBoxHeight, 4)
        .fillAndStroke(PDF_COLORS.bgSubtle, PDF_COLORS.border);
      doc.restore();

      const summaryItems = [
        { label: 'TOTAL GROUPS', value: String(totals.groups) },
        { label: 'TOTAL MEMBERS', value: String(totals.members) },
        { label: 'GROUP LEADERS', value: String(totals.leaders) },
        { label: 'CAPACITY PER GROUP', value: String(capacity) },
      ];
      const itemWidth = contentWidth / summaryItems.length;
      summaryItems.forEach((item, i) => {
        const ix = contentLeft + i * itemWidth + 14;
        doc.fontSize(7.5).font('Helvetica-Bold').fillColor(PDF_COLORS.textMuted);
        doc.text(item.label, ix, y + 12, { width: itemWidth - 20, align: 'left' });
        doc.fontSize(17).font('Helvetica-Bold').fillColor(PDF_COLORS.textDark);
        doc.text(item.value, ix, y + 26, { width: itemWidth - 20, align: 'left' });
      });
      y += summaryBoxHeight + 22;

      function ensureSpace(needed) {
        if (y + needed > pageHeight - PDF_LAYOUT.margin - PDF_LAYOUT.footerHeight + 10) {
          doc.addPage();
          pdfDrawHeader(doc, { pageWidth, contentWidth, reportTitle });
          y = 92;
        }
      }

      function drawGroupHeader(group, index) {
        ensureSpace(80);
        const headerHeight = 44;

        doc.save();
        doc.roundedRect(contentLeft, y, contentWidth, headerHeight, 4)
          .fillAndStroke(PDF_COLORS.bgLight, PDF_COLORS.border);
        doc.restore();

        doc.save();
        doc.circle(contentLeft + 24, y + headerHeight / 2, 13)
          .fillAndStroke(PDF_COLORS.white, PDF_COLORS.textDark);
        doc.restore();

        doc.fontSize(11).font('Helvetica-Bold').fillColor(PDF_COLORS.textDark);
        doc.text(String(index), contentLeft + 18, y + headerHeight / 2 - 6, { width: 12, align: 'center' });

        doc.fontSize(13).font('Helvetica-Bold').fillColor(PDF_COLORS.textDark);
        doc.text(group.name, contentLeft + 48, y + 8, {
          width: contentWidth - 200, align: 'left', lineBreak: false, ellipsis: true,
        });

        doc.fontSize(8.5).font('Helvetica').fillColor(PDF_COLORS.textMuted);
        const metaParts = [`${(group.members || []).length} / ${capacity} members`];
        if (group.leaderName) {
          metaParts.push(`Leader: ${group.leaderName}${group.leaderRegNo ? ' (' + group.leaderRegNo + ')' : ''}`);
        }
        doc.text(metaParts.join('   •   '), contentLeft + 48, y + 26, {
          width: contentWidth - 60, align: 'left', lineBreak: false, ellipsis: true,
        });

        const isFull = (group.members || []).length >= capacity;
        const badgeText = isFull ? 'FULL' : 'OPEN';
        const badgeColor = isFull ? PDF_COLORS.dangerText : PDF_COLORS.successText;
        const badgeWidth = 44;
        const badgeX = contentRight - badgeWidth - 12;
        doc.save();
        doc.roundedRect(badgeX, y + 13, badgeWidth, 18, 9)
          .fillAndStroke(PDF_COLORS.white, badgeColor);
        doc.restore();
        doc.fontSize(8).font('Helvetica-Bold').fillColor(badgeColor);
        doc.text(badgeText, badgeX, y + 18, { width: badgeWidth, align: 'center' });

        y += headerHeight + 8;

        doc.save();
        doc.rect(contentLeft, y, contentWidth, 22).fill(PDF_COLORS.bgMedium);
        doc.restore();

        const headerY = y + 7;
        doc.fontSize(8).font('Helvetica-Bold').fillColor(PDF_COLORS.textDark);
        doc.text('#', colX.idx + 4, headerY, { width: colWidths.idx - 8, align: 'left', lineBreak: false });
        doc.text('REG NO', colX.regNo + 6, headerY, { width: colWidths.regNo - 8, align: 'left', lineBreak: false });
        doc.text('NAME', colX.name + 6, headerY, { width: colWidths.name - 8, align: 'left', lineBreak: false });
        doc.text('PHONE NUMBER', colX.phone + 6, headerY, { width: colWidths.phone - 8, align: 'left', lineBreak: false });
        doc.text('ROLE', colX.role + 6, headerY, { width: colWidths.role - 8, align: 'left', lineBreak: false });
        y += 22;
      }

      function drawMemberRow(m, idx, isLeader) {
        const rowHeight = 22;
        ensureSpace(rowHeight + 2);

        if (isLeader) {
          doc.save();
          doc.rect(contentLeft, y, contentWidth, rowHeight).fill(PDF_COLORS.bgLight);
          doc.restore();
          doc.save();
          doc.rect(contentLeft, y, 2, rowHeight).fill(PDF_COLORS.textDark);
          doc.restore();
        } else if (idx % 2 === 1) {
          doc.save();
          doc.rect(contentLeft, y, contentWidth, rowHeight).fill(PDF_COLORS.bgSubtle);
          doc.restore();
        }

        const cellY = y + 7;
        doc.fontSize(9).font('Helvetica').fillColor(PDF_COLORS.text);
        doc.text(String(idx), colX.idx + 4, cellY, {
          width: colWidths.idx - 8, align: 'left', lineBreak: false, ellipsis: true,
        });

        doc.font('Helvetica-Bold').fillColor(PDF_COLORS.textDark);
        doc.text(m.regNo || '', colX.regNo + 6, cellY, {
          width: colWidths.regNo - 8, align: 'left', lineBreak: false, ellipsis: true,
        });

        doc.font(isLeader ? 'Helvetica-Bold' : 'Helvetica').fillColor(PDF_COLORS.text);
        doc.text(m.name || '', colX.name + 6, cellY, {
          width: colWidths.name - 8, align: 'left', lineBreak: false, ellipsis: true,
        });

        doc.font('Helvetica').fillColor(PDF_COLORS.textMuted);
        doc.text(m.phone || '', colX.phone + 6, cellY, {
          width: colWidths.phone - 8, align: 'left', lineBreak: false, ellipsis: true,
        });

        if (isLeader) {
          doc.font('Helvetica-Bold').fillColor(PDF_COLORS.textDark);
          doc.text('GROUP LEADER', colX.role + 6, cellY, {
            width: colWidths.role - 8, align: 'left', lineBreak: false, ellipsis: true,
          });
        } else {
          doc.font('Helvetica').fillColor(PDF_COLORS.textMuted);
          doc.text('MEMBER', colX.role + 6, cellY, {
            width: colWidths.role - 8, align: 'left', lineBreak: false, ellipsis: true,
          });
        }

        doc.save();
        doc.moveTo(contentLeft, y + rowHeight)
          .lineTo(contentRight, y + rowHeight)
          .strokeColor(PDF_COLORS.borderLight).lineWidth(0.4).stroke();
        doc.restore();

        y += rowHeight;
      }

      if (groups.length === 0) {
        doc.fontSize(11).font('Helvetica-Oblique').fillColor(PDF_COLORS.textMuted);
        doc.text('No groups have been provisioned yet.', contentLeft, y + 20, {
          width: contentWidth, align: 'center',
        });
      } else {
        groups.forEach((group, gi) => {
          drawGroupHeader(group, gi + 1);
          const members = group.members || [];
          if (members.length === 0) {
            const emptyHeight = 26;
            doc.save();
            doc.rect(contentLeft, y, contentWidth, emptyHeight)
              .fillAndStroke(PDF_COLORS.bgSubtle, PDF_COLORS.border);
            doc.restore();
            doc.fontSize(9).font('Helvetica-Oblique').fillColor(PDF_COLORS.textMuted);
            doc.text('No members in this group yet.', contentLeft + 8, y + 8, {
              width: contentWidth - 16, align: 'left',
            });
            y += emptyHeight;
          } else {
            members.forEach((m, mi) => drawMemberRow(m, mi + 1, Boolean(m.isLeader)));
          }
          y += 18;
        });
      }

      pdfDrawFooter(doc, { pageWidth, pageHeight, contentWidth });
      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}

app.get(
  '/api/admin/export/pdf',
  pdfGate,
  requireAdmin,
  asyncHandler(async (req, res) => {
    try {
      // ONE query per collection — no N+1 loop.
      const [groups, allLeaders, maxGroupMembers, totalGroups] = await Promise.all([
        Group.find().sort({ index: 1 }).lean(),
        Member.find({ isLeader: true }).select('regNo name group').lean(),
        getMaxGroupMembers(),
        getTotalGroups(),
      ]);

      const leadersByGroup = {};
      for (const l of allLeaders) {
        leadersByGroup[String(l.group)] = { regNo: l.regNo, name: l.name };
      }

      const activeGroups = groups.filter((g) => g.index <= totalGroups);
      const activeGroupIds = activeGroups.map((g) => g._id);

      // Single query for every member of every active group.
      const allMembers = await Member.find({ group: { $in: activeGroupIds } })
        .sort({ isLeader: -1, createdAt: 1, _id: 1 })
        .select('regNo name phone isLeader createdAt group')
        .lean();

      const membersByGroup = new Map();
      for (const m of allMembers) {
        const k = String(m.group);
        if (!membersByGroup.has(k)) membersByGroup.set(k, []);
        membersByGroup.get(k).push(m);
      }

      const groupsWithMembers = activeGroups.map((g) => {
        const leader = leadersByGroup[String(g._id)] || null;
        const members = membersByGroup.get(String(g._id)) || [];
        return {
          id: String(g._id),
          name: g.name,
          index: g.index,
          memberCount: g.memberCount,
          capacity: maxGroupMembers,
          leaderName: leader ? leader.name : null,
          leaderRegNo: leader ? leader.regNo : null,
          members: members.map((m) => ({
            regNo: m.regNo,
            name: m.name,
            phone: m.phone,
            isLeader: Boolean(m.isLeader),
            createdAt: m.createdAt,
          })),
        };
      });

      const pdfBuffer = await buildGroupsPdf({
        groups: groupsWithMembers,
        reportTitle: 'Complete Group Registry',
        reportSubtitle: `All ITB9301 - Internet Computing groups and their members (${groupsWithMembers.length} group${groupsWithMembers.length === 1 ? '' : 's'}).`,
        maxGroupMembers,
      });

      const filename = `itb9301-complete-${new Date().toISOString().slice(0, 10)}.pdf`;
      console.log(`[admin] PDF export generated (${groupsWithMembers.length} groups, ${formatBytes(pdfBuffer.length)})`);

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('Content-Length', String(pdfBuffer.length));
      res.setHeader('Cache-Control', 'no-store');
      return res.status(200).end(pdfBuffer);
    } catch (pdfErr) {
      console.error('[admin-pdf] ERROR:', pdfErr && pdfErr.stack ? pdfErr.stack : pdfErr);
      throw pdfErr;
    }
  })
);

app.get(
  '/api/member/export/pdf',
  pdfGate,
  requireMember,
  asyncHandler(async (req, res) => {
    try {
      const member = await Member.findById(req._session.subjectId);
      if (!member) return fail(res, 'Session invalid.', 'SESSION_INVALID', 401);

      const group = await Group.findById(member.group);
      if (!group) return fail(res, 'Group not found.', 'NOT_FOUND', 404);

      const [members, maxGroupMembers] = await Promise.all([
        Member.find({ group: group._id })
          .sort({ isLeader: -1, createdAt: 1, _id: 1 })
          .select('regNo name phone isLeader createdAt')
          .lean(),
        getMaxGroupMembers(),
      ]);
      const leader = members.find((m) => m.isLeader) || null;

      const pdfBuffer = await buildGroupsPdf({
        groups: [
          {
            id: String(group._id),
            name: group.name,
            index: group.index,
            memberCount: group.memberCount,
            capacity: maxGroupMembers,
            leaderName: leader ? leader.name : null,
            leaderRegNo: leader ? leader.regNo : null,
            members: members.map((m) => ({
              regNo: m.regNo,
              name: m.name,
              phone: m.phone,
              isLeader: Boolean(m.isLeader),
              createdAt: m.createdAt,
            })),
          },
        ],
        reportTitle: 'Group Member Directory',
        reportSubtitle: `Group roster for "${group.name}".`,
        maxGroupMembers,
      });

      const safeName = group.name.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'group';
      const filename = `itb9301-group-${safeName}-${new Date().toISOString().slice(0, 10)}.pdf`;
      console.log(`[member] PDF export generated for "${group.name}" (${formatBytes(pdfBuffer.length)})`);

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('Content-Length', String(pdfBuffer.length));
      res.setHeader('Cache-Control', 'no-store');
      return res.status(200).end(pdfBuffer);
    } catch (pdfErr) {
      console.error('[member-pdf] ERROR:', pdfErr && pdfErr.stack ? pdfErr.stack : pdfErr);
      throw pdfErr;
    }
  })
);

/* ============================================================================
 * SECTION 13 — SSE ENDPOINT
 * ========================================================================== */

app.get('/api/admin/events', requireAdmin, (req, res) => {
  if (sseClients.size >= MAX_SSE_CLIENTS) {
    res.setHeader('Retry-After', '5');
    return fail(
      res,
      'Too many live admin connections right now. Please refresh in a few seconds.',
      'SSE_LIMIT',
      503
    );
  }

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (res.flushHeaders) res.flushHeaders();

  res.write(`event: hello\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`);

  sseClients.add(res);

  req.on('close', () => {
    sseClients.delete(res);
    try { res.end(); } catch (_) { /* ignore */ }
  });
});

/* ============================================================================
 * SECTION 14 — STATIC FILES & PAGE ROUTES
 * ========================================================================== */

const publicDir = path.join(__dirname, 'public');

app.use(
  express.static(publicDir, {
    index: false,
    maxAge: IS_PROD ? '1h' : 0,
    setHeaders(res, filePath) {
      if (filePath.endsWith('.html')) {
        res.setHeader('Cache-Control', 'no-cache');
      }
    },
  })
);

app.get('/', (req, res) => res.sendFile(path.join(publicDir, 'index.html')));

app.get(
  ['/member', '/member-login', '/member-login.html', '/member-dashboard', '/member-dashboard.html'],
  (req, res) => res.sendFile(path.join(publicDir, 'member.html'))
);

app.get(
  ['/admin', '/admin-login', '/admin-login.html', '/admin-dashboard', '/admin-dashboard.html', '/admin-group'],
  (req, res) => res.sendFile(path.join(publicDir, 'admin.html'))
);

/* ============================================================================
 * SECTION 15 — 404 & ERROR HANDLERS
 * ========================================================================== */

app.use('/api', (req, res) => fail(res, 'Endpoint not found.', 'NOT_FOUND', 404));

app.use((req, res) => {
  const notFoundPath = path.join(publicDir, '404.html');
  if (fs.existsSync(notFoundPath)) return res.status(404).sendFile(notFoundPath);
  return res.status(404).send('Not found');
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err instanceof AppError) {
    console.warn(`[error] ${err.code}: ${err.message}`);
    return fail(res, err.message, err.code, err.status);
  }

  if (err && err.name === 'ValidationError') {
    const first = Object.values(err.errors)[0];
    console.warn('[error] ValidationError:', first ? first.message : err.message);
    return fail(res, first ? first.message : 'Validation error.', 'VALIDATION', 400);
  }

  if (err && err.code === 11000) {
    console.warn('[error] Duplicate key:', JSON.stringify(err.keyPattern || {}));
    const keys = err.keyPattern || {};
    if (keys.regNo) return fail(res, 'This registration number already exists.', 'DUPLICATE_REGNO', 409);
    if (keys.deviceId) return fail(res, 'This device has already been used.', 'DEVICE_USED', 409);
    if (keys.normalizedName) return fail(res, 'A group with that name already exists.', 'DUPLICATE_GROUP', 409);
    if (keys.index) return fail(res, 'A group with that index already exists.', 'DUPLICATE_GROUP_INDEX', 409);
    return fail(res, 'Duplicate value.', 'DUPLICATE', 409);
  }

  if (err && err.name === 'CastError') {
    return fail(res, 'Invalid identifier.', 'INVALID_ID', 400);
  }

  // ---- Overload / transient-failure classification -----------------------
  const msg = String((err && err.message) || '');

  if (
    err &&
    (err.name === 'MongoNotConnectedError' ||
      /Client must be connected|buffering timed out|not connected/i.test(msg))
  ) {
    console.warn('[error] DB_UNAVAILABLE:', err.message);
    res.setHeader('Retry-After', '5');
    return fail(
      res,
      'The server is reconnecting to the database. Please retry in a few seconds.',
      'DB_UNAVAILABLE',
      503
    );
  }

  if (
    err &&
    (err.name === 'MongoWaitQueueTimeoutError' ||
      err.name === 'MongoServerSelectionError' ||
      err.name === 'MongoNetworkTimeoutError' ||
      err.name === 'MongoNetworkError' ||
      err.name === 'MongoTimeoutError' ||
      /checking out a connection|pool is exhausted|server selection timed out/i.test(msg))
  ) {
    console.warn('[error] DB_BUSY:', err.message);
    res.setHeader('Retry-After', '5');
    return fail(
      res,
      'The database is busy right now. Please retry in a few seconds.',
      'DB_BUSY',
      503
    );
  }

  if (err && (err.code === 'ECONNRESET' || err.code === 'ETIMEDOUT')) {
    res.setHeader('Retry-After', '2');
    return fail(res, 'The request timed out. Please retry.', 'TIMEOUT', 503);
  }

  console.error('[error] Unhandled:', err && err.stack ? err.stack : err);
  return fail(
    res,
    IS_PROD
      ? 'The server could not complete that request. Please retry shortly.'
      : ((err && err.message) || 'Unexpected error.'),
    'SERVER_ERROR',
    500
  );
});

/* ============================================================================
 * SECTION 16 — SERVER STARTUP & SHUTDOWN
 * ========================================================================== */

let httpServer = null;

async function start() {
  try {
    await connectDatabase();

    console.log(
      `[boot] Mongo pool: min=${CONNECT_OPTIONS.minPoolSize} max=${CONNECT_OPTIONS.maxPoolSize} ` +
        `waitQueueTimeoutMS=${CONNECT_OPTIONS.waitQueueTimeoutMS}`
    );

    try {
      const res = await ensureGroupsExist();
      if (res.created || res.deleted) {
        console.log(`[boot] groups provisioned: created=${res.created} deleted=${res.deleted}`);
      } else {
        console.log('[boot] groups provisioned: no changes');
      }
    } catch (err) {
      console.warn('[boot] ensureGroupsExist warning:', err.message);
    }

    httpServer = http.createServer(app);

    // Explicit timeouts — Node defaults are 0 (disabled) on some builds.
    httpServer.headersTimeout = 66_000;
    httpServer.keepAliveTimeout = 65_000;
    httpServer.requestTimeout = 30_000;

    httpServer.listen(PORT, '0.0.0.0', () => {
      console.log(`[boot] HTTP server listening on 0.0.0.0:${PORT}`);
      console.log(`[boot] Admin bootstrap username: ${ADMIN_USERNAME}`);
    });

    httpServer.on('error', (err) => console.error('[boot] HTTP server error:', err.message));
  } catch (err) {
    console.error('[boot] Startup failed:', err.message);
    process.exit(1);
  }
}

async function shutdown(signal) {
  console.log(`\n[shutdown] Received ${signal}. Closing gracefully...`);
  try {
    if (httpServer) {
      await new Promise((resolve) => httpServer.close(resolve));
      console.log('[shutdown] HTTP server closed.');
    }
    for (const res of sseClients) {
      try { res.end(); } catch (_) { /* ignore */ }
    }
    sseClients.clear();
    await disconnectDatabase();
  } catch (err) {
    console.error('[shutdown] Error during shutdown:', err.message);
  } finally {
    process.exit(0);
  }
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (reason) => console.error('[process] Unhandled rejection:', reason));
process.on('uncaughtException', (err) => console.error('[process] Uncaught exception:', err && err.stack ? err.stack : err));

if (require.main === module) {
  start();
}

module.exports = { app, start, CONFIG };
