import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === 'production';
const DATA_DIR = path.resolve(process.cwd(), 'data');
const DATA_FILE = path.join(DATA_DIR, 'store.json');
const DIST_DIR = path.resolve(process.cwd(), 'dist');

const OWNER_EMAIL = (process.env.ADMIN_EMAIL || 'admin@jrcc.com').trim().toLowerCase();
const OWNER_USERNAME = (process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();
const OWNER_PASSWORD = process.env.ADMIN_PASSWORD || 'jrcc2026';

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const VALID_HOURS = new Set([6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]);
const MAX_SLOTS = 16;
const RECEIPT_MAX_LEN = 250000;
const QR_IMAGE_MAX_LEN = 320000;
const SAFE_RASTER_DATA_URI_RE = /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/;

function validateQrDataUri(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === '') return '';
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.length > QR_IMAGE_MAX_LEN) return null;
  if (!SAFE_RASTER_DATA_URI_RE.test(trimmed)) return null;
  return trimmed;
}

function isValidISODate(iso: string): boolean {
  if (!DATE_RE.test(iso)) return false;
  const [y, m, d] = iso.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() === m - 1 &&
    dt.getUTCDate() === d
  );
}

interface CourtRecord {
  id: string;
  name: string;
  type: string;
  rate: number;
  active: boolean;
  sortOrder: number;
  updatedAt: string;
}

interface SettingsRecord {
  systemFee: number;
  gcashName: string;
  gcashNumber: string;
  gcashQrData: string;
  maribankName: string;
  maribankNumber: string;
  maribankQrData: string;
  updatedAt: string;
}

interface BlockedSlotRecord {
  id: string;
  date: string;
  courtId: string;
  hour: number;
  reason: string;
  createdAt: string;
}

interface BookingSlotRecord {
  courtId: string;
  courtName: string;
  hour: number;
  rate: number;
}

interface BookingRecord {
  id: string;
  playerName: string;
  phone: string;
  normalizedPhone: string;
  email: string;
  notes: string;
  date: string;
  slots: BookingSlotRecord[];
  subtotal: number;
  systemFee: number;
  total: number;
  paymentMethod: string;
  status: 'Verifying' | 'Confirmed' | 'Cancelled';
  isWalkIn: boolean;
  receiptData: string;
  stampAwarded?: boolean;
  createdAt: string;
  updatedAt: string;
}

interface AdminAccountRecord {
  id: string;
  username: string;
  email: string;
  name: string;
  role: 'owner' | 'staff';
  passwordSalt: string;
  passwordHash: string;
  createdAt: string;
}

interface PromoVoucherClaimRecord {
  id: string;
  code: string;
  customerId: string;
  customerName: string;
  customerPhone: string;
  customerEmail: string;
  stampsAtClaim: number;
  status: 'Pending' | 'Accepted' | 'Rejected';
  submittedAt: string;
  resolvedAt?: string;
}

interface CustomerRecord {
  id: string;
  name: string;
  phone: string;
  normalizedPhone: string;
  email: string;
  stamps: number;
  totalRedeemed: number;
  activeVoucherCode?: string;
  activeVoucherCreatedAt?: string;
  createdAt: string;
  updatedAt: string;
}

interface StoreData {
  settings: SettingsRecord;
  courts: CourtRecord[];
  blockedSlots: BlockedSlotRecord[];
  bookings: BookingRecord[];
  admins: AdminAccountRecord[];
  customers: CustomerRecord[];
  promoClaims: PromoVoucherClaimRecord[];
}

interface SessionInfo {
  adminId: string;
  email: string;
  username: string;
  name: string;
  role: 'owner' | 'staff';
  expiresAt: number;
}

const sessions = new Map<string, SessionInfo>();
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const loginAttempts = new Map<string, { count: number; resetAt: number }>();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 15;

function pruneExpiredSessions(): void {
  const now = Date.now();
  for (const [tok, info] of sessions.entries()) {
    if (info.expiresAt < now) sessions.delete(tok);
  }
  for (const [key, entry] of loginAttempts.entries()) {
    if (entry.resetAt < now) loginAttempts.delete(key);
  }
}

function hashPassword(password: string, salt?: string): { salt: string; hash: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { salt: actualSalt, hash };
}

function verifyPassword(password: string, salt: string, expectedHash: string): boolean {
  const computed = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHash, 'hex');
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
}

function normalizePHMobile(raw: string): string {
  let digits = String(raw || '').replace(/\D/g, '');
  if (digits.startsWith('63') && digits.length >= 12) digits = digits.slice(2);
  if (digits.startsWith('0') && digits.length >= 11) digits = digits.slice(1);
  return digits;
}

function formatPHMobile(digits: string): string {
  return `+63 ${digits.slice(0, 3)} ${digits.slice(3, 6)} ${digits.slice(6)}`;
}

function normalizeName(raw: string): string {
  return String(raw || '').trim().replace(/\s+/g, ' ').toLowerCase();
}

function createInitialStore(): StoreData {
  const now = new Date().toISOString();
  const ownerCred = hashPassword(OWNER_PASSWORD);
  return {
    settings: {
      systemFee: 50,
      gcashName: 'THE COURTSIDE ARENA',
      gcashNumber: '0917 884 2910',
      gcashQrData: '',
      maribankName: 'THE COURTSIDE ARENA',
      maribankNumber: '0918 552 7419',
      maribankQrData: '',
      updatedAt: now,
    },
    courts: [
      {
        id: 'c1',
        name: 'Court #1',
        type: 'Indoor Pro Cushion',
        rate: 150,
        active: true,
        sortOrder: 1,
        updatedAt: now,
      },
      {
        id: 'c2',
        name: 'Court #2',
        type: 'Indoor Pro Cushion',
        rate: 150,
        active: true,
        sortOrder: 2,
        updatedAt: now,
      },
    ],
    blockedSlots: [],
    bookings: [],
    admins: [
      {
        id: 'owner',
        username: OWNER_USERNAME,
        email: OWNER_EMAIL,
        name: 'Club Owner',
        role: 'owner',
        passwordSalt: ownerCred.salt,
        passwordHash: ownerCred.hash,
        createdAt: now,
      },
    ],
    customers: [],
    promoClaims: [],
  };
}

function ensureStore(): StoreData {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DATA_FILE)) {
    const initial = createInitialStore();
    saveStore(initial);
    return initial;
  }
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw) as StoreData;
    if (!Array.isArray(parsed.courts) || parsed.courts.length === 0) {
      parsed.courts = createInitialStore().courts;
    }
    let migrated = false;
    const defaultSettings = createInitialStore().settings;
    if (!parsed.settings || typeof parsed.settings !== 'object') {
      parsed.settings = defaultSettings;
      migrated = true;
    } else {
      const rawSettings = parsed.settings as unknown as Record<string, unknown>;
      const legacyMaya =
        typeof rawSettings.mayaNumber === 'string' && rawSettings.mayaNumber.trim()
          ? rawSettings.mayaNumber.trim().slice(0, 32)
          : '';
      const rawMariNumber =
        typeof rawSettings.maribankNumber === 'string' && rawSettings.maribankNumber.trim()
          ? rawSettings.maribankNumber.trim().slice(0, 32)
          : '';
      if ('mayaNumber' in rawSettings || !('maribankNumber' in rawSettings) || !('gcashName' in rawSettings)) {
        migrated = true;
      }
      parsed.settings = {
        systemFee:
          typeof rawSettings.systemFee === 'number' &&
          Number.isFinite(rawSettings.systemFee) &&
          rawSettings.systemFee >= 0
            ? Math.round(rawSettings.systemFee)
            : defaultSettings.systemFee,
        gcashName:
          typeof rawSettings.gcashName === 'string' && rawSettings.gcashName.trim()
            ? rawSettings.gcashName.trim().slice(0, 80)
            : defaultSettings.gcashName,
        gcashNumber:
          typeof rawSettings.gcashNumber === 'string' && rawSettings.gcashNumber.trim()
            ? rawSettings.gcashNumber.trim().slice(0, 32)
            : defaultSettings.gcashNumber,
        gcashQrData: validateQrDataUri(rawSettings.gcashQrData) ?? '',
        maribankName:
          typeof rawSettings.maribankName === 'string' && rawSettings.maribankName.trim()
            ? rawSettings.maribankName.trim().slice(0, 80)
            : defaultSettings.maribankName,
        maribankNumber: rawMariNumber || legacyMaya || defaultSettings.maribankNumber,
        maribankQrData: validateQrDataUri(rawSettings.maribankQrData) ?? '',
        updatedAt:
          typeof rawSettings.updatedAt === 'string' && rawSettings.updatedAt.trim()
            ? rawSettings.updatedAt
            : defaultSettings.updatedAt,
      };
    }
    if (!Array.isArray(parsed.blockedSlots)) parsed.blockedSlots = [];
    if (!Array.isArray(parsed.bookings)) parsed.bookings = [];
    if (!Array.isArray(parsed.customers)) parsed.customers = [];
    if (!Array.isArray(parsed.promoClaims)) parsed.promoClaims = [];
    // Normalize existing bookings & customers to include normalizedPhone and stamp fields cleanly
    for (const b of parsed.bookings) {
      if (!b.isWalkIn && !b.normalizedPhone && b.phone) {
        const d = normalizePHMobile(b.phone);
        if (d.length === 10) {
          b.normalizedPhone = d;
          migrated = true;
        }
      }
    }
    for (const c of parsed.customers) {
      if (!c.normalizedPhone && c.phone) {
        const d = normalizePHMobile(c.phone);
        if (d.length === 10) {
          c.normalizedPhone = d;
          migrated = true;
        }
      }
      if (typeof c.stamps !== 'number' || !Number.isFinite(c.stamps)) {
        c.stamps = 0;
        migrated = true;
      }
      const clamped = Math.max(0, Math.min(10, Math.floor(c.stamps)));
      if (clamped !== c.stamps) {
        c.stamps = clamped;
        migrated = true;
      }
      if (typeof c.totalRedeemed !== 'number' || !Number.isFinite(c.totalRedeemed)) {
        c.totalRedeemed = 0;
        migrated = true;
      }
      if (c.stamps >= 10 && !c.activeVoucherCode) {
        c.activeVoucherCode = `JRCC-GOLD-${Date.now().toString(36).slice(-4).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        c.activeVoucherCreatedAt = new Date().toISOString();
        migrated = true;
      }
    }
    if (migrated) saveStore(parsed);
    if (!Array.isArray(parsed.admins) || parsed.admins.length === 0) {
      parsed.admins = createInitialStore().admins;
    }
    // Always keep the configured fixed owner account present and synced with explicit env secrets
    let ownerAccount = parsed.admins.find((a) => a.id === 'owner') || parsed.admins.find((a) => a.role === 'owner');
    if (!ownerAccount) {
      const cred = hashPassword(OWNER_PASSWORD);
      ownerAccount = {
        id: 'owner',
        username: OWNER_USERNAME,
        email: OWNER_EMAIL,
        name: 'Club Owner',
        role: 'owner',
        passwordSalt: cred.salt,
        passwordHash: cred.hash,
        createdAt: new Date().toISOString(),
      };
      parsed.admins.unshift(ownerAccount);
      saveStore(parsed);
    } else if (process.env.ADMIN_EMAIL || process.env.ADMIN_USERNAME || process.env.ADMIN_PASSWORD) {
      let changed = false;
      if (process.env.ADMIN_EMAIL && ownerAccount.email !== OWNER_EMAIL) {
        ownerAccount.email = OWNER_EMAIL;
        changed = true;
      }
      if (process.env.ADMIN_USERNAME && ownerAccount.username !== OWNER_USERNAME) {
        ownerAccount.username = OWNER_USERNAME;
        changed = true;
      }
      if (
        process.env.ADMIN_PASSWORD &&
        !verifyPassword(OWNER_PASSWORD, ownerAccount.passwordSalt, ownerAccount.passwordHash)
      ) {
        const cred = hashPassword(OWNER_PASSWORD);
        ownerAccount.passwordSalt = cred.salt;
        ownerAccount.passwordHash = cred.hash;
        changed = true;
      }
      if (changed) saveStore(parsed);
    }
    return parsed;
  } catch {
    const fresh = createInitialStore();
    saveStore(fresh);
    return fresh;
  }
}

function saveStore(data: StoreData): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmpFile = `${DATA_FILE}.${process.pid}.${Date.now()}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (err) {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {}
    throw err;
  }
}

let store: StoreData = ensureStore();

function sanitizeAdmin(a: AdminAccountRecord) {
  return {
    id: a.id,
    username: a.username,
    email: a.email,
    name: a.name,
    role: a.role,
    createdAt: a.createdAt,
  };
}

function buildPublicLocks(dateFilter?: string) {
  const locks: Array<{
    id: string;
    date: string;
    courtId: string;
    courtName: string;
    hour: number;
    status: 'Verifying' | 'Confirmed';
  }> = [];
  for (const b of store.bookings) {
    if (b.status === 'Cancelled') continue;
    if (dateFilter && b.date !== dateFilter) continue;
    for (const s of b.slots) {
      locks.push({
        id: `${b.date}_${s.courtId}_${s.hour}`,
        date: b.date,
        courtId: s.courtId,
        courtName: s.courtName,
        hour: s.hour,
        status: b.status === 'Confirmed' ? 'Confirmed' : 'Verifying',
      });
    }
  }
  return locks;
}

function hasSlotConflict(
  date: string,
  courtId: string,
  hour: number,
  excludeBookingId?: string,
): string | null {
  const court = store.courts.find((c) => c.id === courtId);
  if (!court || !court.active) return 'Selected court is closed.';
  if (store.blockedSlots.some((bl) => bl.date === date && bl.courtId === courtId && bl.hour === hour)) {
    return 'Selected slot is blocked for maintenance.';
  }
  for (const b of store.bookings) {
    if (b.status === 'Cancelled' || b.id === excludeBookingId) continue;
    if (b.date === date && b.slots.some((s) => s.courtId === courtId && s.hour === hour)) {
      return `Slot ${hour}:00 on ${court.name} is already ${b.status.toLowerCase()}.`;
    }
  }
  return null;
}

function extractToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ error: 'Admin sign-in required.' });
    return;
  }
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (token) sessions.delete(token);
    res.status(401).json({ error: 'Admin session expired. Please sign in again.' });
    return;
  }
  // Ensure account still exists in store (instant revocation when deleted)
  if (!store.admins.some((a) => a.id === session.adminId)) {
    sessions.delete(token);
    res.status(401).json({ error: 'Admin account no longer active.' });
    return;
  }
  (req as Request & { adminSession?: SessionInfo }).adminSession = session;
  next();
}

function makeRefId(prefix = 'JRCC'): string {
  for (let attempt = 0; attempt < 10; attempt++) {
    const rand = Math.floor(1000 + Math.random() * 9000);
    const tail = crypto.randomBytes(2).toString('hex').toUpperCase().slice(0, 3);
    const id = `${prefix}-${rand}${tail}`;
    if (!store.bookings.some((b) => b.id === id)) return id;
  }
  return `${prefix}-${Date.now().toString(36).toUpperCase()}`;
}

function makePromoCode(): string {
  const existingCodes = new Set<string>([
    ...store.customers.map((c) => c.activeVoucherCode || '').filter(Boolean),
    ...store.promoClaims.map((p) => p.code),
  ]);
  for (let attempt = 0; attempt < 12; attempt++) {
    const timePart = Date.now().toString(36).slice(-4).toUpperCase();
    const randPart = crypto.randomBytes(3).toString('hex').toUpperCase().slice(0, 4);
    const code = `JRCC-GOLD-${timePart}-${randPart}`;
    if (!existingCodes.has(code)) return code;
  }
  return `JRCC-GOLD-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function syncCustomerMilestone(customer: CustomerRecord): boolean {
  let changed = false;
  const clamped = Math.max(0, Math.min(10, Math.floor(Number(customer.stamps) || 0)));
  if (customer.stamps !== clamped) {
    customer.stamps = clamped;
    changed = true;
  }
  if (customer.stamps >= 10) {
    if (!customer.activeVoucherCode) {
      customer.activeVoucherCode = makePromoCode();
      customer.activeVoucherCreatedAt = new Date().toISOString();
      changed = true;
    }
  } else {
    if (customer.activeVoucherCode || customer.activeVoucherCreatedAt) {
      delete customer.activeVoucherCode;
      delete customer.activeVoucherCreatedAt;
      changed = true;
    }
    const beforeLen = store.promoClaims.length;
    store.promoClaims = store.promoClaims.filter(
      (p) => !(p.customerId === customer.id && p.status === 'Pending'),
    );
    if (store.promoClaims.length !== beforeLen) changed = true;
  }
  return changed;
}

function findIsolatedCustomer(name: string, digits: string): CustomerRecord | undefined {
  const targetName = normalizeName(name);
  return store.customers.find(
    (c) => c.normalizedPhone === digits && normalizeName(c.name) === targetName,
  );
}

function upsertCustomer(name: string, digits: string, email: string): CustomerRecord {
  const now = new Date().toISOString();
  const formatted = formatPHMobile(digits);
  const existing = findIsolatedCustomer(name, digits);
  if (existing) {
    existing.name = name;
    existing.phone = formatted;
    if (email) existing.email = email;
    existing.updatedAt = now;
    return existing;
  }
  const created: CustomerRecord = {
    id: `cust_${crypto.randomBytes(6).toString('hex')}`,
    name,
    phone: formatted,
    normalizedPhone: digits,
    email,
    stamps: 0,
    totalRedeemed: 0,
    createdAt: now,
    updatedAt: now,
  };
  store.customers.unshift(created);
  return created;
}

function buildCustomerStampSummary(name: string, digits: string) {
  const customer = findIsolatedCustomer(name, digits);
  if (!customer) {
    return {
      stamps: 0,
      totalRedeemed: 0,
      activeVoucherCode: null,
      activeVoucherCreatedAt: null,
      pendingClaim: null,
      latestResolvedClaim: null,
      voucherHistory: [],
    };
  }
  if (syncCustomerMilestone(customer)) {
    saveStore(store);
  }
  const claims = store.promoClaims.filter((p) => p.customerId === customer.id);
  const pendingClaim = claims.find((p) => p.status === 'Pending') || null;
  const voucherHistory = claims
    .filter((p) => p.status !== 'Pending')
    .sort((a, b) =>
      String(b.resolvedAt || b.submittedAt || '').localeCompare(
        String(a.resolvedAt || a.submittedAt || ''),
      ),
    );
  const latestResolvedClaim = voucherHistory[0] || null;
  return {
    stamps: customer.stamps,
    totalRedeemed: customer.totalRedeemed || 0,
    activeVoucherCode: customer.activeVoucherCode || null,
    activeVoucherCreatedAt: customer.activeVoucherCreatedAt || null,
    pendingClaim,
    latestResolvedClaim,
    voucherHistory,
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1.5mb' }));

  // ---------- Public Venue & Non-PII Availability ----------
  app.get('/api/venue', (req: Request, res: Response) => {
    const dateParam = typeof req.query.date === 'string' && isValidISODate(req.query.date)
      ? req.query.date
      : undefined;
    const today = typeof req.query.today === 'string' && isValidISODate(req.query.today)
      ? req.query.today
      : undefined;

    const courts = [...store.courts].sort((a, b) => a.sortOrder - b.sortOrder);
    const blockedSlots = dateParam
      ? store.blockedSlots.filter((b) => b.date === dateParam || (today && b.date === today))
      : store.blockedSlots;
    const locks = buildPublicLocks();

    res.json({
      courts,
      settings: store.settings,
      blockedSlots,
      locks: dateParam
        ? locks.filter((l) => l.date === dateParam || (today && l.date === today))
        : locks,
    });
  });

  // ---------- Public Customer Booking Creation (No Google / No Password) ----------
  app.post('/api/bookings', (req: Request, res: Response) => {
    const body = req.body || {};
    const playerName = String(body.playerName || '').trim().slice(0, 100);
    const phoneDigits = normalizePHMobile(String(body.phone || ''));
    const email = String(body.email || '').trim().slice(0, 120);
    const notes = String(body.notes || '').trim().slice(0, 300);
    const date = String(body.date || '');
    const paymentMethod = body.paymentMethod === 'MariBank' ? 'MariBank' : 'GCash';
    const receiptData = String(body.receiptData || '');
    const rawSlots = Array.isArray(body.slots) ? body.slots : [];

    if (!playerName) {
      res.status(400).json({ error: 'Full name is required.' });
      return;
    }
    if (phoneDigits.length !== 10 || !phoneDigits.startsWith('9')) {
      res.status(400).json({ error: 'Enter a valid 10-digit PH mobile number (e.g. 9171234567).' });
      return;
    }
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Enter a valid optional email address or leave it blank.' });
      return;
    }
    if (!isValidISODate(date)) {
      res.status(400).json({ error: 'Invalid booking date.' });
      return;
    }
    if (rawSlots.length < 1 || rawSlots.length > MAX_SLOTS) {
      res.status(400).json({ error: 'Select between 1 and 16 slots.' });
      return;
    }
    if (!receiptData.startsWith('data:image/') || receiptData.length > RECEIPT_MAX_LEN) {
      res.status(400).json({ error: 'Please upload a valid payment screenshot.' });
      return;
    }

    const seenKeys = new Set<string>();
    const validatedSlots: BookingSlotRecord[] = [];
    for (const s of rawSlots) {
      const courtId = String(s?.courtId || '');
      const hour = Number(s?.hour);
      if (!VALID_HOURS.has(hour)) {
        res.status(400).json({ error: 'Invalid time slot hour.' });
        return;
      }
      const key = `${courtId}_${hour}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      const conflict = hasSlotConflict(date, courtId, hour);
      if (conflict) {
        res.status(409).json({ error: conflict });
        return;
      }
      const court = store.courts.find((c) => c.id === courtId);
      if (!court) {
        res.status(400).json({ error: 'Selected court does not exist.' });
        return;
      }
      validatedSlots.push({
        courtId: court.id,
        courtName: court.name,
        hour,
        rate: court.rate,
      });
    }
    if (validatedSlots.length === 0) {
      res.status(400).json({ error: 'Select at least one valid slot.' });
      return;
    }

    const subtotal = validatedSlots.reduce((sum, s) => sum + s.rate, 0);
    const systemFee = Math.max(0, Number(store.settings.systemFee) || 0);
    const now = new Date().toISOString();

    const booking: BookingRecord = {
      id: makeRefId('JRCC'),
      playerName,
      phone: formatPHMobile(phoneDigits),
      normalizedPhone: phoneDigits,
      email,
      notes,
      date,
      slots: validatedSlots.sort((a, b) => a.courtId.localeCompare(b.courtId) || a.hour - b.hour),
      subtotal,
      systemFee,
      total: subtotal + systemFee,
      paymentMethod,
      status: 'Verifying',
      isWalkIn: false,
      receiptData,
      createdAt: now,
      updatedAt: now,
    };

    store.bookings.unshift(booking);
    upsertCustomer(playerName, phoneDigits, email);
    saveStore(store);

    res.status(201).json({
      booking: {
        id: booking.id,
        playerName: booking.playerName,
        phone: booking.phone,
        email: booking.email,
        notes: booking.notes,
        date: booking.date,
        slots: booking.slots,
        subtotal: booking.subtotal,
        systemFee: booking.systemFee,
        total: booking.total,
        paymentMethod: booking.paymentMethod,
        status: booking.status,
        isWalkIn: booking.isWalkIn,
        receiptData: '',
        createdAt: booking.createdAt,
        updatedAt: booking.updatedAt,
      },
    });
  });

  // ---------- Customer Booking Lookup (Strictly matches Name + Mobile Number) ----------
  app.post('/api/customer/bookings', (req: Request, res: Response) => {
    const rawName = normalizeName(String(req.body?.name || ''));
    const digits = normalizePHMobile(String(req.body?.phone || ''));

    if (!rawName || digits.length !== 10 || !digits.startsWith('9')) {
      res.status(400).json({ error: 'Enter both your full name and a valid 10-digit PH mobile number.' });
      return;
    }

    const matches = store.bookings
      .filter((b) => !b.isWalkIn && b.normalizedPhone === digits && normalizeName(b.playerName) === rawName)
      .map((b) => ({
        id: b.id,
        playerName: b.playerName,
        phone: b.phone,
        email: b.email,
        notes: b.notes,
        date: b.date,
        slots: b.slots,
        subtotal: b.subtotal,
        systemFee: b.systemFee,
        total: b.total,
        paymentMethod: b.paymentMethod,
        status: b.status,
        isWalkIn: b.isWalkIn,
        stampAwarded: Boolean(b.stampAwarded),
        receiptData: '',
        createdAt: b.createdAt,
        updatedAt: b.updatedAt,
      }));

    const matchedCustomer = findIsolatedCustomer(rawName, digits);
    const stampSummary = buildCustomerStampSummary(rawName, digits);
    res.json({
      bookings: matches,
      stampSummary,
      customerProfile: matchedCustomer
        ? {
            name: matchedCustomer.name,
            phone: matchedCustomer.normalizedPhone,
            email: matchedCustomer.email || '',
          }
        : null,
    });
  });

  // ---------- Customer Pass 10-Stamp Gold Promo Voucher to Admin ----------
  app.post('/api/customer/vouchers/pass', (req: Request, res: Response) => {
    const rawName = String(req.body?.name || '').trim();
    const digits = normalizePHMobile(String(req.body?.phone || ''));
    const code = String(req.body?.code || '').trim().toUpperCase();

    if (!rawName || digits.length !== 10 || !digits.startsWith('9') || !code) {
      res.status(400).json({ error: 'Name, valid 10-digit PH mobile number, and promo code are required.' });
      return;
    }

    const customer = findIsolatedCustomer(rawName, digits);
    if (!customer) {
      res.status(404).json({ error: 'Customer profile not found.' });
      return;
    }
    syncCustomerMilestone(customer);
    if (customer.stamps < 10 || !customer.activeVoucherCode) {
      res.status(400).json({ error: 'You need 10 stamps before passing a promo voucher.' });
      return;
    }
    if (customer.activeVoucherCode !== code) {
      res.status(400).json({ error: 'Promo code does not match your active 10-stamp reward.' });
      return;
    }

    const existingPending = store.promoClaims.find(
      (p) => p.customerId === customer.id && p.code === code && p.status === 'Pending',
    );
    if (existingPending) {
      res.json({
        claim: existingPending,
        stampSummary: buildCustomerStampSummary(customer.name, digits),
      });
      return;
    }

    const claim: PromoVoucherClaimRecord = {
      id: `clm_${crypto.randomBytes(6).toString('hex')}`,
      code,
      customerId: customer.id,
      customerName: customer.name,
      customerPhone: customer.phone,
      customerEmail: customer.email || '',
      stampsAtClaim: customer.stamps,
      status: 'Pending',
      submittedAt: new Date().toISOString(),
    };
    store.promoClaims.unshift(claim);
    saveStore(store);

    res.status(201).json({
      claim,
      stampSummary: buildCustomerStampSummary(customer.name, digits),
    });
  });

  // ---------- Admin Auth Routes (Email or Username + Password) ----------
  app.post('/api/admin/login', (req: Request, res: Response) => {
    pruneExpiredSessions();
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const attempt = loginAttempts.get(clientIp);
    if (attempt && attempt.count >= MAX_LOGIN_ATTEMPTS && attempt.resetAt > Date.now()) {
      res.status(429).json({ error: 'Too many failed login attempts. Please try again in 15 minutes.' });
      return;
    }

    const identifier = String(req.body?.identifier || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!identifier || !password) {
      res.status(400).json({ error: 'Enter your email/username and password.' });
      return;
    }

    const account = store.admins.find(
      (a) => a.email.toLowerCase() === identifier || a.username.toLowerCase() === identifier,
    );
    if (!account || !verifyPassword(password, account.passwordSalt, account.passwordHash)) {
      const now = Date.now();
      const nextCount = attempt && attempt.resetAt > now ? attempt.count + 1 : 1;
      loginAttempts.set(clientIp, {
        count: nextCount,
        resetAt: attempt && attempt.resetAt > now ? attempt.resetAt : now + LOGIN_WINDOW_MS,
      });
      res.status(401).json({ error: 'Invalid email/username or password.' });
      return;
    }

    loginAttempts.delete(clientIp);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, {
      adminId: account.id,
      email: account.email,
      username: account.username,
      name: account.name,
      role: account.role,
      expiresAt: Date.now() + SESSION_TTL_MS,
    });

    res.json({ token, admin: sanitizeAdmin(account) });
  });

  app.post('/api/admin/logout', (req: Request, res: Response) => {
    const token = extractToken(req);
    if (token) sessions.delete(token);
    res.json({ ok: true });
  });

  app.get('/api/admin/me', requireAdmin, (req: Request, res: Response) => {
    const session = (req as Request & { adminSession: SessionInfo }).adminSession;
    const acc = store.admins.find((a) => a.id === session.adminId);
    if (!acc) {
      res.status(401).json({ error: 'Session invalid.' });
      return;
    }
    res.json({ admin: sanitizeAdmin(acc) });
  });

  // ---------- Protected Admin Data & Operations ----------
  app.get('/api/admin/overview', requireAdmin, (_req: Request, res: Response) => {
    res.json({
      courts: [...store.courts].sort((a, b) => a.sortOrder - b.sortOrder),
      settings: store.settings,
      blockedSlots: store.blockedSlots,
      bookings: store.bookings,
      admins: store.admins.map(sanitizeAdmin),
      customers: store.customers,
      promoClaims: store.promoClaims,
    });
  });

  app.post('/api/admin/bookings/:id/status', requireAdmin, (req: Request, res: Response) => {
    const booking = store.bookings.find((b) => b.id === req.params.id);
    if (!booking) {
      res.status(404).json({ error: 'Booking not found.' });
      return;
    }
    const status = String(req.body?.status || '');
    if (status !== 'Confirmed' && status !== 'Cancelled' && status !== 'Verifying') {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    // Prevent double-booking when re-activating a previously cancelled reservation
    if (booking.status === 'Cancelled' && status !== 'Cancelled') {
      for (const s of booking.slots) {
        const conflict = hasSlotConflict(booking.date, s.courtId, s.hour, booking.id);
        if (conflict) {
          res.status(409).json({ error: `Cannot re-approve: ${conflict}` });
          return;
        }
      }
    }
    booking.status = status;
    booking.updatedAt = new Date().toISOString();

    let stampAwardedNow = false;
    if (
      status === 'Confirmed' &&
      !booking.isWalkIn &&
      !booking.stampAwarded &&
      booking.normalizedPhone &&
      booking.normalizedPhone.length === 10
    ) {
      const customer = upsertCustomer(booking.playerName, booking.normalizedPhone, booking.email || '');
      if (customer.stamps < 10) {
        booking.stampAwarded = true;
        customer.stamps += 1;
        stampAwardedNow = true;
      }
      syncCustomerMilestone(customer);
      customer.updatedAt = booking.updatedAt;
    }

    saveStore(store);
    res.json({ booking, stampAwarded: stampAwardedNow });
  });

  app.post('/api/admin/walkin', requireAdmin, (req: Request, res: Response) => {
    const playerName = String(req.body?.playerName || '').trim().slice(0, 100);
    const date = String(req.body?.date || '');
    const courtId = String(req.body?.courtId || '');
    const hour = Number(req.body?.hour);
    const method = String(req.body?.method || 'Cash (Front Desk)').slice(0, 40);

    if (!playerName || !isValidISODate(date) || !VALID_HOURS.has(hour)) {
      res.status(400).json({ error: 'Please complete player name, date, court, and hour.' });
      return;
    }
    const conflict = hasSlotConflict(date, courtId, hour);
    if (conflict) {
      res.status(409).json({ error: conflict });
      return;
    }
    const court = store.courts.find((c) => c.id === courtId);
    if (!court) {
      res.status(400).json({ error: 'Selected court does not exist.' });
      return;
    }
    const now = new Date().toISOString();
    const booking: BookingRecord = {
      id: makeRefId('WALK'),
      playerName,
      phone: 'Front Desk',
      normalizedPhone: '',
      email: '',
      notes: 'Walk-in reservation',
      date,
      slots: [{ courtId: court.id, courtName: court.name, hour, rate: court.rate }],
      subtotal: court.rate,
      systemFee: 0,
      total: court.rate,
      paymentMethod: method,
      status: 'Confirmed',
      isWalkIn: true,
      receiptData: '',
      createdAt: now,
      updatedAt: now,
    };
    store.bookings.unshift(booking);
    saveStore(store);
    res.status(201).json({ booking });
  });

  app.put('/api/admin/settings', requireAdmin, (req: Request, res: Response) => {
    const systemFee = Math.round(Math.max(0, Math.min(10000, Number(req.body?.systemFee) || 0)));
    const gcashName = (String(req.body?.gcashName || '').trim() || 'THE COURTSIDE ARENA').slice(0, 80);
    const gcashNumber = String(req.body?.gcashNumber || '').trim().slice(0, 32);
    const maribankName = (String(req.body?.maribankName || '').trim() || 'THE COURTSIDE ARENA').slice(0, 80);
    const maribankNumber = String(req.body?.maribankNumber || '').trim().slice(0, 32);
    if (gcashNumber.length < 4 || maribankNumber.length < 4) {
      res.status(400).json({ error: 'Enter valid GCash and MariBank numbers.' });
      return;
    }
    const gcashQrData = validateQrDataUri(req.body?.gcashQrData);
    if (gcashQrData === null) {
      res.status(400).json({ error: 'Invalid GCash QR image. Upload a PNG, JPG, or WebP image.' });
      return;
    }
    const maribankQrData = validateQrDataUri(req.body?.maribankQrData);
    if (maribankQrData === null) {
      res.status(400).json({ error: 'Invalid MariBank QR image. Upload a PNG, JPG, or WebP image.' });
      return;
    }
    store.settings = {
      systemFee,
      gcashName,
      gcashNumber,
      gcashQrData,
      maribankName,
      maribankNumber,
      maribankQrData,
      updatedAt: new Date().toISOString(),
    };
    saveStore(store);
    res.json({ settings: store.settings });
  });

  app.post('/api/admin/courts', requireAdmin, (_req: Request, res: Response) => {
    const existingNames = new Set(store.courts.map((c) => c.name.trim().toLowerCase()));
    let num = store.courts.length + 1;
    while (existingNames.has(`court #${num}`)) {
      num += 1;
    }
    const nextSort = store.courts.reduce((max, c) => Math.max(max, c.sortOrder || 0), 0) + 1;
    const court: CourtRecord = {
      id: `c_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
      name: `Court #${num}`,
      type: 'Indoor Pro Cushion',
      rate: 150,
      active: true,
      sortOrder: nextSort,
      updatedAt: new Date().toISOString(),
    };
    store.courts.push(court);
    saveStore(store);
    res.status(201).json({ court });
  });

  app.patch('/api/admin/courts/:id', requireAdmin, (req: Request, res: Response) => {
    const court = store.courts.find((c) => c.id === req.params.id);
    if (!court) {
      res.status(404).json({ error: 'Court not found.' });
      return;
    }
    if (typeof req.body?.name === 'string' && req.body.name.trim()) {
      court.name = req.body.name.trim().slice(0, 60);
    }
    if (typeof req.body?.type === 'string' && req.body.type.trim()) {
      court.type = req.body.type.trim().slice(0, 80);
    }
    if (typeof req.body?.rate === 'number' && Number.isFinite(req.body.rate)) {
      court.rate = Math.max(0, Math.min(50000, Math.round(req.body.rate)));
    }
    if (typeof req.body?.active === 'boolean') {
      court.active = req.body.active;
    }
    court.updatedAt = new Date().toISOString();
    saveStore(store);
    res.json({ court });
  });

  app.delete('/api/admin/courts/:id', requireAdmin, (req: Request, res: Response) => {
    if (!store.courts.some((c) => c.id === req.params.id)) {
      res.status(404).json({ error: 'Court not found.' });
      return;
    }
    if (store.courts.length <= 1) {
      res.status(400).json({ error: 'At least one court must remain.' });
      return;
    }
    store.courts = store.courts.filter((c) => c.id !== req.params.id);
    store.blockedSlots = store.blockedSlots.filter((b) => b.courtId !== req.params.id);
    saveStore(store);
    res.json({ ok: true });
  });

  app.post('/api/admin/blocks', requireAdmin, (req: Request, res: Response) => {
    const date = String(req.body?.date || '');
    const courtId = String(req.body?.courtId || '');
    const hour = Number(req.body?.hour);
    const reason = (String(req.body?.reason || '').trim() || 'Maintenance').slice(0, 80);
    if (!isValidISODate(date) || !VALID_HOURS.has(hour) || !store.courts.some((c) => c.id === courtId)) {
      res.status(400).json({ error: 'Invalid blocked slot details.' });
      return;
    }
    if (store.blockedSlots.some((b) => b.date === date && b.courtId === courtId && b.hour === hour)) {
      res.status(409).json({ error: 'That time slot is already blocked.' });
      return;
    }
    const block: BlockedSlotRecord = {
      id: `blk_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
      date,
      courtId,
      hour,
      reason,
      createdAt: new Date().toISOString(),
    };
    store.blockedSlots.push(block);
    saveStore(store);
    res.status(201).json({ block });
  });

  app.delete('/api/admin/blocks/:id', requireAdmin, (req: Request, res: Response) => {
    const exists = store.blockedSlots.some((b) => b.id === req.params.id);
    if (!exists) {
      res.status(404).json({ error: 'Blocked slot not found.' });
      return;
    }
    store.blockedSlots = store.blockedSlots.filter((b) => b.id !== req.params.id);
    saveStore(store);
    res.json({ ok: true });
  });

  // ---------- Admin Management (Add / Remove Admins & Update Password) ----------
  app.post('/api/admin/admins', requireAdmin, (req: Request, res: Response) => {
    const username = String(req.body?.username || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
    const email = String(req.body?.email || '').trim().toLowerCase();
    const name = String(req.body?.name || '').trim().slice(0, 100);
    const password = String(req.body?.password || '');
    const role = req.body?.role === 'owner' ? 'owner' : 'staff';

    if (!username || username.length < 3) {
      res.status(400).json({ error: 'Username must be at least 3 characters (letters, numbers, . _ -).' });
      return;
    }
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    if (!name) {
      res.status(400).json({ error: 'Enter a display name.' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters.' });
      return;
    }
    if (store.admins.some((a) => a.username === username || a.email === email)) {
      res.status(409).json({ error: 'An admin with that username or email already exists.' });
      return;
    }

    const cred = hashPassword(password);
    const admin: AdminAccountRecord = {
      id: `adm_${crypto.randomBytes(6).toString('hex')}`,
      username,
      email,
      name,
      role,
      passwordSalt: cred.salt,
      passwordHash: cred.hash,
      createdAt: new Date().toISOString(),
    };
    store.admins.push(admin);
    saveStore(store);
    res.status(201).json({ admin: sanitizeAdmin(admin) });
  });

  app.delete('/api/admin/admins/:id', requireAdmin, (req: Request, res: Response) => {
    const session = (req as Request & { adminSession: SessionInfo }).adminSession;
    const target = store.admins.find((a) => a.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: 'Admin account not found.' });
      return;
    }
    if (target.id === session.adminId) {
      res.status(400).json({ error: 'You cannot remove the account you are signed in with.' });
      return;
    }
    if (target.role === 'owner' && store.admins.filter((a) => a.role === 'owner').length <= 1) {
      res.status(400).json({ error: 'At least one owner account must remain.' });
      return;
    }
    store.admins = store.admins.filter((a) => a.id !== req.params.id);
    for (const [tok, s] of sessions.entries()) {
      if (s.adminId === target.id) sessions.delete(tok);
    }
    saveStore(store);
    res.json({ ok: true });
  });

  app.patch('/api/admin/password', requireAdmin, (req: Request, res: Response) => {
    const session = (req as Request & { adminSession: SessionInfo }).adminSession;
    const acc = store.admins.find((a) => a.id === session.adminId);
    if (!acc) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    const hasUsernameInput = typeof req.body?.username === 'string' && req.body.username.trim().length > 0;
    const newUsername = hasUsernameInput
      ? req.body.username.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '')
      : '';
    const newEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';

    if (!verifyPassword(currentPassword, acc.passwordSalt, acc.passwordHash)) {
      res.status(400).json({ error: 'Current password is incorrect.' });
      return;
    }
    if (hasUsernameInput && newUsername.length < 3) {
      res.status(400).json({ error: 'Username must be at least 3 characters (letters, numbers, . _ -).' });
      return;
    }
    if (newEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newEmail)) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    if (newEmail && store.admins.some((a) => a.id !== acc.id && a.email === newEmail)) {
      res.status(409).json({ error: 'That email is already used by another admin.' });
      return;
    }
    if (newUsername && store.admins.some((a) => a.id !== acc.id && a.username === newUsername)) {
      res.status(409).json({ error: 'That username is already used by another admin.' });
      return;
    }
    if (newPassword && newPassword.length < 6) {
      res.status(400).json({ error: 'New password must be at least 6 characters.' });
      return;
    }
    if (newEmail) {
      acc.email = newEmail;
      session.email = newEmail;
    }
    if (newUsername) {
      acc.username = newUsername;
      session.username = newUsername;
    }
    if (newPassword) {
      const cred = hashPassword(newPassword);
      acc.passwordSalt = cred.salt;
      acc.passwordHash = cred.hash;
    }
    saveStore(store);
    res.json({ admin: sanitizeAdmin(acc) });
  });

  // ---------- Customer Directory Management (Add / Remove Customers) ----------
  app.post('/api/admin/customers', requireAdmin, (req: Request, res: Response) => {
    const name = String(req.body?.name || '').trim().slice(0, 100);
    const digits = normalizePHMobile(String(req.body?.phone || ''));
    const email = String(req.body?.email || '').trim().slice(0, 120);
    if (!name || digits.length !== 10 || !digits.startsWith('9')) {
      res.status(400).json({ error: 'Enter a customer name and valid 10-digit PH mobile number.' });
      return;
    }
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: 'Enter a valid email address or leave it blank.' });
      return;
    }
    const customer = upsertCustomer(name, digits, email);
    saveStore(store);
    res.status(201).json({ customer });
  });

  app.delete('/api/admin/customers/:id', requireAdmin, (req: Request, res: Response) => {
    const exists = store.customers.some((c) => c.id === req.params.id);
    if (!exists) {
      res.status(404).json({ error: 'Customer not found.' });
      return;
    }
    store.customers = store.customers.filter((c) => c.id !== req.params.id);
    store.promoClaims = store.promoClaims.filter(
      (p) => !(p.customerId === req.params.id && p.status === 'Pending'),
    );
    saveStore(store);
    res.json({ ok: true });
  });

  // ---------- Admin Manual Stamp Control & Promo Voucher Decisions ----------
  app.patch('/api/admin/customers/:id/stamps', requireAdmin, (req: Request, res: Response) => {
    const customer = store.customers.find((c) => c.id === req.params.id);
    if (!customer) {
      res.status(404).json({ error: 'Customer not found.' });
      return;
    }
    if (typeof req.body?.stamps === 'number' && Number.isFinite(req.body.stamps)) {
      customer.stamps = Math.max(0, Math.min(10, Math.floor(req.body.stamps)));
    } else if (typeof req.body?.delta === 'number' && Number.isFinite(req.body.delta)) {
      customer.stamps = Math.max(0, Math.min(10, Math.floor((customer.stamps || 0) + req.body.delta)));
    } else {
      res.status(400).json({ error: 'Provide a valid stamp count or delta.' });
      return;
    }
    syncCustomerMilestone(customer);
    customer.updatedAt = new Date().toISOString();
    saveStore(store);
    res.json({ customer });
  });

  app.post('/api/admin/vouchers/:id/decision', requireAdmin, (req: Request, res: Response) => {
    const claim = store.promoClaims.find((p) => p.id === req.params.id);
    if (!claim) {
      res.status(404).json({ error: 'Promo voucher claim not found.' });
      return;
    }
    if (claim.status !== 'Pending') {
      res.status(409).json({ error: `Promo voucher claim was already ${claim.status.toLowerCase()}.` });
      return;
    }
    const decision = String(req.body?.decision || '');
    if (decision !== 'Accepted' && decision !== 'Rejected') {
      res.status(400).json({ error: 'Decision must be Accepted or Rejected.' });
      return;
    }

    const now = new Date().toISOString();
    claim.status = decision;
    claim.resolvedAt = now;

    const customer = store.customers.find((c) => c.id === claim.customerId);
    if (customer) {
      if (decision === 'Accepted') {
        // Confirm eligibility: reset stamps to 0 and start next cycle
        customer.stamps = 0;
        customer.totalRedeemed = (customer.totalRedeemed || 0) + 1;
        delete customer.activeVoucherCode;
        delete customer.activeVoucherCreatedAt;
        // Clear any other stale pending claims for this customer
        store.promoClaims = store.promoClaims.filter(
          (p) => !(p.customerId === customer.id && p.status === 'Pending' && p.id !== claim.id),
        );
        customer.updatedAt = now;
      } else {
        // Rejected: keep customer's 10 stamps & code intact for review/re-submission
        syncCustomerMilestone(customer);
        customer.updatedAt = now;
      }
    }

    saveStore(store);
    res.json({ claim, customer: customer || null });
  });

  // Return clean JSON 404 for unknown API routes and JSON errors for bad payloads
  app.all('/api/*', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (req.path.startsWith('/api/')) {
      const errObj = typeof err === 'object' && err !== null ? (err as { status?: unknown; type?: unknown }) : null;
      const status = typeof errObj?.status === 'number' ? errObj.status : 500;
      if (status === 413 || errObj?.type === 'entity.too.large') {
        res.status(413).json({
          error: 'Uploaded receipt image is too large. Please choose a smaller screenshot.',
        });
        return;
      }
      if (status >= 400 && status < 500) {
        res.status(status).json({ error: 'Invalid request payload.' });
        return;
      }
      console.error('[API Error]', err);
      res.status(500).json({ error: 'Internal server error. Please try again.' });
      return;
    }
    next(err);
  });

  // Serve uploaded/static public assets directly so they never fall back to SPA index.html
  const PUBLIC_ASSETS_DIR = path.resolve(process.cwd(), 'public', 'assets');
  if (fs.existsSync(PUBLIC_ASSETS_DIR)) {
    app.use('/assets', express.static(PUBLIC_ASSETS_DIR));
  }

  // ---------- Vite Middleware (Dev) or Static Dist (Prod) ----------
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(DIST_DIR));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(DIST_DIR, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`JRCC Courtside server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
