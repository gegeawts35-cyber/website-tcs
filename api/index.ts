import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';

dotenv.config();

const OWNER_EMAIL = (process.env.ADMIN_EMAIL || 'admin@jrcc.com').trim().toLowerCase();
const OWNER_USERNAME = (process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();
const OWNER_PASSWORD = process.env.ADMIN_PASSWORD || 'jrcc2026';
const HAS_EXPLICIT_OWNER_ENV = Boolean(
  process.env.ADMIN_EMAIL || process.env.ADMIN_USERNAME || process.env.ADMIN_PASSWORD,
);
const OWNER_ENV_DIGEST = HAS_EXPLICIT_OWNER_ENV
  ? crypto
      .createHash('sha256')
      .update(`${process.env.ADMIN_EMAIL || ''}|${process.env.ADMIN_USERNAME || ''}|${process.env.ADMIN_PASSWORD || ''}`)
      .digest('hex')
  : '';

// Stateless signing secret so admin logins stay valid across all Vercel serverless instances
const SESSION_SECRET =
  (process.env.SESSION_SECRET || '').trim() ||
  crypto.createHash('sha256').update(`jrcc-session:${OWNER_EMAIL}:${OWNER_PASSWORD}`).digest('hex');

const IS_VERCEL = Boolean(process.env.VERCEL);
const REDIS_URL = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '')
  .trim()
  .replace(/\/+$/, '');
const REDIS_TOKEN = (process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
const USE_REDIS = Boolean(REDIS_URL && REDIS_TOKEN);

const REDIS_STORE_KEY = (process.env.STORE_REDIS_KEY || 'jrcc:store:v1').trim();
const REDIS_GCASH_QR_KEY = `${REDIS_STORE_KEY}:qr:gcash`;
const REDIS_MARIBANK_QR_KEY = `${REDIS_STORE_KEY}:qr:maribank`;
const redisReceiptKey = (bookingId: string) => `${REDIS_STORE_KEY}:receipt:${bookingId}`;

const RUNTIME_DATA_FILE = IS_VERCEL
  ? path.join('/tmp', 'jrcc-store.json')
  : path.resolve(process.cwd(), 'data', 'store.json');

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const VALID_HOURS = new Set([6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]);
const MAX_SLOTS = 16;
const RECEIPT_MAX_LEN = 250000;
const QR_IMAGE_MAX_LEN = 320000;
const OVERVIEW_RECEIPT_BUDGET_BYTES = 3_000_000; // Keeps /api/admin/overview safely under Vercel's 4.5 MB response cap
const SAFE_RASTER_DATA_URI_RE = /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/;
const SAFE_RECEIPT_DATA_URI_RE = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/;

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const loginAttempts = new Map<string, { count: number; resetAt: number }>();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 15;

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
  hasReceipt?: boolean;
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
  envSyncedDigest?: string;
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
  exp: number;
}

type ApiRequest = Request & {
  store: StoreData;
  adminSession?: SessionInfo;
};

function asyncHandler(
  fn: (req: ApiRequest, res: Response, next: NextFunction) => Promise<void> | void,
) {
  return (req: Request, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req as ApiRequest, res, next)).catch(next);
  };
}

function validateQrDataUri(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === '') return '';
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.length > QR_IMAGE_MAX_LEN) return null;
  if (!SAFE_RASTER_DATA_URI_RE.test(trimmed)) return null;
  return trimmed;
}

function validateReceiptDataUri(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > RECEIPT_MAX_LEN) return null;
  if (!SAFE_RECEIPT_DATA_URI_RE.test(trimmed)) return null;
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

function pruneLoginAttempts(): void {
  const now = Date.now();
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

function signAdminToken(account: AdminAccountRecord): string {
  const payload: SessionInfo = {
    adminId: account.id,
    email: account.email,
    username: account.username,
    name: account.name,
    role: account.role,
    exp: Date.now() + SESSION_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyAdminToken(token: string): SessionInfo | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionInfo;
    if (!parsed || typeof parsed.adminId !== 'string' || typeof parsed.exp !== 'number') {
      return null;
    }
    if (parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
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
        envSyncedDigest: OWNER_ENV_DIGEST || undefined,
        createdAt: now,
      },
    ],
    customers: [],
    promoClaims: [],
  };
}

function normalizeAndSyncStore(parsed: StoreData): { store: StoreData; changed: boolean } {
  let migrated = false;
  if (!Array.isArray(parsed.courts) || parsed.courts.length === 0) {
    parsed.courts = createInitialStore().courts;
    migrated = true;
  }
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

  for (const b of parsed.bookings) {
    if (typeof b.receiptData !== 'string') {
      b.receiptData = '';
      migrated = true;
    }
    if (b.receiptData && !b.hasReceipt) {
      b.hasReceipt = true;
      migrated = true;
    }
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

  if (!Array.isArray(parsed.admins) || parsed.admins.length === 0) {
    parsed.admins = createInitialStore().admins;
    migrated = true;
  }

  let ownerAccount =
    parsed.admins.find((a) => a.id === 'owner') || parsed.admins.find((a) => a.role === 'owner');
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
      envSyncedDigest: OWNER_ENV_DIGEST || undefined,
      createdAt: new Date().toISOString(),
    };
    parsed.admins.unshift(ownerAccount);
    migrated = true;
  } else if (HAS_EXPLICIT_OWNER_ENV && ownerAccount.envSyncedDigest !== OWNER_ENV_DIGEST) {
    // Only sync from Vercel env vars when the env var values themselves change,
    // so manual updates via PATCH /api/admin/password are never overwritten on subsequent requests.
    if (process.env.ADMIN_EMAIL && ownerAccount.email !== OWNER_EMAIL) {
      ownerAccount.email = OWNER_EMAIL;
    }
    if (process.env.ADMIN_USERNAME && ownerAccount.username !== OWNER_USERNAME) {
      ownerAccount.username = OWNER_USERNAME;
    }
    if (
      process.env.ADMIN_PASSWORD &&
      !verifyPassword(OWNER_PASSWORD, ownerAccount.passwordSalt, ownerAccount.passwordHash)
    ) {
      const cred = hashPassword(OWNER_PASSWORD);
      ownerAccount.passwordSalt = cred.salt;
      ownerAccount.passwordHash = cred.hash;
    }
    ownerAccount.envSyncedDigest = OWNER_ENV_DIGEST;
    migrated = true;
  }

  return { store: parsed, changed: migrated };
}

function resolveSeedFilePath(): string | null {
  const candidates = [
    path.resolve(process.cwd(), 'data', 'store.json'),
    path.resolve(import.meta.dirname, '..', 'data', 'store.json'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function readSeedFileOrDefault(): StoreData {
  try {
    const seedPath = resolveSeedFilePath();
    if (seedPath) {
      const raw = fs.readFileSync(seedPath, 'utf8');
      return JSON.parse(raw) as StoreData;
    }
  } catch (err) {
    console.warn('[Store] Failed reading bundled seed store.json, using defaults:', err);
  }
  return createInitialStore();
}

async function redisCommand<T = unknown>(command: string[]): Promise<T> {
  const res = await fetch(REDIS_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(command),
  });
  if (!res.ok) {
    const bodyText = await res.text().catch(() => '');
    throw new Error(`Redis REST error (${res.status}): ${bodyText.slice(0, 200)}`);
  }
  const payload = (await res.json()) as { result?: T; error?: string };
  if (payload.error) {
    throw new Error(`Redis command error: ${payload.error}`);
  }
  return payload.result as T;
}

function stripBlobsForRedis(data: StoreData): StoreData {
  return {
    ...data,
    settings: {
      ...data.settings,
      gcashQrData: '',
      maribankQrData: '',
    },
    bookings: data.bookings.map((b) => ({
      ...b,
      hasReceipt: Boolean(b.hasReceipt || b.receiptData),
      receiptData: '',
    })),
  };
}

async function saveSettingsQrs(gcashQrData: string, maribankQrData: string): Promise<void> {
  if (!USE_REDIS) return;
  await Promise.all([
    gcashQrData
      ? redisCommand(['SET', REDIS_GCASH_QR_KEY, gcashQrData])
      : redisCommand(['DEL', REDIS_GCASH_QR_KEY]),
    maribankQrData
      ? redisCommand(['SET', REDIS_MARIBANK_QR_KEY, maribankQrData])
      : redisCommand(['DEL', REDIS_MARIBANK_QR_KEY]),
  ]);
}

async function saveBookingReceipt(bookingId: string, receiptData: string): Promise<void> {
  if (!USE_REDIS || !receiptData) return;
  await redisCommand(['SET', redisReceiptKey(bookingId), receiptData]);
}

async function hydrateSettingsQrs(store: StoreData): Promise<void> {
  if (!USE_REDIS) return;
  const [gcashQr, maribankQr] = await Promise.all([
    redisCommand<string | null>(['GET', REDIS_GCASH_QR_KEY]),
    redisCommand<string | null>(['GET', REDIS_MARIBANK_QR_KEY]),
  ]);
  store.settings.gcashQrData = typeof gcashQr === 'string' ? gcashQr : '';
  store.settings.maribankQrData = typeof maribankQr === 'string' ? maribankQr : '';
}

async function hydrateBookingReceipts(store: StoreData): Promise<void> {
  if (!USE_REDIS) return;
  // Prioritize Verifying bookings first so admins always see pending payment proofs,
  // then load remaining recent receipts up to OVERVIEW_RECEIPT_BUDGET_BYTES.
  const candidates = [
    ...store.bookings.filter((b) => b.hasReceipt && b.status === 'Verifying'),
    ...store.bookings.filter((b) => b.hasReceipt && b.status !== 'Verifying'),
  ];
  let totalBytes = 0;
  const BATCH_SIZE = 6;
  for (let i = 0; i < candidates.length && totalBytes < OVERVIEW_RECEIPT_BUDGET_BYTES; i += BATCH_SIZE) {
    const batch = candidates.slice(i, i + BATCH_SIZE);
    const values = await Promise.all(
      batch.map((b) => redisCommand<string | null>(['GET', redisReceiptKey(b.id)]).catch(() => null)),
    );
    for (let j = 0; j < batch.length; j += 1) {
      const val = values[j];
      if (typeof val === 'string' && val.length > 0 && totalBytes + val.length <= OVERVIEW_RECEIPT_BUDGET_BYTES) {
        batch[j].receiptData = val;
        totalBytes += val.length;
      }
    }
  }
}

async function seedRedisBlobs(store: StoreData): Promise<void> {
  if (!USE_REDIS) return;
  await saveSettingsQrs(store.settings.gcashQrData, store.settings.maribankQrData);
  const bookingsWithReceipts = store.bookings.filter((b) => Boolean(b.receiptData));
  const BATCH_SIZE = 6;
  for (let i = 0; i < bookingsWithReceipts.length; i += BATCH_SIZE) {
    const batch = bookingsWithReceipts.slice(i, i + BATCH_SIZE);
    await Promise.all(batch.map((b) => saveBookingReceipt(b.id, b.receiptData)));
  }
}

function writeFileAtomically(filePath: string, data: StoreData): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const tmpFile = `${filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmpFile, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {}
    throw err;
  }
}

async function loadStore(): Promise<StoreData> {
  if (USE_REDIS) {
    const raw = await redisCommand<string | null>(['GET', REDIS_STORE_KEY]);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as StoreData;
        const { store, changed } = normalizeAndSyncStore(parsed);
        if (changed) await saveStore(store);
        return store;
      } catch (err) {
        console.warn('[Store] Corrupt Redis JSON, re-seeding:', err);
      }
    }
    const { store } = normalizeAndSyncStore(readSeedFileOrDefault());
    await seedRedisBlobs(store);
    await saveStore(store);
    return store;
  }

  if (fs.existsSync(RUNTIME_DATA_FILE)) {
    try {
      const raw = fs.readFileSync(RUNTIME_DATA_FILE, 'utf8');
      const parsed = JSON.parse(raw) as StoreData;
      const { store, changed } = normalizeAndSyncStore(parsed);
      if (changed) writeFileAtomically(RUNTIME_DATA_FILE, store);
      return store;
    } catch {
      const { store } = normalizeAndSyncStore(readSeedFileOrDefault());
      writeFileAtomically(RUNTIME_DATA_FILE, store);
      return store;
    }
  }

  const { store } = normalizeAndSyncStore(readSeedFileOrDefault());
  writeFileAtomically(RUNTIME_DATA_FILE, store);
  return store;
}

async function saveStore(data: StoreData): Promise<void> {
  if (USE_REDIS) {
    const lightweight = stripBlobsForRedis(data);
    await redisCommand(['SET', REDIS_STORE_KEY, JSON.stringify(lightweight)]);
    return;
  }
  writeFileAtomically(RUNTIME_DATA_FILE, data);
}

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

function buildPublicLocks(store: StoreData, dateFilter?: string) {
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
  store: StoreData,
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
  const apiReq = req as ApiRequest;
  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ error: 'Admin sign-in required.' });
    return;
  }
  const session = verifyAdminToken(token);
  if (!session) {
    res.status(401).json({ error: 'Admin session expired. Please sign in again.' });
    return;
  }
  const activeAccount = apiReq.store.admins.find((a) => a.id === session.adminId);
  if (!activeAccount) {
    res.status(401).json({ error: 'Admin account no longer active.' });
    return;
  }
  apiReq.adminSession = {
    ...session,
    email: activeAccount.email,
    username: activeAccount.username,
    name: activeAccount.name,
    role: activeAccount.role,
  };
  next();
}

function makeRefId(store: StoreData, prefix = 'JRCC'): string {
  for (let attempt = 0; attempt < 10; attempt++) {
    const rand = Math.floor(1000 + Math.random() * 9000);
    const tail = crypto.randomBytes(2).toString('hex').toUpperCase().slice(0, 3);
    const id = `${prefix}-${rand}${tail}`;
    if (!store.bookings.some((b) => b.id === id)) return id;
  }
  return `${prefix}-${Date.now().toString(36).toUpperCase()}`;
}

function makePromoCode(store: StoreData): string {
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

function syncCustomerMilestone(store: StoreData, customer: CustomerRecord): boolean {
  let changed = false;
  const clamped = Math.max(0, Math.min(10, Math.floor(Number(customer.stamps) || 0)));
  if (customer.stamps !== clamped) {
    customer.stamps = clamped;
    changed = true;
  }
  if (customer.stamps >= 10) {
    if (!customer.activeVoucherCode) {
      customer.activeVoucherCode = makePromoCode(store);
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

function findIsolatedCustomer(store: StoreData, name: string, digits: string): CustomerRecord | undefined {
  const targetName = normalizeName(name);
  return store.customers.find(
    (c) => c.normalizedPhone === digits && normalizeName(c.name) === targetName,
  );
}

function upsertCustomer(store: StoreData, name: string, digits: string, email: string): CustomerRecord {
  const now = new Date().toISOString();
  const formatted = formatPHMobile(digits);
  const existing = findIsolatedCustomer(store, name, digits);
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

async function buildCustomerStampSummary(store: StoreData, name: string, digits: string) {
  const customer = findIsolatedCustomer(store, name, digits);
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
  if (syncCustomerMilestone(store, customer)) {
    await saveStore(store);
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

export const app = express();
app.use(express.json({ limit: '1.5mb' }));

// Prevent browsers/proxies from caching live court availability or admin data
app.use('/api', (_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  next();
});

// ---------- Health Check (Mounted before store middleware for clear diagnostics) ----------
app.get('/api/health', async (_req: Request, res: Response) => {
  const storageMode = USE_REDIS ? 'upstash-redis' : IS_VERCEL ? 'tmp-ephemeral' : 'local-file';
  try {
    const store = await loadStore();
    res.json({
      ok: true,
      storage: storageMode,
      courtsCount: store.courts.length,
      bookingsCount: store.bookings.length,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      storage: storageMode,
      error: err instanceof Error ? err.message : 'Storage initialization failed.',
      timestamp: new Date().toISOString(),
    });
  }
});

// Load fresh store state before all other API routes
app.use(
  '/api',
  asyncHandler(async (req, _res, next) => {
    req.store = await loadStore();
    next();
  }),
);

// ---------- Public Venue & Non-PII Availability ----------
app.get(
  '/api/venue',
  asyncHandler(async (req, res) => {
    const store = req.store;
    await hydrateSettingsQrs(store);

    const dateParam =
      typeof req.query.date === 'string' && isValidISODate(req.query.date)
        ? req.query.date
        : undefined;
    const today =
      typeof req.query.today === 'string' && isValidISODate(req.query.today)
        ? req.query.today
        : undefined;

    const courts = [...store.courts].sort((a, b) => a.sortOrder - b.sortOrder);
    const blockedSlots = dateParam
      ? store.blockedSlots.filter((b) => b.date === dateParam || (today && b.date === today))
      : store.blockedSlots;
    const locks = buildPublicLocks(store);

    res.json({
      courts,
      settings: store.settings,
      blockedSlots,
      locks: dateParam
        ? locks.filter((l) => l.date === dateParam || (today && l.date === today))
        : locks,
    });
  }),
);

// ---------- Public Customer Booking Creation ----------
app.post(
  '/api/bookings',
  asyncHandler(async (req, res) => {
    const store = req.store;
    const body = req.body || {};
    const playerName = String(body.playerName || '').trim().slice(0, 100);
    const phoneDigits = normalizePHMobile(String(body.phone || ''));
    const email = String(body.email || '').trim().slice(0, 120);
    const notes = String(body.notes || '').trim().slice(0, 300);
    const date = String(body.date || '');
    const paymentMethod = body.paymentMethod === 'MariBank' ? 'MariBank' : 'GCash';
    const receiptData = validateReceiptDataUri(body.receiptData);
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
    if (!receiptData) {
      res.status(400).json({ error: 'Please upload a valid payment screenshot (PNG, JPG, or WebP).' });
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

      const conflict = hasSlotConflict(store, date, courtId, hour);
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
      id: makeRefId(store, 'JRCC'),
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
      hasReceipt: true,
      createdAt: now,
      updatedAt: now,
    };

    // Save receipt blob first so no booking is stored without its proof of payment
    await saveBookingReceipt(booking.id, receiptData);
    store.bookings.unshift(booking);
    upsertCustomer(store, playerName, phoneDigits, email);
    await saveStore(store);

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
  }),
);

// ---------- Customer Booking Lookup ----------
app.post(
  '/api/customer/bookings',
  asyncHandler(async (req, res) => {
    const store = req.store;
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

    const matchedCustomer = findIsolatedCustomer(store, rawName, digits);
    const stampSummary = await buildCustomerStampSummary(store, rawName, digits);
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
  }),
);

// ---------- Customer Pass 10-Stamp Gold Promo Voucher to Admin ----------
app.post(
  '/api/customer/vouchers/pass',
  asyncHandler(async (req, res) => {
    const store = req.store;
    const rawName = String(req.body?.name || '').trim();
    const digits = normalizePHMobile(String(req.body?.phone || ''));
    const code = String(req.body?.code || '').trim().toUpperCase();

    if (!rawName || digits.length !== 10 || !digits.startsWith('9') || !code) {
      res.status(400).json({ error: 'Name, valid 10-digit PH mobile number, and promo code are required.' });
      return;
    }

    const customer = findIsolatedCustomer(store, rawName, digits);
    if (!customer) {
      res.status(404).json({ error: 'Customer profile not found.' });
      return;
    }
    syncCustomerMilestone(store, customer);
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
        stampSummary: await buildCustomerStampSummary(store, customer.name, digits),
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
    await saveStore(store);

    res.status(201).json({
      claim,
      stampSummary: await buildCustomerStampSummary(store, customer.name, digits),
    });
  }),
);

// ---------- Admin Auth Routes ----------
app.post(
  '/api/admin/login',
  asyncHandler(async (req, res) => {
    const store = req.store;
    pruneLoginAttempts();
    const clientIp =
      String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
      req.ip ||
      req.socket.remoteAddress ||
      'unknown';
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
    const token = signAdminToken(account);
    res.json({ token, admin: sanitizeAdmin(account) });
  }),
);

app.post('/api/admin/logout', (_req: Request, res: Response) => {
  res.json({ ok: true });
});

app.get(
  '/api/admin/me',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const session = req.adminSession!;
    const acc = req.store.admins.find((a) => a.id === session.adminId);
    if (!acc) {
      res.status(401).json({ error: 'Session invalid.' });
      return;
    }
    res.json({ admin: sanitizeAdmin(acc) });
  }),
);

// ---------- Protected Admin Data & Operations ----------
app.get(
  '/api/admin/overview',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
    await Promise.all([hydrateSettingsQrs(store), hydrateBookingReceipts(store)]);
    res.json({
      courts: [...store.courts].sort((a, b) => a.sortOrder - b.sortOrder),
      settings: store.settings,
      blockedSlots: store.blockedSlots,
      bookings: store.bookings,
      admins: store.admins.map(sanitizeAdmin),
      customers: store.customers,
      promoClaims: store.promoClaims,
    });
  }),
);

app.post(
  '/api/admin/bookings/:id/status',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    if (booking.status === 'Cancelled' && status !== 'Cancelled') {
      for (const s of booking.slots) {
        const conflict = hasSlotConflict(store, booking.date, s.courtId, s.hour, booking.id);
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
      const customer = upsertCustomer(store, booking.playerName, booking.normalizedPhone, booking.email || '');
      if (customer.stamps < 10) {
        booking.stampAwarded = true;
        customer.stamps += 1;
        stampAwardedNow = true;
      }
      syncCustomerMilestone(store, customer);
      customer.updatedAt = booking.updatedAt;
    }

    await saveStore(store);
    res.json({ booking, stampAwarded: stampAwardedNow });
  }),
);

app.post(
  '/api/admin/walkin',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
    const playerName = String(req.body?.playerName || '').trim().slice(0, 100);
    const date = String(req.body?.date || '');
    const courtId = String(req.body?.courtId || '');
    const hour = Number(req.body?.hour);
    const method = String(req.body?.method || 'Cash (Front Desk)').slice(0, 40);

    if (!playerName || !isValidISODate(date) || !VALID_HOURS.has(hour)) {
      res.status(400).json({ error: 'Please complete player name, date, court, and hour.' });
      return;
    }
    const conflict = hasSlotConflict(store, date, courtId, hour);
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
      id: makeRefId(store, 'WALK'),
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
      hasReceipt: false,
      createdAt: now,
      updatedAt: now,
    };
    store.bookings.unshift(booking);
    await saveStore(store);
    res.status(201).json({ booking });
  }),
);

app.put(
  '/api/admin/settings',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    await saveSettingsQrs(gcashQrData, maribankQrData);
    await saveStore(store);
    res.json({ settings: store.settings });
  }),
);

app.post(
  '/api/admin/courts',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    await saveStore(store);
    res.status(201).json({ court });
  }),
);

app.patch(
  '/api/admin/courts/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    await saveStore(store);
    res.json({ court });
  }),
);

app.delete(
  '/api/admin/courts/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    await saveStore(store);
    res.json({ ok: true });
  }),
);

app.post(
  '/api/admin/blocks',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    await saveStore(store);
    res.status(201).json({ block });
  }),
);

app.delete(
  '/api/admin/blocks/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
    const exists = store.blockedSlots.some((b) => b.id === req.params.id);
    if (!exists) {
      res.status(404).json({ error: 'Blocked slot not found.' });
      return;
    }
    store.blockedSlots = store.blockedSlots.filter((b) => b.id !== req.params.id);
    await saveStore(store);
    res.json({ ok: true });
  }),
);

// ---------- Admin Management ----------
app.post(
  '/api/admin/admins',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    await saveStore(store);
    res.status(201).json({ admin: sanitizeAdmin(admin) });
  }),
);

app.delete(
  '/api/admin/admins/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
    const session = req.adminSession!;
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
    await saveStore(store);
    res.json({ ok: true });
  }),
);

app.patch(
  '/api/admin/password',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
    const session = req.adminSession!;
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
    if (newEmail) acc.email = newEmail;
    if (newUsername) acc.username = newUsername;
    if (newPassword) {
      const cred = hashPassword(newPassword);
      acc.passwordSalt = cred.salt;
      acc.passwordHash = cred.hash;
    }
    await saveStore(store);
    res.json({ admin: sanitizeAdmin(acc) });
  }),
);

// ---------- Customer Directory Management ----------
app.post(
  '/api/admin/customers',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    const customer = upsertCustomer(store, name, digits, email);
    await saveStore(store);
    res.status(201).json({ customer });
  }),
);

app.delete(
  '/api/admin/customers/:id',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
    const exists = store.customers.some((c) => c.id === req.params.id);
    if (!exists) {
      res.status(404).json({ error: 'Customer not found.' });
      return;
    }
    store.customers = store.customers.filter((c) => c.id !== req.params.id);
    store.promoClaims = store.promoClaims.filter(
      (p) => !(p.customerId === req.params.id && p.status === 'Pending'),
    );
    await saveStore(store);
    res.json({ ok: true });
  }),
);

// ---------- Admin Manual Stamp Control & Promo Voucher Decisions ----------
app.patch(
  '/api/admin/customers/:id/stamps',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
    syncCustomerMilestone(store, customer);
    customer.updatedAt = new Date().toISOString();
    await saveStore(store);
    res.json({ customer });
  }),
);

app.post(
  '/api/admin/vouchers/:id/decision',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const store = req.store;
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
        customer.stamps = 0;
        customer.totalRedeemed = (customer.totalRedeemed || 0) + 1;
        delete customer.activeVoucherCode;
        delete customer.activeVoucherCreatedAt;
        store.promoClaims = store.promoClaims.filter(
          (p) => !(p.customerId === customer.id && p.status === 'Pending' && p.id !== claim.id),
        );
        customer.updatedAt = now;
      } else {
        syncCustomerMilestone(store, customer);
        customer.updatedAt = now;
      }
    }

    await saveStore(store);
    res.json({ claim, customer: customer || null });
  }),
);

// Clean JSON 404 for unknown API routes and JSON error handler
app.all(['/api', '/api/*'], (_req: Request, res: Response) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
  if (req.path.startsWith('/api')) {
    const errObj =
      typeof err === 'object' && err !== null ? (err as { status?: unknown; type?: unknown }) : null;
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

export default app;
