import fs from 'node:fs';
import path from 'node:path';
import { hashPassword, randomId } from './crypto.js';

const SUPABASE_URL = process.env.SUPABASE_URL || '';
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY || '';
const DATA_DIR = path.join(process.cwd(), 'data');
const DATA_FILE = path.join(DATA_DIR, 'ghee_db.json');

function createDefaultDb() {
  return {
    accounts: [],
    apps: [],
    licenses: [],
    users: [],
    subscriptions: [],
    sessions: [],
    vars: [],
    files: [],
    webhooks: [],
    blacklists: [],
    logs: [],
    chats: [],
    chatmutes: [],
    tokens: [],
    managers: [],
  };
}

let memoryCache = null;

async function readSupabase() {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/ghee_store?id=eq.main&select=data`, {
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
    },
  });
  if (!res.ok) throw new Error(`Supabase read failed: ${res.status}`);
  const rows = await res.json();
  if (Array.isArray(rows) && rows[0]?.data) {
    return { ...createDefaultDb(), ...rows[0].data };
  }
  return createDefaultDb();
}

async function writeSupabase(db) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/ghee_store`, {
    method: 'POST',
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json',
      Prefer: 'resolution=merge-duplicates,return=minimal',
    },
    body: JSON.stringify({
      id: 'main',
      data: db,
      updated_at: new Date().toISOString(),
    }),
  });
  if (!res.ok) throw new Error(`Supabase write failed: ${res.status}`);
}

export async function loadDb() {
  if (SUPABASE_URL && SUPABASE_KEY) {
    try {
      memoryCache = await readSupabase();
      return memoryCache;
    } catch {
      if (memoryCache) return memoryCache;
    }
  }

  if (memoryCache) return memoryCache;

  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf8');
      memoryCache = { ...createDefaultDb(), ...JSON.parse(raw) };
      return memoryCache;
    }
  } catch {
    // ignore read error
  }

  memoryCache = createDefaultDb();
  return memoryCache;
}

export async function saveDb(db) {
  memoryCache = db;
  if (SUPABASE_URL && SUPABASE_KEY) {
    try {
      await writeSupabase(db);
      return;
    } catch {
      // fall through to local file if running locally
    }
  }

  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2), 'utf8');
  } catch {
    // Vercel read-only filesystem without Supabase: memoryCache still holds state
  }
}

export function createDefaultApp(ownerUsername, name = 'My App') {
  const now = Math.floor(Date.now() / 1000);
  return {
    id: randomId(8),
    name,
    owner: ownerUsername.toLowerCase(),
    ownerid: randomId(5).toUpperCase(),
    secret: randomId(24),
    sellerkey: randomId(20),
    ver: '1.0',
    hash: '',
    hwidcheck: true,
    paused: false,
    killswitch: false,
    minusername: 3,
    webhook: '',
    reseller_store: '',
    panelstatus: true,
    created_at: now,
    messages: {
      paused: 'Application is currently paused.',
      usernametaken: 'Username already taken.',
      keynotfound: 'Invalid license key.',
      keyused: 'License key already used.',
      keybanned: 'License key is banned.',
      usernotfound: 'User not found.',
      passmismatch: 'Invalid password.',
      hwidmismatch: 'HWID mismatch. Reset HWID in panel.',
      noactivesubs: 'No active subscription found.',
      hwidblacked: 'Your HWID or IP is blacklisted.',
      hashmismatch: 'Application hash mismatch.',
      vermismatch: 'Application version outdated.',
      sessionunauthed: 'Session is not validated.',
    },
  };
}

export function seedDefaultSubscription(db, appId) {
  const exists = db.subscriptions.some((s) => s.app_id === appId && s.level === 1);
  if (!exists) {
    db.subscriptions.push({
      id: randomId(8),
      app_id: appId,
      name: 'default',
      level: 1,
    });
  }
}

export async function bootstrapOwnerIfEmpty(db) {
  if (db.accounts.length === 0) {
    const adminUser = String(process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();
    const adminPass = String(process.env.ADMIN_PASSWORD || 'admin123');
    db.accounts.push({
      username: adminUser,
      email: `${adminUser}@gheeauth.local`,
      password: hashPassword(adminPass),
      role: 'owner',
      auth_provider: 'local',
      totp_secret: '',
      totp_enabled: false,
      created_at: Math.floor(Date.now() / 1000),
    });
    const app = createDefaultApp(adminUser, 'GHEE Default App');
    db.apps.push(app);
    seedDefaultSubscription(db, app.id);
    await saveDb(db);
  }
}
