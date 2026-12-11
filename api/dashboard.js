import { hashPassword, sessionFromRequest, randomId, generateLicenseByMask } from './_lib/crypto.js';
import { setCors, sendJson, parseRequest } from './_lib/http.js';
import {
  loadDb,
  saveDb,
  bootstrapOwnerIfEmpty,
  createDefaultApp,
  seedDefaultSubscription,
} from './_lib/store.js';

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

export default async function handler(req, res) {
  setCors(res);
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  const session = sessionFromRequest(req);
  if (!session) {
    return sendJson(res, 401, { success: false, message: 'Unauthorized.' });
  }

  const { pathname, query, body } = await parseRequest(req);
  const route = (query.route || pathname.replace(/^\/api\/dashboard\/?/, '')).replace(/^\/+|\/+$/g, '');

  const db = await loadDb();
  await bootstrapOwnerIfEmpty(db);

  // ── APPS LIST / CREATE ─────────────────────────────────────────────────────
  if (req.method === 'GET' && route === 'apps') {
    if (session.r === 'manager') {
      const mgr = (db.managers || []).find((m) => m.username === session.u && m.enabled !== false);
      const assigned = mgr ? db.apps.find((a) => a.id === mgr.app_id) : null;
      return sendJson(res, 200, {
        success: true,
        apps: assigned ? [{ ...assigned, sellerkey: mgr.sellerkey, secret: '••••••••' }] : [],
      });
    }
    const apps = db.apps.filter((a) => a.owner === session.u);
    return sendJson(res, 200, { success: true, apps });
  }

  if (req.method === 'POST' && route === 'apps') {
    if (session.r !== 'owner') return sendJson(res, 403, { success: false, message: 'Only owners can create applications.' });
    const name = String(body.name || '').trim();
    if (!name) return sendJson(res, 400, { success: false, message: 'App name required.' });
    const app = createDefaultApp(session.u, name);
    db.apps.push(app);
    seedDefaultSubscription(db, app.id);
    await saveDb(db);
    return sendJson(res, 201, { success: true, app });
  }

  // App-scoped routes: /apps/:appId/...
  const m = route.match(/^apps\/([^/]+)(?:\/(.*))?$/);
  if (!m) {
    return sendJson(res, 404, { success: false, message: 'Dashboard route not found.' });
  }
  const appId = m[1];
  const sub = (m[2] || '').replace(/^\/+|\/+$/g, '');
  let app = null;
  let activeMgr = null;
  if (session.r === 'manager') {
    activeMgr = (db.managers || []).find((x) => x.username === session.u && x.app_id === appId && x.enabled !== false);
    if (activeMgr) app = db.apps.find((a) => a.id === appId);
  } else {
    app = db.apps.find((a) => a.id === appId && a.owner === session.u);
  }
  if (!app) {
    return sendJson(res, 404, { success: false, message: 'Application not found.' });
  }
  const isMgr = session.r === 'manager';
  const canTouch = (rec) => !isMgr || (rec && rec.genby === session.u);

  if (req.method === 'GET' && sub === 'overview') {
    const now = nowSec();
    const visibleLics = db.licenses.filter((l) => l.app_id === app.id && canTouch(l));
    const visibleUsers = db.users.filter((u) => u.app_id === app.id && canTouch(u)).map((u) => ({ ...u, password: '[protected]' }));
    return sendJson(res, 200, {
      success: true,
      role: session.r,
      app: isMgr ? { ...app, sellerkey: activeMgr.sellerkey, secret: '••••••••' } : app,
      stats: {
        users: visibleUsers.length,
        licenses: visibleLics.length,
        unusedLicenses: visibleLics.filter((l) => !l.used).length,
        onlineSessions: isMgr ? 0 : db.sessions.filter((s) => s.app_id === app.id && s.validated && s.expiry > now).length,
        vars: db.vars.filter((v) => v.app_id === app.id).length,
        webhooks: db.webhooks.filter((w) => w.app_id === app.id).length,
        files: db.files.filter((f) => f.app_id === app.id).length,
        blacklists: db.blacklists.filter((b) => b.app_id === app.id).length,
      },
      licenses: visibleLics,
      users: visibleUsers,
      subscriptions: db.subscriptions.filter((s) => s.app_id === app.id),
      vars: isMgr ? [] : db.vars.filter((v) => v.app_id === app.id),
      files: isMgr ? [] : db.files.filter((f) => f.app_id === app.id),
      webhooks: isMgr ? [] : db.webhooks.filter((w) => w.app_id === app.id),
      blacklists: isMgr ? [] : db.blacklists.filter((b) => b.app_id === app.id),
      logs: isMgr ? [] : db.logs.filter((l) => l.app_id === app.id).slice(0, 100),
      sessions: isMgr ? [] : db.sessions.filter((s) => s.app_id === app.id && s.expiry > now),
      chats: isMgr ? [] : db.chats.filter((c) => c.app_id === app.id).slice(-100),
      chatmutes: isMgr ? [] : db.chatmutes.filter((cm) => cm.app_id === app.id),
      tokens: isMgr ? [] : db.tokens.filter((t) => t.app_id === app.id),
      managers: isMgr ? [] : (db.managers || []).filter((mg) => mg.app_id === app.id).map((mg) => ({
        id: mg.id,
        username: mg.username,
        sellerkey: mg.sellerkey,
        enabled: mg.enabled !== false,
        created_at: mg.created_at,
      })),
    });
  }

  if (req.method === 'PATCH' && sub === 'settings') {
    if (isMgr) return sendJson(res, 403, { success: false, message: 'Forbidden for reseller accounts.' });
    const allowed = ['name', 'ver', 'hash', 'hwidcheck', 'paused', 'minusername', 'reseller_store'];
    for (const k of allowed) {
      if (k in body) app[k] = body[k];
    }
    if (body.messages && typeof body.messages === 'object') {
      app.messages = { ...(app.messages || {}), ...body.messages };
    }
    if (body.rotateSellerKey) app.sellerkey = randomId(20);
    await saveDb(db);
    return sendJson(res, 200, { success: true, app });
  }

  if (req.method === 'DELETE' && sub === '') {
    if (isMgr) return sendJson(res, 403, { success: false, message: 'Forbidden for reseller accounts.' });
    db.apps = db.apps.filter((a) => a.id !== app.id);
    db.licenses = db.licenses.filter((l) => l.app_id !== app.id);
    db.users = db.users.filter((u) => u.app_id !== app.id);
    db.subscriptions = db.subscriptions.filter((s) => s.app_id !== app.id);
    db.vars = db.vars.filter((v) => v.app_id !== app.id);
    db.files = db.files.filter((f) => f.app_id !== app.id);
    db.webhooks = db.webhooks.filter((w) => w.app_id !== app.id);
    db.blacklists = db.blacklists.filter((b) => b.app_id !== app.id);
    db.sessions = db.sessions.filter((s) => s.app_id !== app.id);
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  // ── LICENSES ───────────────────────────────────────────────────────────────
  if (req.method === 'POST' && sub === 'licenses') {
    const amount = Math.min(100, Math.max(1, Number(body.amount || 1)));
    const days = Number(body.days ?? 30);
    const level = Number(body.level || 1);
    const mask = String(body.mask || '******-******-******-******');
    const note = String(body.note || '');
    const created = [];
    for (let i = 0; i < amount; i++) {
      let keyStr = generateLicenseByMask(mask);
      while (db.licenses.some((l) => l.app_id === app.id && l.key === keyStr)) {
        keyStr = generateLicenseByMask(mask);
      }
      const rec = {
        id: randomId(8),
        app_id: app.id,
        key: keyStr,
        note,
        days,
        level,
        used: false,
        used_by: '',
        used_on: null,
        banned: false,
        genby: session.u,
        gendate: nowSec(),
      };
      db.licenses.unshift(rec);
      created.push(rec);
    }
    await saveDb(db);
    return sendJson(res, 201, { success: true, licenses: created });
  }

  if (req.method === 'POST' && sub === 'licenses/action') {
    const action = String(body.action || '');
    const key = String(body.key || '');
    if (action === 'delunused') {
      db.licenses = db.licenses.filter((l) => !(l.app_id === app.id && !l.used && canTouch(l)));
    } else if (action === 'delall') {
      db.licenses = db.licenses.filter((l) => !(l.app_id === app.id && canTouch(l)));
    } else {
      const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
      if (!lic || !canTouch(lic)) return sendJson(res, 404, { success: false, message: 'License not found.' });
      if (action === 'delete') db.licenses = db.licenses.filter((l) => l !== lic);
      if (action === 'ban') lic.banned = true;
      if (action === 'unban') lic.banned = false;
    }
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  // ── USERS ──────────────────────────────────────────────────────────────────
  if (req.method === 'POST' && sub === 'users') {
    const username = String(body.username || '').trim();
    const password = String(body.password || username);
    const days = Number(body.days ?? 30);
    const subName = String(body.subscription || 'default');
    if (!username) return sendJson(res, 400, { success: false, message: 'Username required.' });
    if (db.users.some((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase())) {
      return sendJson(res, 409, { success: false, message: 'Username already exists.' });
    }
    const now = nowSec();
    const user = {
      id: randomId(8),
      app_id: app.id,
      username,
      password: hashPassword(password),
      hwid: '',
      ip: '',
      createdate: now,
      lastlogin: 0,
      banned: false,
      ban_reason: '',
      subscriptions: [{ subscription: subName, key: session.u, expiry: days < 0 ? '0' : String(now + days * 86400) }],
      genby: session.u,
      uservars: {},
    };
    db.users.unshift(user);
    await saveDb(db);
    return sendJson(res, 201, { success: true, user: { ...user, password: '[protected]' } });
  }

  if (req.method === 'POST' && sub === 'users/action') {
    const action = String(body.action || '');
    const username = String(body.username || '');
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user || !canTouch(user)) return sendJson(res, 404, { success: false, message: 'User not found.' });

    if (action === 'delete') db.users = db.users.filter((u) => u !== user);
    if (action === 'reset_hwid') user.hwid = '';
    if (action === 'ban') { user.banned = true; user.ban_reason = String(body.reason || 'Banned via panel'); }
    if (action === 'unban') { user.banned = false; user.ban_reason = ''; }
    if (action === 'extend') {
      const days = Number(body.days || 7);
      const now = nowSec();
      if (!Array.isArray(user.subscriptions) || user.subscriptions.length === 0) {
        user.subscriptions = [{ subscription: 'default', key: 'Extended', expiry: String(now + days * 86400) }];
      } else {
        const s = user.subscriptions[0];
        const base = Math.max(now, Number(s.expiry) || now);
        s.expiry = days < 0 ? '0' : String(base + days * 86400);
      }
    }
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  // ── SUBSCRIPTIONS, VARS, FILES, WEBHOOKS, BLACKLISTS, SESSIONS ────────────
  // Owner-only guard for all app infrastructure routes below
  if (
    isMgr &&
    /^(subscriptions|vars|files|webhooks|blacklists|sessions|tokens|chats)/.test(sub)
  ) {
    return sendJson(res, 403, { success: false, message: 'Forbidden for reseller accounts.' });
  }

  if (req.method === 'POST' && sub === 'subscriptions') {
    const name = String(body.name || '').trim();
    const level = Number(body.level || 1);
    if (!name) return sendJson(res, 400, { success: false, message: 'Subscription name required.' });
    db.subscriptions.push({ id: randomId(8), app_id: app.id, name, level });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('subscriptions/')) {
    const id = sub.slice('subscriptions/'.length);
    db.subscriptions = db.subscriptions.filter((s) => !(s.app_id === app.id && s.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'vars') {
    const varid = String(body.varid || '').trim();
    const msg = String(body.msg || '');
    if (!varid) return sendJson(res, 400, { success: false, message: 'Variable ID required.' });
    db.vars = db.vars.filter((v) => !(v.app_id === app.id && v.varid === varid));
    db.vars.push({ id: randomId(8), app_id: app.id, varid, msg, authed: true });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('vars/')) {
    const id = sub.slice('vars/'.length);
    db.vars = db.vars.filter((v) => !(v.app_id === app.id && v.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'files') {
    const id = String(body.id || randomId(4)).trim();
    const url = String(body.url || '').trim();
    if (!url) return sendJson(res, 400, { success: false, message: 'File URL required.' });
    db.files = db.files.filter((f) => !(f.app_id === app.id && f.id === id));
    db.files.push({ id, app_id: app.id, url, authed: true });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('files/')) {
    const id = sub.slice('files/'.length);
    db.files = db.files.filter((f) => !(f.app_id === app.id && f.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'webhooks') {
    const webid = String(body.webid || randomId(4)).trim();
    const baselink = String(body.baselink || '').trim();
    const useragent = String(body.useragent || 'GHEE-AUTH/1.0');
    if (!baselink) return sendJson(res, 400, { success: false, message: 'Webhook URL required.' });
    db.webhooks = db.webhooks.filter((w) => !(w.app_id === app.id && w.webid === webid));
    db.webhooks.push({ id: randomId(8), app_id: app.id, webid, baselink, useragent, authed: true });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('webhooks/')) {
    const id = sub.slice('webhooks/'.length);
    db.webhooks = db.webhooks.filter((w) => !(w.app_id === app.id && w.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'blacklists') {
    const hwid = String(body.hwid || '').trim();
    const ip = String(body.ip || '').trim();
    const reason = String(body.reason || 'Blacklisted');
    if (!hwid && !ip) return sendJson(res, 400, { success: false, message: 'Provide HWID or IP.' });
    db.blacklists.push({ id: randomId(8), app_id: app.id, hwid, ip, reason });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('blacklists/')) {
    const id = sub.slice('blacklists/'.length);
    db.blacklists = db.blacklists.filter((b) => !(b.app_id === app.id && b.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'sessions/killall') {
    db.sessions = db.sessions.filter((s) => s.app_id !== app.id);
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'tokens') {
    const amount = Math.min(50, Math.max(1, Number(body.amount || 1)));
    const days = Number(body.days || 30);
    const level = Number(body.level || 1);
    for (let i = 0; i < amount; i++) {
      db.tokens.unshift({
        id: randomId(8),
        app_id: app.id,
        token: randomId(16).toUpperCase(),
        days,
        level,
        used: false,
        created_at: nowSec(),
      });
    }
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('tokens/')) {
    const id = sub.slice('tokens/'.length);
    db.tokens = db.tokens.filter((t) => !(t.app_id === app.id && t.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'chats/send') {
    const channel = String(body.channel || 'general').trim();
    const message = String(body.message || '').trim().slice(0, 300);
    if (!message) return sendJson(res, 400, { success: false, message: 'Empty message.' });
    db.chats.push({ id: randomId(8), app_id: app.id, channel, author: `[Owner] ${session.u}`, message, timestamp: nowSec() });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'POST' && sub === 'chats/mute') {
    const user = String(body.user || '').trim();
    if (!user) return sendJson(res, 400, { success: false, message: 'Username required.' });
    db.chatmutes.push({ id: randomId(8), app_id: app.id, user, expiry: 0 });
    await saveDb(db);
    return sendJson(res, 201, { success: true });
  }

  if (req.method === 'DELETE' && sub.startsWith('chats/mutes/')) {
    const id = sub.slice('chats/mutes/'.length);
    db.chatmutes = db.chatmutes.filter((m) => !(m.app_id === app.id && m.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'chats/clear') {
    db.chats = db.chats.filter((c) => c.app_id !== app.id);
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  if (req.method === 'POST' && sub === 'managers') {
    if (isMgr) return sendJson(res, 403, { success: false, message: 'Only owners can create managers.' });
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      return sendJson(res, 400, { success: false, message: 'Username must be 3-32 alphanumeric characters.' });
    }
    if (password.length < 4) {
      return sendJson(res, 400, { success: false, message: 'Password must be at least 4 characters.' });
    }
    if (db.accounts.some((a) => a.username === username) || (db.managers || []).some((x) => x.username === username)) {
      return sendJson(res, 409, { success: false, message: 'Username already exists.' });
    }
    if (!Array.isArray(db.managers)) db.managers = [];
    const mgr = {
      id: randomId(8),
      app_id: app.id,
      owner: session.u,
      username,
      password: hashPassword(password),
      sellerkey: randomId(20),
      enabled: true,
      created_at: nowSec(),
    };
    db.managers.unshift(mgr);
    await saveDb(db);
    return sendJson(res, 201, { success: true, manager: { id: mgr.id, username: mgr.username, sellerkey: mgr.sellerkey, enabled: true } });
  }

  if (req.method === 'POST' && sub === 'managers/action') {
    if (isMgr) return sendJson(res, 403, { success: false, message: 'Only owners can manage resellers.' });
    const action = String(body.action || '');
    const username = String(body.username || '').toLowerCase();
    const mgr = (db.managers || []).find((x) => x.app_id === app.id && x.username === username);
    if (!mgr) return sendJson(res, 404, { success: false, message: 'Manager not found.' });
    if (action === 'toggle') mgr.enabled = mgr.enabled === false;
    if (action === 'rotate_key') mgr.sellerkey = randomId(20);
    if (action === 'delete') db.managers = db.managers.filter((x) => x !== mgr);
    await saveDb(db);
    return sendJson(res, 200, { success: true });
  }

  return sendJson(res, 404, { success: false, message: 'Dashboard endpoint not found.' });
}
