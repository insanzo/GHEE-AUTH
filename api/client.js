import { hashPassword, verifyPassword, randomId } from './_lib/crypto.js';
import { setCors, sendJson, getClientIp, parseRequest } from './_lib/http.js';
import { checkRateLimit } from './_lib/rateLimit.js';
import { loadDb, saveDb, bootstrapOwnerIfEmpty } from './_lib/store.js';

function isSafeWebhookUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    const h = u.hostname.toLowerCase();
    if (
      h === 'localhost' ||
      h === '127.0.0.1' ||
      h === '::1' ||
      h === '0.0.0.0' ||
      h.startsWith('10.') ||
      h.startsWith('192.168.') ||
      h.startsWith('169.254.') ||
      h.startsWith('fc') ||
      h.startsWith('fd') ||
      h.startsWith('fe80') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function findAppByInit(db, name, ownerid) {
  return db.apps.find(
    (a) =>
      a.name.toLowerCase() === String(name || '').trim().toLowerCase() &&
      a.ownerid.toUpperCase() === String(ownerid || '').trim().toUpperCase()
  );
}

function activeSubscriptions(user) {
  const now = nowSec();
  return (user.subscriptions || [])
    .filter((s) => Number(s.expiry) === 0 || Number(s.expiry) > now)
    .map((s) => ({
      subscription: s.subscription || 'default',
      key: s.key || '',
      expiry: String(s.expiry),
      timeleft: Number(s.expiry) === 0 ? 999999999 : Math.max(0, Number(s.expiry) - now),
    }));
}

function formatUserInfo(user) {
  return {
    username: user.username,
    ip: user.ip || '',
    hwid: user.hwid || '',
    createdate: String(user.createdate || nowSec()),
    lastlogin: String(user.lastlogin || nowSec()),
    subscriptions: activeSubscriptions(user),
  };
}

function isBlacklisted(db, appId, hwid, ip) {
  return db.blacklists.some(
    (b) =>
      b.app_id === appId &&
      ((hwid && b.hwid && b.hwid === hwid) || (ip && b.ip && b.ip === ip))
  );
}

function applyLicenseToUser(db, app, user, lic) {
  const subDef = db.subscriptions.find((s) => s.app_id === app.id && s.level === Number(lic.level || 1));
  const subName = subDef ? subDef.name : 'default';
  const now = nowSec();
  const days = Number(lic.days || 1);
  const addSec = days < 0 ? 0 : days * 86400;

  if (!Array.isArray(user.subscriptions)) user.subscriptions = [];
  const existing = user.subscriptions.find((s) => s.subscription === subName);
  if (days < 0) {
    if (existing) existing.expiry = '0';
    else user.subscriptions.push({ subscription: subName, key: lic.key, expiry: '0' });
  } else if (existing) {
    const base = Math.max(now, Number(existing.expiry) || now);
    existing.expiry = String(Number(existing.expiry) === 0 ? 0 : base + addSec);
    existing.key = lic.key;
  } else {
    user.subscriptions.push({ subscription: subName, key: lic.key, expiry: String(now + addSec) });
  }

  lic.used = true;
  lic.used_by = user.username;
  lic.used_on = now;
}

export default async function handler(req, res) {
  setCors(res);
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  const { params } = await parseRequest(req);
  const type = String(params.type || '').trim();
  const ip = getClientIp(req);

  const rl = checkRateLimit(`client:${ip}`, 120, 60_000);
  if (!rl.allowed) {
    return sendJson(res, 429, { success: false, message: 'Rate limit exceeded.' });
  }

  const db = await loadDb();
  await bootstrapOwnerIfEmpty(db);

  if (!type) {
    return sendJson(res, 400, { success: false, message: 'Missing API type parameter.' });
  }

  // ── 1. INIT ────────────────────────────────────────────────────────────────
  if (type === 'init') {
    const app = findAppByInit(db, params.name, params.ownerid);
    if (!app) {
      return sendJson(res, 200, { success: false, message: 'Application not found.' });
    }
    if (app.paused) {
      return sendJson(res, 200, { success: false, message: app.messages?.paused || 'Application paused.' });
    }
    if (app.ver && params.ver && String(params.ver) !== String(app.ver)) {
      return sendJson(res, 200, {
        success: false,
        message: app.messages?.vermismatch || 'Invalid application version.',
        download: app.reseller_store || '',
      });
    }
    if (app.hash && params.hash && String(params.hash) !== String(app.hash)) {
      return sendJson(res, 200, { success: false, message: app.messages?.hashmismatch || 'Hash mismatch.' });
    }

    const sessionid = randomId(16);
    const enckey = String(params.enckey || randomId(16));
    const now = nowSec();
    db.sessions = db.sessions.filter((s) => s.expiry > now);
    db.sessions.push({
      id: sessionid,
      app_id: app.id,
      validated: false,
      user: '',
      enckey,
      expiry: now + 3600,
    });
    await saveDb(db);

    const appUsers = db.users.filter((u) => u.app_id === app.id);
    const appKeys = db.licenses.filter((l) => l.app_id === app.id);
    const onlineCount = db.sessions.filter((s) => s.app_id === app.id && s.validated && s.expiry > now).length;

    return sendJson(res, 200, {
      success: true,
      message: 'Initialized',
      sessionid,
      appinfo: {
        numUsers: String(appUsers.length),
        numOnlineUsers: String(onlineCount),
        numKeys: String(appKeys.length),
        version: app.ver || '1.0',
        customerPanelLink: '',
      },
    });
  }

  // All other actions require a valid sessionid (from init)
  const sess = db.sessions.find((s) => s.id === String(params.sessionid || '') && s.expiry > nowSec());
  if (!sess) {
    return sendJson(res, 200, { success: false, message: 'Session not found or expired. Call init first.' });
  }
  const app = db.apps.find((a) => a.id === sess.app_id);
  if (!app || app.paused) {
    return sendJson(res, 200, { success: false, message: app?.messages?.paused || 'Application unavailable.' });
  }

  const hwid = String(params.hwid || '').trim();

  // ── 2. CHECKBLACKLIST ──────────────────────────────────────────────────────
  if (type === 'checkblacklist') {
    const blacked = isBlacklisted(db, app.id, hwid, ip);
    return sendJson(res, 200, {
      success: blacked,
      message: blacked ? 'Client is blacklisted.' : 'Client is not blacklisted.',
    });
  }

  // ── 3. REGISTER ────────────────────────────────────────────────────────────
  if (type === 'register') {
    const username = String(params.username || '').trim();
    const pass = String(params.pass || '');
    const key = String(params.key || '').trim();

    if (username.length < Number(app.minusername || 3)) {
      return sendJson(res, 200, { success: false, message: 'Username is too short.' });
    }
    if (isBlacklisted(db, app.id, hwid, ip)) {
      return sendJson(res, 200, { success: false, message: app.messages?.hwidblacked || 'Blacklisted.' });
    }
    if (db.users.some((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase())) {
      return sendJson(res, 200, { success: false, message: app.messages?.usernametaken || 'Username taken.' });
    }
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!lic) {
      return sendJson(res, 200, { success: false, message: app.messages?.keynotfound || 'Key not found.' });
    }
    if (lic.used) {
      return sendJson(res, 200, { success: false, message: app.messages?.keyused || 'Key already used.' });
    }
    if (lic.banned) {
      return sendJson(res, 200, { success: false, message: app.messages?.keybanned || 'Key is banned.' });
    }

    const user = {
      id: randomId(8),
      app_id: app.id,
      username,
      password: hashPassword(pass),
      hwid: hwid || '',
      ip,
      createdate: nowSec(),
      lastlogin: nowSec(),
      banned: false,
      ban_reason: '',
      subscriptions: [],
      uservars: {},
    };
    applyLicenseToUser(db, app, user, lic);
    db.users.push(user);
    sess.validated = true;
    sess.user = user.username;
    await saveDb(db);

    return sendJson(res, 200, {
      success: true,
      message: 'Logged in!',
      info: formatUserInfo(user),
    });
  }

  // ── 4. LOGIN ───────────────────────────────────────────────────────────────
  if (type === 'login') {
    const username = String(params.username || '').trim();
    const pass = String(params.pass || '');
    if (isBlacklisted(db, app.id, hwid, ip)) {
      return sendJson(res, 200, { success: false, message: app.messages?.hwidblacked || 'Blacklisted.' });
    }
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user) {
      return sendJson(res, 200, { success: false, message: app.messages?.usernotfound || 'Invalid username.' });
    }
    if (!verifyPassword(pass, user.password)) {
      return sendJson(res, 200, { success: false, message: app.messages?.passmismatch || 'Invalid password.' });
    }
    if (user.banned) {
      return sendJson(res, 200, { success: false, message: user.ban_reason || 'User is banned.' });
    }
    if (app.hwidcheck && hwid) {
      if (user.hwid && user.hwid !== hwid) {
        return sendJson(res, 200, { success: false, message: app.messages?.hwidmismatch || 'HWID mismatch.' });
      }
      if (!user.hwid) user.hwid = hwid;
    }
    if (activeSubscriptions(user).length === 0) {
      return sendJson(res, 200, { success: false, message: app.messages?.noactivesubs || 'No active subscription.' });
    }

    user.lastlogin = nowSec();
    user.ip = ip;
    sess.validated = true;
    sess.user = user.username;
    await saveDb(db);

    return sendJson(res, 200, {
      success: true,
      message: 'Logged in!',
      info: formatUserInfo(user),
    });
  }

  // ── 5. LICENSE (one-step license auth) ─────────────────────────────────────
  if (type === 'license') {
    const key = String(params.key || '').trim();
    if (isBlacklisted(db, app.id, hwid, ip)) {
      return sendJson(res, 200, { success: false, message: app.messages?.hwidblacked || 'Blacklisted.' });
    }
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!lic) {
      return sendJson(res, 200, { success: false, message: app.messages?.keynotfound || 'Invalid license key.' });
    }
    if (lic.banned) {
      return sendJson(res, 200, { success: false, message: app.messages?.keybanned || 'License key banned.' });
    }

    let user = db.users.find((u) => u.app_id === app.id && u.username === key);
    if (!user) {
      if (lic.used) {
        return sendJson(res, 200, { success: false, message: app.messages?.keyused || 'Key already used.' });
      }
      user = {
        id: randomId(8),
        app_id: app.id,
        username: key,
        password: hashPassword(key),
        hwid: hwid || '',
        ip,
        createdate: nowSec(),
        lastlogin: nowSec(),
        banned: false,
        ban_reason: '',
        subscriptions: [],
        uservars: {},
      };
      applyLicenseToUser(db, app, user, lic);
      db.users.push(user);
    } else {
      if (user.banned) {
        return sendJson(res, 200, { success: false, message: user.ban_reason || 'User is banned.' });
      }
      if (app.hwidcheck && hwid) {
        if (user.hwid && user.hwid !== hwid) {
          return sendJson(res, 200, { success: false, message: app.messages?.hwidmismatch || 'HWID mismatch.' });
        }
        if (!user.hwid) user.hwid = hwid;
      }
      if (activeSubscriptions(user).length === 0) {
        return sendJson(res, 200, { success: false, message: app.messages?.noactivesubs || 'License expired.' });
      }
      user.lastlogin = nowSec();
      user.ip = ip;
    }

    sess.validated = true;
    sess.user = user.username;
    await saveDb(db);

    return sendJson(res, 200, {
      success: true,
      message: 'Logged in!',
      info: formatUserInfo(user),
    });
  }

  // ── 6. UPGRADE ─────────────────────────────────────────────────────────────
  if (type === 'upgrade') {
    const username = String(params.username || '').trim();
    const key = String(params.key || '').trim();
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!user) return sendJson(res, 200, { success: false, message: 'User not found.' });
    if (!lic || lic.used || lic.banned) return sendJson(res, 200, { success: false, message: 'Invalid or used key.' });
    applyLicenseToUser(db, app, user, lic);
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Upgraded successfully.' });
  }

  // ── 7. CHECK SESSION ───────────────────────────────────────────────────────
  if (type === 'check') {
    if (!sess.validated) {
      return sendJson(res, 200, { success: false, message: app.messages?.sessionunauthed || 'Session not validated.' });
    }
    return sendJson(res, 200, { success: true, message: 'Session is validated.' });
  }

  // ── 8. LOGOUT ──────────────────────────────────────────────────────────────
  if (type === 'logout') {
    db.sessions = db.sessions.filter((s) => s.id !== sess.id);
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Logged out.' });
  }

  // ── 9. LOG ─────────────────────────────────────────────────────────────────
  if (type === 'log') {
    db.logs.unshift({
      id: randomId(8),
      app_id: app.id,
      logdate: nowSec(),
      logdata: String(params.message || '').slice(0, 500),
      pcuser: String(params.pcuser || sess.user || 'unknown'),
      credential: sess.user || '',
    });
    if (db.logs.length > 500) db.logs.length = 500;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Log recorded.' });
  }

  // ── 10. FETCH STATS / ONLINE ───────────────────────────────────────────────
  if (type === 'fetchOnline') {
    const online = db.sessions
      .filter((s) => s.app_id === app.id && s.validated && s.expiry > nowSec())
      .map((s) => ({ credential: s.user }));
    return sendJson(res, 200, { success: true, users: online });
  }

  if (type === 'fetchStats') {
    const numUsers = db.users.filter((u) => u.app_id === app.id).length;
    const numKeys = db.licenses.filter((l) => l.app_id === app.id).length;
    return sendJson(res, 200, {
      success: true,
      appinfo: { numUsers: String(numUsers), numKeys: String(numKeys), version: app.ver || '1.0' },
    });
  }

  // Protected actions below require validated session
  if (!sess.validated) {
    return sendJson(res, 200, { success: false, message: app.messages?.sessionunauthed || 'Session not validated.' });
  }

  const currentUser = db.users.find((u) => u.app_id === app.id && u.username === sess.user);

  // ── 11. GLOBAL VAR / USER VARS ─────────────────────────────────────────────
  if (type === 'var') {
    const v = db.vars.find((x) => x.app_id === app.id && x.varid === String(params.varid || ''));
    if (!v) return sendJson(res, 200, { success: false, message: 'Variable not found.' });
    return sendJson(res, 200, { success: true, message: v.msg });
  }

  if (type === 'setvar' && currentUser) {
    if (!currentUser.uservars) currentUser.uservars = {};
    currentUser.uservars[String(params.var || '')] = String(params.data || '');
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Variable set.' });
  }

  if (type === 'getvar' && currentUser) {
    const val = currentUser.uservars?.[String(params.var || '')];
    if (val === undefined) return sendJson(res, 200, { success: false, message: 'User variable not found.' });
    return sendJson(res, 200, { success: true, response: val });
  }

  // ── 12. FILE ───────────────────────────────────────────────────────────────
  if (type === 'file') {
    const f = db.files.find((x) => x.app_id === app.id && x.id === String(params.fileid || ''));
    if (!f) return sendJson(res, 200, { success: false, message: 'File not found.' });
    return sendJson(res, 200, { success: true, contents: f.url, message: 'File retrieved.' });
  }

  // ── 13. WEBHOOK (SSRF-protected) ───────────────────────────────────────────
  if (type === 'webhook') {
    const wh = db.webhooks.find((w) => w.app_id === app.id && w.webid === String(params.webid || ''));
    if (!wh) return sendJson(res, 200, { success: false, message: 'Webhook not found.' });
    try {
      const targetUrl = wh.baselink + String(params.params || '');
      if (!isSafeWebhookUrl(targetUrl)) {
        return sendJson(res, 200, { success: false, message: 'Blocked unsafe webhook target.' });
      }
      const r = await fetch(targetUrl, {
        headers: wh.useragent ? { 'User-Agent': wh.useragent } : {},
        signal: AbortSignal.timeout(5000),
      });
      const text = await r.text();
      return sendJson(res, 200, { success: true, response: text });
    } catch (e) {
      return sendJson(res, 200, { success: false, message: e.message });
    }
  }

  // ── 13b. CHANGE USERNAME ───────────────────────────────────────────────────
  if (type === 'changeUsername' && currentUser) {
    const newUn = String(params.newUsername || '').trim();
    if (newUn.length < Number(app.minusername || 3)) {
      return sendJson(res, 200, { success: false, message: 'Username too short.' });
    }
    if (db.users.some((u) => u.app_id === app.id && u.username.toLowerCase() === newUn.toLowerCase())) {
      return sendJson(res, 200, { success: false, message: 'Username already used.' });
    }
    currentUser.username = newUn;
    sess.user = newUn;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Username changed.' });
  }

  // ── 14. CHATGET / CHATSEND ─────────────────────────────────────────────────
  if (type === 'chatget') {
    const ch = String(params.channel || 'general');
    const messages = db.chats
      .filter((c) => c.app_id === app.id && c.channel === ch)
      .slice(-50)
      .map((c) => ({ author: c.author, message: c.message, timestamp: String(c.timestamp) }));
    return sendJson(res, 200, { success: true, messages });
  }

  if (type === 'chatsend') {
    const ch = String(params.channel || 'general');
    const author = sess.user || 'User';
    const muted = (db.chatmutes || []).some(
      (m) => m.app_id === app.id && m.user.toLowerCase() === author.toLowerCase() && (m.expiry === 0 || m.expiry > nowSec())
    );
    if (muted) return sendJson(res, 200, { success: false, message: 'You are muted from chat.' });
    const msg = String(params.message || '').trim().slice(0, 300);
    if (!msg) return sendJson(res, 200, { success: false, message: 'Empty message.' });
    db.chats.push({
      id: randomId(8),
      app_id: app.id,
      channel: ch,
      author,
      message: msg,
      timestamp: nowSec(),
    });
    if (db.chats.length > 500) db.chats = db.chats.slice(-500);
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Message sent.' });
  }

  // ── 15. BAN (self-ban / tamper) ────────────────────────────────────────────
  if (type === 'ban' && currentUser) {
    currentUser.banned = true;
    currentUser.ban_reason = String(params.reason || 'Client triggered ban.');
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'User banned.' });
  }

  return sendJson(res, 200, { success: false, message: `Unsupported action: ${type}` });
}
