import { hashPassword, randomId, generateLicenseByMask } from './_lib/crypto.js';
import { setCors, sendJson, getClientIp, parseRequest } from './_lib/http.js';
import { checkRateLimit } from './_lib/rateLimit.js';
import { loadDb, saveDb, bootstrapOwnerIfEmpty } from './_lib/store.js';

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

export default async function handler(req, res) {
  setCors(res);
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  const { params } = await parseRequest(req);
  const ip = getClientIp(req);
  const rl = checkRateLimit(`seller:${ip}`, 120, 60_000);
  if (!rl.allowed) {
    return sendJson(res, 429, { success: false, message: 'Rate limit exceeded.' });
  }
  const sellerkey = String(params.sellerkey || '').trim();
  const type = String(params.type || '').trim();

  const db = await loadDb();
  await bootstrapOwnerIfEmpty(db);

  let app = db.apps.find((a) => a.sellerkey === sellerkey);
  let activeManager = null;
  if (!app) {
    activeManager = (db.managers || []).find((m) => m.sellerkey === sellerkey && m.enabled !== false);
    if (activeManager) {
      app = db.apps.find((a) => a.id === activeManager.app_id);
    }
  }
  if (!app) {
    return sendJson(res, 200, { success: false, message: 'Seller key not found.' });
  }
  const canTouch = (rec) => !activeManager || (rec && rec.genby === activeManager.username);
  const creatorTag = activeManager ? activeManager.username : 'SellerAPI';

  // ── LICENSES ───────────────────────────────────────────────────────────────
  if (type === 'add') {
    const expiry = Number(params.expiry ?? 1);
    const mask = String(params.mask || '******-******-******-******');
    const level = Number(params.level || 1);
    const amount = Math.min(100, Math.max(1, Number(params.amount || 1)));
    const note = String(params.note || '');
    const keys = [];

    for (let i = 0; i < amount; i++) {
      let keyStr = generateLicenseByMask(mask);
      while (db.licenses.some((l) => l.app_id === app.id && l.key === keyStr)) {
        keyStr = generateLicenseByMask(mask);
      }
      db.licenses.push({
        id: randomId(8),
        app_id: app.id,
        key: keyStr,
        note,
        days: expiry,
        level,
        used: false,
        used_by: '',
        used_on: null,
        banned: false,
        genby: creatorTag,
        gendate: nowSec(),
      });
      keys.push(keyStr);
    }
    await saveDb(db);
    return sendJson(res, 200, {
      success: true,
      message: `Created ${keys.length} license key(s).`,
      ...(keys.length === 1 ? { key: keys[0] } : { keys }),
    });
  }

  if (type === 'del') {
    const key = String(params.key || '').trim();
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!lic || !canTouch(lic)) {
      return sendJson(res, 200, { success: false, message: 'License not found.' });
    }
    db.licenses = db.licenses.filter((l) => l !== lic);
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'License deleted.' });
  }

  if (type === 'delalllicenses') {
    db.licenses = db.licenses.filter((l) => !(l.app_id === app.id && canTouch(l)));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'All licenses deleted.' });
  }

  if (type === 'delunused') {
    db.licenses = db.licenses.filter((l) => !(l.app_id === app.id && !l.used && canTouch(l)));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Unused licenses deleted.' });
  }

  if (type === 'ban') {
    const key = String(params.key || '').trim();
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!lic || !canTouch(lic)) return sendJson(res, 200, { success: false, message: 'License not found.' });
    lic.banned = true;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'License banned.' });
  }

  if (type === 'unban') {
    const key = String(params.key || '').trim();
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!lic || !canTouch(lic)) return sendJson(res, 200, { success: false, message: 'License not found.' });
    lic.banned = false;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'License unbanned.' });
  }

  if (type === 'fetchallkeys') {
    const keys = db.licenses
      .filter((l) => l.app_id === app.id && canTouch(l))
      .map((l) => ({
        key: l.key,
        note: l.note,
        expires: String(l.days),
        status: l.banned ? 'Banned' : l.used ? 'Used' : 'Not Used',
        level: String(l.level),
        genby: l.genby || '',
        gendate: String(l.gendate || ''),
        usedby: l.used_by || '',
        usedon: l.used_on ? String(l.used_on) : '',
      }));
    return sendJson(res, 200, { success: true, keys });
  }

  if (type === 'info') {
    const key = String(params.key || '').trim();
    const lic = db.licenses.find((l) => l.app_id === app.id && l.key === key);
    if (!lic) return sendJson(res, 200, { success: false, message: 'License not found.' });
    return sendJson(res, 200, {
      success: true,
      key: lic.key,
      status: lic.banned ? 'Banned' : lic.used ? 'Used' : 'Not Used',
      level: String(lic.level),
      days: String(lic.days),
      usedby: lic.used_by || '',
    });
  }

  // ── USERS ──────────────────────────────────────────────────────────────────
  if (type === 'adduser') {
    const username = String(params.user || '').trim();
    const pass = String(params.pass || username);
    const expiryDays = Number(params.expiry ?? 30);
    const subName = String(params.sub || 'default');
    if (!username) return sendJson(res, 200, { success: false, message: 'Missing username.' });
    if (db.users.some((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase())) {
      return sendJson(res, 200, { success: false, message: 'Username already exists.' });
    }
    const now = nowSec();
    const exp = expiryDays < 0 ? '0' : String(now + expiryDays * 86400);
    db.users.push({
      id: randomId(8),
      app_id: app.id,
      username,
      password: hashPassword(pass),
      hwid: '',
      ip: '',
      createdate: now,
      lastlogin: 0,
      banned: false,
      ban_reason: '',
      subscriptions: [{ subscription: subName, key: creatorTag, expiry: exp }],
      genby: creatorTag,
      uservars: {},
    });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'User created successfully.' });
  }

  if (type === 'deluser') {
    const username = String(params.user || '').trim();
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user || !canTouch(user)) return sendJson(res, 200, { success: false, message: 'User not found.' });
    db.users = db.users.filter((u) => u !== user);
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'User deleted.' });
  }

  if (type === 'banuser' || type === 'unbanuser') {
    const username = String(params.user || '').trim();
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user || !canTouch(user)) return sendJson(res, 200, { success: false, message: 'User not found.' });
    user.banned = type === 'banuser';
    user.ban_reason = type === 'banuser' ? String(params.reason || 'Banned by seller') : '';
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: type === 'banuser' ? 'User banned.' : 'User unbanned.' });
  }

  if (type === 'resetuser' || type === 'resetkey' || type === 'resethwid') {
    const target = String(params.user || params.key || '').trim();
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === target.toLowerCase());
    if (!user || !canTouch(user)) return sendJson(res, 200, { success: false, message: 'User not found.' });
    if (!user.hwid) return sendJson(res, 200, { success: false, message: "User doesn't have a HWID associated with them." });
    user.hwid = '';
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'HWID reset successfully.' });
  }

  if (type === 'extend') {
    const username = String(params.user || '').trim();
    const subName = String(params.sub || 'default');
    const days = Number(params.expiry || 1);
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user || !canTouch(user)) return sendJson(res, 200, { success: false, message: 'User not found.' });
    if (!Array.isArray(user.subscriptions)) user.subscriptions = [];
    const sub = user.subscriptions.find((s) => s.subscription === subName);
    const now = nowSec();
    if (sub) {
      const base = Math.max(now, Number(sub.expiry) || now);
      sub.expiry = days < 0 ? '0' : String(base + days * 86400);
    } else {
      user.subscriptions.push({ subscription: subName, key: 'Extended', expiry: days < 0 ? '0' : String(now + days * 86400) });
    }
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Subscription extended.' });
  }

  if (type === 'userdata') {
    const username = String(params.user || '').trim();
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user || !canTouch(user)) return sendJson(res, 200, { success: false, message: 'User not found.' });
    return sendJson(res, 200, {
      success: true,
      username: user.username,
      hwid: user.hwid || null,
      ip: user.ip || null,
      banned: user.banned ? user.ban_reason || '1' : null,
      subscriptions: user.subscriptions || [],
    });
  }

  if (type === 'fetchallusers') {
    const users = db.users
      .filter((u) => u.app_id === app.id && canTouch(u))
      .map((u) => ({
        username: u.username,
        hwid: u.hwid || null,
        ip: u.ip || null,
        createdate: String(u.createdate || ''),
        lastlogin: String(u.lastlogin || ''),
        banned: u.banned ? u.ban_reason || '1' : null,
        subscriptions: u.subscriptions || [],
      }));
    return sendJson(res, 200, { success: true, users });
  }

  // ── VARIABLES, SUBSCRIPTIONS, BLACKLISTS, FILES, WEBHOOKS, SESSIONS, LOGS ──
  if (type === 'addvar') {
    const name = String(params.name || '').trim();
    const data = String(params.data || '');
    if (!name) return sendJson(res, 200, { success: false, message: 'Missing variable name.' });
    db.vars = db.vars.filter((v) => !(v.app_id === app.id && v.varid === name));
    db.vars.push({ id: randomId(8), app_id: app.id, varid: name, msg: data, authed: true });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Variable added.' });
  }

  if (type === 'editvar') {
    const name = String(params.varid || params.name || '').trim();
    const data = String(params.data || '');
    const v = db.vars.find((x) => x.app_id === app.id && x.varid === name);
    if (!v) return sendJson(res, 200, { success: false, message: 'Variable not found.' });
    v.msg = data;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Variable updated.' });
  }

  if (type === 'delvar') {
    db.vars = db.vars.filter((v) => !(v.app_id === app.id && v.varid === String(params.name || '')));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Variable deleted.' });
  }

  if (type === 'setvar') {
    const username = String(params.user || '').trim();
    const varname = String(params.var || '').trim();
    const data = String(params.data || '');
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user) return sendJson(res, 200, { success: false, message: 'User not found.' });
    if (!user.uservars) user.uservars = {};
    user.uservars[varname] = data;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'User variable set.' });
  }

  if (type === 'getvar') {
    const username = String(params.user || '').trim();
    const varname = String(params.var || '').trim();
    const user = db.users.find((u) => u.app_id === app.id && u.username.toLowerCase() === username.toLowerCase());
    if (!user) return sendJson(res, 200, { success: false, message: 'User not found.' });
    const val = user.uservars?.[varname];
    if (val === undefined) return sendJson(res, 200, { success: false, message: 'Variable not found.' });
    return sendJson(res, 200, { success: true, response: val });
  }

  if (type === 'fetchallvars') {
    return sendJson(res, 200, {
      success: true,
      vars: db.vars.filter((v) => v.app_id === app.id),
    });
  }

  if (type === 'addsub') {
    const name = String(params.name || '').trim();
    const level = Number(params.level || 1);
    db.subscriptions.push({ id: randomId(8), app_id: app.id, name, level });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Subscription created.' });
  }

  if (type === 'delsub') {
    const name = String(params.name || '').trim();
    db.subscriptions = db.subscriptions.filter((s) => !(s.app_id === app.id && s.name === name));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Subscription deleted.' });
  }

  if (type === 'addfile') {
    const id = String(params.id || randomId(4)).trim();
    const url = String(params.url || '').trim();
    if (!url) return sendJson(res, 200, { success: false, message: 'Missing file URL.' });
    db.files = db.files.filter((f) => !(f.app_id === app.id && f.id === id));
    db.files.push({ id, app_id: app.id, url, authed: true });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'File added.' });
  }

  if (type === 'delfile') {
    const id = String(params.id || '').trim();
    db.files = db.files.filter((f) => !(f.app_id === app.id && f.id === id));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'File deleted.' });
  }

  if (type === 'fetchallfiles') {
    return sendJson(res, 200, { success: true, files: db.files.filter((f) => f.app_id === app.id) });
  }

  if (type === 'addwebhook') {
    const webid = String(params.webid || randomId(4)).trim();
    const baselink = String(params.baselink || '').trim();
    if (!baselink) return sendJson(res, 200, { success: false, message: 'Missing webhook URL.' });
    db.webhooks = db.webhooks.filter((w) => !(w.app_id === app.id && w.webid === webid));
    db.webhooks.push({ id: randomId(8), app_id: app.id, webid, baselink, useragent: String(params.useragent || 'GHEE-AUTH/1.0'), authed: true });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Webhook added.' });
  }

  if (type === 'delwebhook') {
    const webid = String(params.webid || '').trim();
    db.webhooks = db.webhooks.filter((w) => !(w.app_id === app.id && w.webid === webid));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Webhook deleted.' });
  }

  if (type === 'fetchallwebhooks') {
    return sendJson(res, 200, { success: true, webhooks: db.webhooks.filter((w) => w.app_id === app.id) });
  }

  if (type === 'fetchallsubs') {
    return sendJson(res, 200, {
      success: true,
      subs: db.subscriptions.filter((s) => s.app_id === app.id),
    });
  }

  if (type === 'black') {
    db.blacklists.push({
      id: randomId(8),
      app_id: app.id,
      hwid: String(params.hwid || ''),
      ip: String(params.ip || ''),
      reason: String(params.reason || 'Blacklisted'),
    });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Added to blacklist.' });
  }

  if (type === 'unblack') {
    db.blacklists = db.blacklists.filter(
      (b) => !(b.app_id === app.id && ((params.hwid && b.hwid === params.hwid) || (params.ip && b.ip === params.ip)))
    );
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Removed from blacklist.' });
  }

  if (type === 'fetchallblacks') {
    return sendJson(res, 200, { success: true, blacks: db.blacklists.filter((b) => b.app_id === app.id) });
  }

  if (type === 'killall') {
    db.sessions = db.sessions.filter((s) => s.app_id !== app.id);
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'All sessions killed.' });
  }

  if (type === 'fetchalllogs') {
    return sendJson(res, 200, { success: true, logs: db.logs.filter((l) => l.app_id === app.id) });
  }

  if (type === 'addtoken') {
    const tokenStr = randomId(16).toUpperCase();
    db.tokens.push({
      id: randomId(8),
      app_id: app.id,
      token: tokenStr,
      days: Number(params.days || 30),
      level: Number(params.level || 1),
      used: false,
      created_at: nowSec(),
    });
    await saveDb(db);
    return sendJson(res, 200, { success: true, token: tokenStr });
  }

  if (type === 'deltoken') {
    db.tokens = db.tokens.filter((t) => !(t.app_id === app.id && t.token === String(params.token || '')));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'Token deleted.' });
  }

  if (type === 'fetchalltokens') {
    return sendJson(res, 200, { success: true, tokens: db.tokens.filter((t) => t.app_id === app.id) });
  }

  if (type === 'muteuser') {
    const u = String(params.user || '').trim();
    if (!u) return sendJson(res, 200, { success: false, message: 'Missing user.' });
    db.chatmutes.push({ id: randomId(8), app_id: app.id, user: u, expiry: Number(params.time || 0) });
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'User muted.' });
  }

  if (type === 'unmuteuser') {
    const u = String(params.user || '').trim().toLowerCase();
    db.chatmutes = db.chatmutes.filter((m) => !(m.app_id === app.id && m.user.toLowerCase() === u));
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: 'User unmuted.' });
  }

  if (type === 'stats') {
    return sendJson(res, 200, {
      success: true,
      unused: db.licenses.filter((l) => l.app_id === app.id && !l.used).length,
      used: db.licenses.filter((l) => l.app_id === app.id && l.used).length,
      users: db.users.filter((u) => u.app_id === app.id).length,
      sessions: db.sessions.filter((s) => s.app_id === app.id && s.expiry > nowSec()).length,
    });
  }

  return sendJson(res, 200, { success: false, message: `Unsupported seller action: ${type}` });
}
