import {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  sessionFromRequest,
  generateTotpSecret,
  verifyTotp,
  encryptSecret,
  decryptSecret,
  randomId,
} from './_lib/crypto.js';
import { setCors, sendJson, getClientIp, parseRequest } from './_lib/http.js';
import { checkRateLimit } from './_lib/rateLimit.js';
import {
  loadDb,
  saveDb,
  bootstrapOwnerIfEmpty,
  createDefaultApp,
  seedDefaultSubscription,
} from './_lib/store.js';

function getOrigin(req) {
  const proto = req.headers?.['x-forwarded-proto'] || 'http';
  const host = req.headers?.['x-forwarded-host'] || req.headers?.host || 'localhost:3000';
  return `${proto}://${host}`;
}

function redirect(res, location) {
  res.statusCode = 302;
  res.setHeader('Location', location);
  res.end();
}

async function upsertOAuthAccount(db, { provider, email, usernameHint }) {
  const cleanEmail = String(email || '').trim().toLowerCase();
  let acc = cleanEmail ? db.accounts.find((a) => a.email && a.email.toLowerCase() === cleanEmail) : null;
  if (!acc) {
    let base = String(usernameHint || cleanEmail.split('@')[0] || provider + '_user')
      .toLowerCase()
      .replace(/[^a-z0-9_.-]/g, '')
      .slice(0, 24);
    if (base.length < 3) base = provider + '_' + randomId(3);
    let candidate = base;
    let idx = 1;
    while (db.accounts.some((a) => a.username === candidate)) {
      candidate = `${base}_${idx++}`;
    }
    acc = {
      username: candidate,
      email: cleanEmail,
      password: hashPassword(randomId(24)),
      role: 'owner',
      auth_provider: provider,
      totp_secret: '',
      totp_enabled: false,
      created_at: Math.floor(Date.now() / 1000),
    };
    db.accounts.push(acc);
    const app = createDefaultApp(acc.username, `${acc.username} App`);
    db.apps.push(app);
    seedDefaultSubscription(db, app.id);
    await saveDb(db);
  }
  return acc;
}

export default async function handler(req, res) {
  setCors(res);
  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    return res.end();
  }

  const { pathname, query, body } = await parseRequest(req);
  const route = (query.route || pathname.replace(/^\/api\/auth\/?/, '')).replace(/^\/+|\/+$/g, '');
  const ip = getClientIp(req);

  const db = await loadDb();
  await bootstrapOwnerIfEmpty(db);

  if (req.method === 'GET' && route === 'providers') {
    return sendJson(res, 200, {
      success: true,
      google: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
      discord: Boolean(process.env.DISCORD_CLIENT_ID && process.env.DISCORD_CLIENT_SECRET),
    });
  }

  // ── GOOGLE OAUTH ───────────────────────────────────────────────────────────
  if (req.method === 'GET' && route === 'oauth/google') {
    const clientId = process.env.GOOGLE_CLIENT_ID || '';
    if (!clientId) {
      return redirect(res, '/login.html?error=' + encodeURIComponent('Google OAuth is not configured on this server (set GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET).'));
    }
    const redirectUri = process.env.GOOGLE_REDIRECT_URI || `${getOrigin(req)}/api/auth/oauth/google/callback`;
    const state = signToken({ p: 'google', n: randomId(8) }, 600);
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      prompt: 'select_account',
    });
    return redirect(res, `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
  }

  if (req.method === 'GET' && route === 'oauth/google/callback') {
    const stateData = verifyToken(query.state);
    if (!stateData || stateData.p !== 'google' || !query.code) {
      return redirect(res, '/login.html?error=' + encodeURIComponent('Invalid or expired Google OAuth state.'));
    }
    try {
      const redirectUri = process.env.GOOGLE_REDIRECT_URI || `${getOrigin(req)}/api/auth/oauth/google/callback`;
      const tokRes = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code: query.code,
          client_id: process.env.GOOGLE_CLIENT_ID || '',
          client_secret: process.env.GOOGLE_CLIENT_SECRET || '',
          redirect_uri: redirectUri,
          grant_type: 'authorization_code',
        }),
      });
      const tokData = await tokRes.json();
      if (!tokData.access_token) throw new Error('Google token exchange failed.');

      const userRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
        headers: { Authorization: `Bearer ${tokData.access_token}` },
      });
      const profile = await userRes.json();
      if (!profile.email || profile.verified_email === false) {
        throw new Error('Verified Google email is required.');
      }
      const acc = await upsertOAuthAccount(db, {
        provider: 'google',
        email: profile.email,
        usernameHint: profile.name || profile.email?.split('@')[0],
      });
      const token = signToken({ u: acc.username, r: acc.role || 'owner' });
      return redirect(res, `/login.html#oauth_token=${encodeURIComponent(token)}`);
    } catch (e) {
      return redirect(res, '/login.html?error=' + encodeURIComponent(e.message || 'Google login failed.'));
    }
  }

  // ── DISCORD OAUTH ──────────────────────────────────────────────────────────
  if (req.method === 'GET' && route === 'oauth/discord') {
    const clientId = process.env.DISCORD_CLIENT_ID || '';
    if (!clientId) {
      return redirect(res, '/login.html?error=' + encodeURIComponent('Discord OAuth is not configured on this server (set DISCORD_CLIENT_ID & DISCORD_CLIENT_SECRET).'));
    }
    const redirectUri = process.env.DISCORD_REDIRECT_URI || `${getOrigin(req)}/api/auth/oauth/discord/callback`;
    const state = signToken({ p: 'discord', n: randomId(8) }, 600);
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'identify email',
      state,
    });
    return redirect(res, `https://discord.com/oauth2/authorize?${params.toString()}`);
  }

  if (req.method === 'GET' && route === 'oauth/discord/callback') {
    const stateData = verifyToken(query.state);
    if (!stateData || stateData.p !== 'discord' || !query.code) {
      return redirect(res, '/login.html?error=' + encodeURIComponent('Invalid or expired Discord OAuth state.'));
    }
    try {
      const redirectUri = process.env.DISCORD_REDIRECT_URI || `${getOrigin(req)}/api/auth/oauth/discord/callback`;
      const tokRes = await fetch('https://discord.com/api/oauth2/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code: query.code,
          client_id: process.env.DISCORD_CLIENT_ID || '',
          client_secret: process.env.DISCORD_CLIENT_SECRET || '',
          redirect_uri: redirectUri,
          grant_type: 'authorization_code',
        }),
      });
      const tokData = await tokRes.json();
      if (!tokData.access_token) throw new Error('Discord token exchange failed.');

      const userRes = await fetch('https://discord.com/api/users/@me', {
        headers: { Authorization: `Bearer ${tokData.access_token}` },
      });
      const profile = await userRes.json();
      if (!profile.id) throw new Error('Discord profile fetch failed.');
      const verifiedEmail = profile.email && profile.verified === true ? profile.email : `${profile.id}@discord.local`;
      const acc = await upsertOAuthAccount(db, {
        provider: 'discord',
        email: verifiedEmail,
        usernameHint: profile.username,
      });
      const token = signToken({ u: acc.username, r: acc.role || 'owner' });
      return redirect(res, `/login.html#oauth_token=${encodeURIComponent(token)}`);
    } catch (e) {
      return redirect(res, '/login.html?error=' + encodeURIComponent(e.message || 'Discord login failed.'));
    }
  }

  // ── LOCAL LOGIN & REGISTER (Rate Limited) ──────────────────────────────────
  if (req.method === 'POST' && route === 'login') {
    const rl = checkRateLimit(`auth:login:${ip}`, 20, 60_000);
    if (!rl.allowed) {
      return sendJson(res, 429, { success: false, message: `Too many login attempts. Retry in ${rl.retryAfterSec}s.` });
    }
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    const totpCode = String(body.code || '').trim();

    const acc = db.accounts.find((a) => a.username === username);
    if (acc) {
      if (!verifyPassword(password, acc.password)) {
        return sendJson(res, 401, { success: false, message: 'Invalid username or password.' });
      }
      if (acc.totp_enabled && acc.totp_secret) {
        if (!totpCode) {
          return sendJson(res, 200, {
            success: false,
            requires2fa: true,
            message: '2FA verification code required.',
          });
        }
        const secret = decryptSecret(acc.totp_secret);
        if (!verifyTotp(secret, totpCode)) {
          return sendJson(res, 401, { success: false, message: 'Invalid 2FA code.' });
        }
      }
      const token = signToken({ u: acc.username, r: acc.role || 'owner' });
      return sendJson(res, 200, {
        success: true,
        token,
        user: {
          username: acc.username,
          email: acc.email || '',
          role: acc.role || 'owner',
          totp_enabled: Boolean(acc.totp_enabled),
        },
      });
    }

    // Check Manager / Reseller sub-accounts
    const mgr = (db.managers || []).find((m) => m.username === username);
    if (!mgr || !verifyPassword(password, mgr.password)) {
      return sendJson(res, 401, { success: false, message: 'Invalid username or password.' });
    }
    if (mgr.enabled === false) {
      return sendJson(res, 403, { success: false, message: 'Manager account is disabled.' });
    }
    const token = signToken({ u: mgr.username, r: 'manager', app_id: mgr.app_id, owner: mgr.owner });
    return sendJson(res, 200, {
      success: true,
      token,
      user: {
        username: mgr.username,
        email: '',
        role: 'manager',
        app_id: mgr.app_id,
        totp_enabled: false,
      },
    });
  }

  if (req.method === 'POST' && route === 'register') {
    const rl = checkRateLimit(`auth:reg:${ip}`, 10, 60_000);
    if (!rl.allowed) {
      return sendJson(res, 429, { success: false, message: `Too many registrations. Retry in ${rl.retryAfterSec}s.` });
    }
    const username = String(body.username || '').trim().toLowerCase();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      return sendJson(res, 400, { success: false, message: 'Username must be 3-32 alphanumeric characters.' });
    }
    if (password.length < 6) {
      return sendJson(res, 400, { success: false, message: 'Password must be at least 6 characters.' });
    }
    if (db.accounts.some((a) => a.username === username) || (db.managers || []).some((m) => m.username === username)) {
      return sendJson(res, 409, { success: false, message: 'Username already exists.' });
    }

    const newAcc = {
      username,
      email,
      password: hashPassword(password),
      role: 'owner',
      auth_provider: 'local',
      totp_secret: '',
      totp_enabled: false,
      created_at: Math.floor(Date.now() / 1000),
    };
    db.accounts.push(newAcc);

    const app = createDefaultApp(username, `${username} App`);
    db.apps.push(app);
    seedDefaultSubscription(db, app.id);
    await saveDb(db);

    const token = signToken({ u: newAcc.username, r: newAcc.role });
    return sendJson(res, 201, {
      success: true,
      token,
      user: { username: newAcc.username, email: newAcc.email, role: newAcc.role, totp_enabled: false },
    });
  }

  const session = sessionFromRequest(req);
  if (!session) {
    return sendJson(res, 401, { success: false, message: 'Unauthorized.' });
  }
  if (session.r === 'manager') {
    const mgr = (db.managers || []).find((m) => m.username === session.u);
    if (!mgr || mgr.enabled === false) {
      return sendJson(res, 401, { success: false, message: 'Manager account unavailable.' });
    }
    if (req.method === 'GET' && route === 'me') {
      return sendJson(res, 200, {
        success: true,
        user: { username: mgr.username, email: '', role: 'manager', app_id: mgr.app_id, totp_enabled: false },
      });
    }
    return sendJson(res, 403, { success: false, message: 'Forbidden for manager accounts.' });
  }
  const acc = db.accounts.find((a) => a.username === session.u);
  if (!acc) {
    return sendJson(res, 401, { success: false, message: 'Account not found.' });
  }

  if (req.method === 'GET' && route === 'me') {
    return sendJson(res, 200, {
      success: true,
      user: {
        username: acc.username,
        email: acc.email || '',
        role: acc.role || 'owner',
        totp_enabled: Boolean(acc.totp_enabled),
      },
    });
  }

  if (req.method === 'POST' && route === '2fa/setup') {
    const secret = generateTotpSecret();
    acc.totp_pending = encryptSecret(secret);
    await saveDb(db);
    return sendJson(res, 200, {
      success: true,
      secret,
      otpauthUrl: `otpauth://totp/GHEE%20AUTH:${encodeURIComponent(acc.username)}?secret=${secret}&issuer=GHEE%20AUTH`,
    });
  }

  if (req.method === 'POST' && route === '2fa/enable') {
    const code = String(body.code || '').trim();
    const pending = acc.totp_pending ? decryptSecret(acc.totp_pending) : '';
    if (!pending || !verifyTotp(pending, code)) {
      return sendJson(res, 400, { success: false, message: 'Invalid 2FA verification code.' });
    }
    acc.totp_secret = acc.totp_pending;
    acc.totp_pending = '';
    acc.totp_enabled = true;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: '2FA enabled.' });
  }

  if (req.method === 'POST' && route === '2fa/disable') {
    acc.totp_secret = '';
    acc.totp_pending = '';
    acc.totp_enabled = false;
    await saveDb(db);
    return sendJson(res, 200, { success: true, message: '2FA disabled.' });
  }

  return sendJson(res, 404, { success: false, message: 'Auth route not found.' });
}
