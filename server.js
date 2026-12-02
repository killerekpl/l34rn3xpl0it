'use strict';
/*
 * L34RN3XPL0IT — serwer (Node.js >= 18, zero zależności)
 * Rejestracja / logowanie (scrypt), sesje w ciasteczku HttpOnly, postęp per użytkownik.
 * Dane: ./data/users.json, ./data/sessions.json, ./data/progress/<user>.json
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// ---------- konfiguracja (.env lub zmienne środowiskowe) ----------
loadDotEnv(path.join(__dirname, '.env'));
const PORT = +(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const ADMIN_USERS = new Set(String(process.env.ADMIN_USERS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean));
const BADGES = require('./public/js/badges.js');
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_DAYS = +(process.env.SESSION_DAYS || 30);
const MAX_PROGRESS = 512 * 1024;
const COOKIE = 'l3sid';

function loadDotEnv(file) {
  try {
    for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)\s*$/);
      if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
    }
  } catch (e) { /* brak .env to nie błąd */ }
}

// ---------- prosty magazyn JSON (jeden proces!) ----------
fs.mkdirSync(path.join(DATA_DIR, 'progress'), { recursive: true });
const USERS_F = path.join(DATA_DIR, 'users.json');
const SESS_F = path.join(DATA_DIR, 'sessions.json');
const readJson = (f, def) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { return def; } };
function writeJson(f, obj) { const tmp = f + '.' + process.pid + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 }); fs.renameSync(tmp, f); }
const users = readJson(USERS_F, {});        // key: lowercase username
const sessions = readJson(SESS_F, {});      // key: sha256(token)
const saveUsers = () => { clearTimeout(usersTimer); usersTimer = null; writeJson(USERS_F, users); };
let usersTimer = null;
const saveUsersSoon = () => { if (!usersTimer) usersTimer = setTimeout(saveUsers, 2000); };
// ustawienia zmieniane z panelu admina (nadpisują .env)
const SETTINGS_F = path.join(DATA_DIR, 'settings.json');
const settings = Object.assign({
  registration: process.env.REGISTRATION === 'closed' ? 'closed' : process.env.INVITE_CODE ? 'invite' : 'open',
  invite: process.env.INVITE_CODE || '',
}, readJson(SETTINGS_F, {}));
const isAdmin = ukey => !!(users[ukey] && (users[ukey].admin || ADMIN_USERS.has(ukey)));
let sessTimer = null;
const saveSessions = () => { clearTimeout(sessTimer); sessTimer = setTimeout(() => writeJson(SESS_F, sessions), 200); };
function cleanupSessions() { const now = Date.now(); let ch = false; for (const [k, s] of Object.entries(sessions)) if (s.exp < now || !users[s.u]) { delete sessions[k]; ch = true; } if (ch) saveSessions(); }
cleanupSessions(); setInterval(cleanupSessions, 3600e3).unref();
const progFile = key => path.join(DATA_DIR, 'progress', key.replace(/[^a-z0-9_.-]/g, '_') + '.json');

// ---------- hasła ----------
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }, (e, k) => e ? rej(e) : res(k)));
async function hashPw(pw) { const salt = crypto.randomBytes(16); const k = await scrypt(pw, salt); return `scrypt$${salt.toString('hex')}$${k.toString('hex')}`; }
async function checkPw(pw, stored) {
  const [alg, s, h] = String(stored || '').split('$');
  if (alg !== 'scrypt' || !s || !h) return false;
  const k = await scrypt(pw, Buffer.from(s, 'hex'));
  const hb = Buffer.from(h, 'hex');
  return hb.length === k.length && crypto.timingSafeEqual(hb, k);
}
const DUMMY_HASH = hashPw(crypto.randomBytes(16).toString('hex')); // wyrównanie czasu dla nieistniejących kont
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

// ---------- limit prób ----------
const attempts = new Map();
function limited(key, max, windowMs) {
  const now = Date.now(), a = (attempts.get(key) || []).filter(t => now - t < windowMs);
  attempts.set(key, a);
  return a.length >= max;
}
const hit = key => { const a = attempts.get(key) || []; a.push(Date.now()); attempts.set(key, a); };
setInterval(() => { const now = Date.now(); for (const [k, a] of attempts) if (!a.some(t => now - t < 3600e3)) attempts.delete(k); }, 600e3).unref();

// ---------- HTTP helpers ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8', '.woff2': 'font/woff2' };
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
function secHeaders(res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  if (COOKIE_SECURE) res.setHeader('Strict-Transport-Security', 'max-age=15552000');
}
function json(res, code, obj, extra = {}) { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra }); res.end(JSON.stringify(obj)); }
function redirect(res, to) { res.writeHead(302, { Location: to, 'Cache-Control': 'no-store' }); res.end(); }
function clientIp(req) { if (TRUST_PROXY && req.headers['x-forwarded-for']) return String(req.headers['x-forwarded-for']).split(',')[0].trim(); return req.socket.remoteAddress || '?'; }
function parseCookies(req) { const out = {}; String(req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }); return out; }
function cookie(token, maxAge) { return `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${COOKIE_SECURE ? '; Secure' : ''}`; }
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(Object.assign(new Error('bad json'), { code: 400 })); } });
    req.on('error', reject);
  });
}
function sessionOf(req) {
  const t = parseCookies(req)[COOKIE];
  if (!t || !/^[a-f0-9]{64}$/.test(t)) return null;
  const k = crypto.createHash('sha256').update(t).digest('hex');
  const s = sessions[k];
  if (!s || s.exp < Date.now() || !users[s.u] || users[s.u].disabled) return null;
  return { key: k, user: users[s.u], ukey: s.u };
}
function newSession(ukey) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions[crypto.createHash('sha256').update(token).digest('hex')] = { u: ukey, exp: Date.now() + SESSION_DAYS * 864e5, created: Date.now() };
  saveSessions();
  return token;
}
// CSRF: żądania zmieniające stan muszą być JSON-em z tego samego originu
function sameOrigin(req) {
  const ct = String(req.headers['content-type'] || '');
  if (!ct.startsWith('application/json')) return false;
  const origin = req.headers.origin;
  if (!origin) return true; // fetch z tej samej strony zawsze wysyła Origin przy POST/PUT; brak = nie przeglądarka
  try { return new URL(origin).host === req.headers.host; } catch (e) { return false; }
}

// ---------- pliki statyczne ----------
const PUBLIC_PATHS = new Set(['/login.html', '/css/base.css', '/css/portal.css', '/css/auth.css', '/js/auth.js', '/js/logo.js', '/favicon.svg']);
// Wersja zasobów = hash zawartości js/css. Dopisywana do adresów w HTML (?v=...), żeby cache
// (przeglądarka, Cloudflare) po aktualizacji nie mieszał starych i nowych plików.
const ASSET_V = (() => {
  const h = crypto.createHash('sha256');
  for (const d of ['js', 'css']) { const dir = path.join(PUBLIC_DIR, d); for (const f of fs.readdirSync(dir).sort()) h.update(f).update(fs.readFileSync(path.join(dir, f))); }
  return h.digest('hex').slice(0, 10);
})();
const htmlCache = new Map();
function serveHtml(req, res, rel) {
  let body = htmlCache.get(rel);
  if (!body) { body = Buffer.from(fs.readFileSync(path.join(PUBLIC_DIR, rel), 'utf8').replace(/((?:src|href)="\/(?:js|css)\/[\w.-]+\.(?:js|css))"/g, `$1?v=${ASSET_V}"`)); htmlCache.set(rel, body); }
  res.writeHead(200, { 'Content-Type': MIME['.html'], 'Content-Length': body.length, 'Cache-Control': 'no-store' });
  res.end(req.method === 'HEAD' ? undefined : body);
}
function serveFile(req, res, rel) {
  const file = path.join(PUBLIC_DIR, rel);
  if (!file.startsWith(PUBLIC_DIR + path.sep)) { res.writeHead(403); return res.end(); }
  if (rel.endsWith('.html')) return serveHtml(req, res, rel);
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('404'); }
    const ext = path.extname(file).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Content-Length': st.size, 'Cache-Control': 'private, no-cache' }); // private: proxy (Cloudflare) nie trzyma u siebie plików portalu
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  });
}

// ---------- API ----------
const USER_RE = /^[A-Za-z0-9_.-]{3,24}$/;
const dropSessions = (ukey, except) => { for (const [k, x] of Object.entries(sessions)) if (x.u === ukey && k !== except) delete sessions[k]; saveSessions(); };
function userRow(key, u) {
  const sum = BADGES.clean(u.sum);
  return { username: u.username, score: BADGES.score(sum), levels: sum.levels, total: sum.total, rnd: sum.rnd, badges: BADGES.earned(sum).length, streak: sum.streak, last: u.lastSeen || null };
}
function leaderboard(meKey) {
  const rows = Object.entries(users).filter(([, u]) => !u.disabled && u.sum && u.public !== false && BADGES.clean(u.sum).levels > 0)
    .map(([k, u]) => ({ me: k === meKey, ...userRow(k, u) }))
    .sort((a, b) => b.score - a.score || b.levels - a.levels || String(b.last).localeCompare(String(a.last)))
    .map((r, i) => ({ rank: i + 1, ...r }));
  const u = users[meKey], mine = rows.find(r => r.me);
  return { rows: rows.slice(0, 100), me: { rank: mine ? mine.rank : null, score: userRow(meKey, u).score, public: u.public !== false } };
}
function levelStats() {
  const counts = {}, gym = {};
  for (const key of Object.keys(users)) {
    const p = readJson(progFile(key), null); if (!p) continue;
    const d = p.l3 && p.l3.done; // { modul: [idLeveli] }
    if (d && typeof d === 'object') for (const mod of Object.keys(d)) if (/^[a-z]{1,8}$/.test(mod) && Array.isArray(d[mod])) for (const id of new Set(d[mod])) if (typeof id === 'string' && /^[\w-]{1,32}$/.test(id)) counts[mod + '/' + id] = (counts[mod + '/' + id] || 0) + 1;
    const g = p.rop && p.rop.done; if (Array.isArray(g)) for (const id of new Set(g)) if (typeof id === 'string' && /^[\w-]{1,32}$/.test(id)) gym[id] = (gym[id] || 0) + 1;
  }
  return { counts, gym };
}
const tempPassword = () => crypto.randomBytes(12).toString('base64').replace(/[+/=]/g, '').slice(0, 14) + '-' + crypto.randomInt(10, 99);
async function api(req, res, url) {
  const p = url.pathname, m = req.method;
  if (p === '/api/config' && m === 'GET') return json(res, 200, { registration: settings.registration !== 'closed', invite: settings.registration === 'invite' });
  if ((m === 'POST' || m === 'PUT') && !sameOrigin(req)) return json(res, 403, { error: 'Nieprawidłowe żądanie (CSRF).' });

  if (p === '/api/register' && m === 'POST') {
    if (settings.registration === 'closed') return json(res, 403, { error: 'Rejestracja jest wyłączona.' });
    const ip = clientIp(req);
    if (limited('reg:' + ip, 5, 3600e3)) return json(res, 429, { error: 'Za dużo rejestracji z tego adresu. Spróbuj za godzinę.' });
    const b = await readBody(req, 4096);
    const username = String(b.username || '').trim(), password = String(b.password || '');
    if (!USER_RE.test(username)) return json(res, 400, { error: 'Login: 3–24 znaki, litery, cyfry, _ . -' });
    if (password.length < 10 || password.length > 200) return json(res, 400, { error: 'Hasło musi mieć co najmniej 10 znaków.' });
    if (password.toLowerCase().includes(username.toLowerCase())) return json(res, 400, { error: 'Hasło nie może zawierać loginu.' });
    if (settings.registration === 'invite' && (!settings.invite || !safeEq(String(b.invite || ''), settings.invite))) { hit('reg:' + ip); return json(res, 403, { error: 'Nieprawidłowy kod zaproszenia.' }); }
    const key = username.toLowerCase();
    if (users[key]) return json(res, 409, { error: 'Ten login jest zajęty.' });
    hit('reg:' + ip);
    const first = Object.keys(users).length === 0 && ADMIN_USERS.size === 0; // pierwsze konto = admin
    users[key] = { username, hash: await hashPw(password), created: new Date().toISOString(), lastSeen: new Date().toISOString(), ...(first ? { admin: true } : {}) };
    saveUsers();
    const token = newSession(key);
    return json(res, 201, { username }, { 'Set-Cookie': cookie(token, SESSION_DAYS * 86400) });
  }
  if (p === '/api/login' && m === 'POST') {
    const ip = clientIp(req);
    const b = await readBody(req, 4096);
    const username = String(b.username || '').trim(), key = username.toLowerCase(), password = String(b.password || '');
    if (limited('login:' + ip, 20, 900e3) || limited('login:' + key, 10, 900e3)) return json(res, 429, { error: 'Za dużo nieudanych prób. Odczekaj 15 minut.' });
    const u = users[key];
    const ok = u ? await checkPw(password, u.hash) : (await checkPw(password, await DUMMY_HASH), false);
    if (!ok) { hit('login:' + ip); hit('login:' + key); return json(res, 401, { error: 'Zły login lub hasło.' }); }
    if (u.disabled) return json(res, 403, { error: 'Konto jest zablokowane. Skontaktuj się z administratorem.' });
    attempts.delete('login:' + key);
    u.lastSeen = new Date().toISOString(); saveUsersSoon();
    const token = newSession(key);
    return json(res, 200, { username: u.username }, { 'Set-Cookie': cookie(token, SESSION_DAYS * 86400) });
  }
  const s = sessionOf(req);
  if (p === '/api/logout' && m === 'POST') { if (s) { delete sessions[s.key]; saveSessions(); } return json(res, 200, { ok: true }, { 'Set-Cookie': cookie('', 0) }); }
  if (!s) return json(res, 401, { error: 'Zaloguj się.' });
  const nowIso = new Date().toISOString();
  if (!s.user.lastSeen || Date.now() - new Date(s.user.lastSeen) > 60e3) { s.user.lastSeen = nowIso; saveUsersSoon(); }
  if (p === '/api/me' && m === 'GET') return json(res, 200, { username: s.user.username, created: s.user.created, admin: isAdmin(s.ukey), public: s.user.public !== false });
  if (p === '/api/progress' && m === 'GET') return json(res, 200, readJson(progFile(s.ukey), {}));
  if (p === '/api/progress' && m === 'PUT') {
    const b = await readBody(req, MAX_PROGRESS);
    if (!b || typeof b !== 'object' || Array.isArray(b)) return json(res, 400, { error: 'Zły format.' });
    const clean = { l3: b.l3 && typeof b.l3 === 'object' ? b.l3 : {}, rop: b.rop && typeof b.rop === 'object' ? b.rop : {}, saved: nowIso };
    writeJson(progFile(s.ukey), clean);
    if (b.summary) { s.user.sum = BADGES.clean(b.summary); saveUsersSoon(); }
    return json(res, 200, { ok: true });
  }
  if (p === '/api/leaderboard' && m === 'GET') return json(res, 200, leaderboard(s.ukey));
  if (p === '/api/profile' && m === 'POST') {
    const b = await readBody(req, 1024);
    if (typeof b.public === 'boolean') s.user.public = b.public;
    saveUsers();
    return json(res, 200, { ok: true, public: s.user.public !== false });
  }
  if (p.startsWith('/api/admin/')) {
    if (!isAdmin(s.ukey)) return json(res, 403, { error: 'Brak uprawnień administratora.' });
    if (p === '/api/admin/overview' && m === 'GET') {
      const sessCount = {}; const now = Date.now();
      for (const x of Object.values(sessions)) if (x.exp > now) sessCount[x.u] = (sessCount[x.u] || 0) + 1;
      const list = Object.entries(users).map(([k, u]) => ({ ...userRow(k, u), created: u.created, admin: isAdmin(k), envAdmin: ADMIN_USERS.has(k), disabled: !!u.disabled, sessions: sessCount[k] || 0, self: k === s.ukey }))
        .sort((a, b) => String(b.last).localeCompare(String(a.last)));
      return json(res, 200, { users: list, stats: levelStats(), settings: { registration: settings.registration, invite: settings.invite } });
    }
    if (p === '/api/admin/settings' && m === 'POST') {
      const b = await readBody(req, 2048);
      if (!['open', 'invite', 'closed'].includes(b.registration)) return json(res, 400, { error: 'Zły tryb rejestracji.' });
      const inv = String(b.invite || '').trim();
      if (b.registration === 'invite' && inv.length < 6) return json(res, 400, { error: 'Kod zaproszenia musi mieć co najmniej 6 znaków.' });
      if (inv.length > 100) return json(res, 400, { error: 'Kod zaproszenia jest za długi.' });
      settings.registration = b.registration; settings.invite = inv;
      writeJson(SETTINGS_F, settings);
      console.log(`[admin] ${s.user.username}: rejestracja=${settings.registration}`);
      return json(res, 200, { ok: true });
    }
    if (p === '/api/admin/user' && m === 'POST') {
      const b = await readBody(req, 2048);
      const key = String(b.username || '').trim().toLowerCase(), u = users[key], a = String(b.action || '');
      if (!u) return json(res, 404, { error: 'Nie ma takiego użytkownika.' });
      if (key === s.ukey) return json(res, 400, { error: 'Nie możesz wykonać tej akcji na własnym koncie.' });
      if ((a === 'unadmin' || a === 'delete' || a === 'disable') && ADMIN_USERS.has(key)) return json(res, 400, { error: 'To konto jest adminem z ADMIN_USERS w .env — zmień to w konfiguracji.' });
      let out = { ok: true };
      if (a === 'reset') { const pw = tempPassword(); u.hash = await hashPw(pw); dropSessions(key); out.password = pw; }
      else if (a === 'logout') dropSessions(key);
      else if (a === 'admin') u.admin = true;
      else if (a === 'unadmin') delete u.admin;
      else if (a === 'disable') { u.disabled = true; dropSessions(key); }
      else if (a === 'enable') delete u.disabled;
      else if (a === 'delete') { delete users[key]; dropSessions(key); try { fs.unlinkSync(progFile(key)); } catch (e) {} }
      else return json(res, 400, { error: 'Nieznana akcja.' });
      saveUsers();
      console.log(`[admin] ${s.user.username}: ${a} ${u.username}`);
      return json(res, 200, out);
    }
    return json(res, 404, { error: 'Nie ma takiego endpointu.' });
  }
  if (p === '/api/password' && m === 'POST') {
    const b = await readBody(req, 4096);
    if (!(await checkPw(String(b.old || ''), s.user.hash))) return json(res, 403, { error: 'Stare hasło się nie zgadza.' });
    const np = String(b.password || '');
    if (np.length < 10 || np.length > 200) return json(res, 400, { error: 'Nowe hasło: co najmniej 10 znaków.' });
    s.user.hash = await hashPw(np); saveUsers();
    dropSessions(s.ukey, s.key);
    return json(res, 200, { ok: true });
  }
  return json(res, 404, { error: 'Nie ma takiego endpointu.' });
}

// ---------- router ----------
const server = http.createServer(async (req, res) => {
  secHeaders(res);
  let url;
  try { url = new URL(req.url, 'http://x'); } catch (e) { res.writeHead(400); return res.end(); }
  const p = decodeURIComponent(url.pathname);
  try {
    if (p.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    const s = sessionOf(req);
    if (p === '/login' || p === '/register') return s ? redirect(res, '/') : serveFile(req, res, 'login.html');
    if (p === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (PUBLIC_PATHS.has(p)) return serveFile(req, res, p.slice(1));
    if (!s) return p === '/' || p.endsWith('.html') ? redirect(res, '/login') : (res.writeHead(401, { 'Content-Type': 'text/plain' }), res.end('401'));
    if (p === '/' || p === '/index.html') return serveFile(req, res, 'index.html');
    if (/^\/(js|css)\/[\w.-]+\.(js|css)$/.test(p)) return serveFile(req, res, p.slice(1));
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('404');
  } catch (e) {
    if (e && (e.code === 413 || e.code === 400)) return json(res, e.code, { error: e.code === 413 ? 'Za duże dane.' : 'Zły JSON.' });
    console.error(e);
    if (!res.headersSent) json(res, 500, { error: 'Błąd serwera.' });
  }
});
server.listen(PORT, HOST, () => console.log(`L34RN3XPL0IT na http://${HOST}:${PORT}  (dane: ${DATA_DIR}, rejestracja: ${{ open: 'otwarta', invite: 'z kodem zaproszenia', closed: 'zamknięta' }[settings.registration]})`));
const shutdown = () => { clearTimeout(sessTimer); try { writeJson(SESS_F, sessions); if (usersTimer) saveUsers(); } catch (e) {} process.exit(0); };
process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
