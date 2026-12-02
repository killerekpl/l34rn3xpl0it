#!/usr/bin/env node
'use strict';
/*
 * Narzędzie admina (zatrzymaj pm2 przed użyciem albo zrób potem `pm2 restart l34rn3xpl0it`):
 *   node tools/adduser.js list
 *   node tools/adduser.js add <login>        (hasło podasz interaktywnie)
 *   node tools/adduser.js passwd <login>
 *   node tools/adduser.js del <login>
 *   node tools/adduser.js admin <login>      (nadaje uprawnienia admina; unadmin <login> zabiera)
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');

const root = path.join(__dirname, '..');
try { for (const l of fs.readFileSync(path.join(root, '.env'), 'utf8').split(/\r?\n/)) { const m = l.match(/^\s*DATA_DIR\s*=\s*(.+?)\s*$/); if (m && !process.env.DATA_DIR) process.env.DATA_DIR = m[1]; } } catch (e) {}
const DATA = path.resolve(process.env.DATA_DIR || path.join(root, 'data'));
const F = path.join(DATA, 'users.json');
fs.mkdirSync(path.join(DATA, 'progress'), { recursive: true });
const users = fs.existsSync(F) ? JSON.parse(fs.readFileSync(F, 'utf8')) : {};
const save = () => { fs.writeFileSync(F + '.tmp', JSON.stringify(users), { mode: 0o600 }); fs.renameSync(F + '.tmp', F); };
const hash = pw => { const s = crypto.randomBytes(16); const k = crypto.scryptSync(pw, s, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }); return `scrypt$${s.toString('hex')}$${k.toString('hex')}`; };
function ask(q) {
  return new Promise(res => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = s => { if (s.includes(q)) process.stdout.write(s); };
    rl.question(q, a => { rl.close(); process.stdout.write('\n'); res(a); });
  });
}
(async () => {
  const [cmd, name] = process.argv.slice(2);
  const key = String(name || '').toLowerCase();
  if (cmd === 'list') { for (const u of Object.values(users)) console.log(u.username.padEnd(26), u.created, u.admin ? 'admin' : '', u.disabled ? 'zablokowany' : ''); return; }
  if (!/^[a-z0-9_.-]{3,24}$/.test(key)) { console.log('użycie: node tools/adduser.js list|add|passwd|del|admin|unadmin <login>'); process.exit(1); }
  if (cmd === 'del') { if (!users[key]) return console.log('brak takiego konta'); delete users[key]; save(); try { fs.unlinkSync(path.join(DATA, 'progress', key + '.json')); } catch (e) {} return console.log('usunięto', name); }
  if (cmd === 'admin' || cmd === 'unadmin') { if (!users[key]) return console.log('brak takiego konta'); if (cmd === 'admin') users[key].admin = true; else delete users[key].admin; save(); return console.log(cmd === 'admin' ? 'nadano admina' : 'odebrano admina', name, '(zrób: pm2 restart l34rn3xpl0it)'); }
  if (cmd === 'add' && users[key]) return console.log('login zajęty');
  if (cmd === 'passwd' && !users[key]) return console.log('brak takiego konta');
  if (cmd !== 'add' && cmd !== 'passwd') { console.log('nieznana komenda'); process.exit(1); }
  const p1 = await ask('hasło (min. 10 znaków): '), p2 = await ask('powtórz: ');
  if (p1.length < 10 || p1 !== p2) { console.log('hasła za krótkie albo różne'); process.exit(1); }
  users[key] = { ...(users[key] || { username: name, created: new Date().toISOString() }), hash: hash(p1) };
  save();
  console.log(cmd === 'add' ? 'dodano' : 'zmieniono hasło', name, '(zrób: pm2 restart l34rn3xpl0it)');
})();
