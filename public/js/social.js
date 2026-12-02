/* L34RN3XPL0IT — odznaki, ranking, panel admina */
(() => {
'use strict';
const { $, esc } = L3;
const S = L3.S, B = window.L3BADGES;
const pad2 = n => String(n).padStart(2, '0');
const api = async (url, opt = {}) => { const r = await fetch(url, { credentials: 'same-origin', cache: 'no-store', ...opt, headers: { 'Content-Type': 'application/json', ...(opt.headers || {}) } }); const j = await r.json().catch(() => ({})); if (!r.ok) throw Object.assign(new Error(j.error || 'HTTP ' + r.status), { status: r.status }); return j; };
const post = (url, body) => api(url, { method: 'POST', body: JSON.stringify(body || {}) });
const ago = iso => { if (!iso) return '—'; const d = (Date.now() - new Date(iso)) / 1000; return d < 120 ? 'teraz' : d < 7200 ? Math.round(d / 60) + ' min temu' : d < 172800 ? Math.round(d / 3600) + ' h temu' : Math.round(d / 86400) + ' dni temu'; };

// kolejność modułów na ścieżce OSED
const ORDER = ['asm', 're', 'net', 'bof', 'seh', 'egg', 'rop', 'gad', 'dep', 'fmt', 'sc', 'sce', 'wdb'];
L3.MODULES.sort((a, b) => (ORDER.indexOf(a.id) + 1 || 99) - (ORDER.indexOf(b.id) + 1 || 99));

// ---------- podsumowanie postępu ----------
function streak() {
  const set = new Set(S.days || []); const day = t => new Date(t).toISOString().slice(0, 10);
  let t = Date.now(); if (!set.has(day(t))) t -= 864e5;
  let n = 0; while (set.has(day(t))) { n++; t -= 864e5; }
  return n;
}
L3.summary = () => {
  const mods = {}; let levels = 0, total = 0;
  L3.MODULES.forEach(m => { const s = L3.stats(m); mods[m.id] = { done: s.done, total: s.total }; levels += s.done; total += s.total; });
  const rd = S.rndDone || {};
  const rnd = Object.values(rd).reduce((a, b) => a + b, 0);
  const rndMods = new Set(Object.keys(rd).filter(k => rd[k] > 0).map(k => k.split('/')[0])).size;
  return { levels, total, mods, rnd, rndMods, clean: Object.keys(S.clean || {}).length, streak: streak(), days: (S.days || []).length };
};

// ---------- toasty z nowymi odznakami ----------
function toast(html) {
  let box = $('toasts'); if (!box) { box = document.createElement('div'); box.id = 'toasts'; box.setAttribute('aria-live', 'polite'); document.body.appendChild(box); }
  const t = document.createElement('div'); t.className = 'toast'; t.innerHTML = html; box.appendChild(t);
  setTimeout(() => t.classList.add('out'), 4200); setTimeout(() => t.remove(), 4800);
}
L3.syncBadges = silent => {
  const got = B.earned(L3.summary());
  if (!Array.isArray(S.bdg)) { S.bdg = got; L3.save(); return; }
  const fresh = got.filter(id => !S.bdg.includes(id));
  if (fresh.length) { S.bdg = got; L3.save(); if (!silent) fresh.forEach(id => { const b = B.BADGES.find(x => x.id === id); toast(`<span class="ti">${esc(b.icon)}</span><span><b>Nowa odznaka: ${esc(b.name)}</b><br>${esc(b.desc)}</span>`); }); }
};
L3.onProgress = () => L3.syncBadges(false);

// ---------- strona główna: odznaki ----------
let openAll = false;
L3.onHome = () => {
  const el = $('homeBadges'); if (!el) return;
  const s = L3.summary(), got = new Set(B.earned(s));
  el.innerHTML = `<div class="bdgtop"><span>Punkty: <b>${B.score(s)}</b></span><span>Odznaki: <b>${got.size}/${B.BADGES.length}</b></span><span>Bez podpowiedzi: <b>${s.clean}</b></span><span>Seria: <b>${s.streak} d</b></span><a class="btn sm out" href="#rank">Ranking →</a></div>`;
  const card = b => `<div class="bdg ${got.has(b.id) ? 'on' : ''}" title="${esc(b.desc)}"><span class="bi">${esc(b.icon)}</span><span class="bn">${esc(b.name)}</span><span class="bd">${esc(b.desc)}</span></div>`;
  const mine = B.BADGES.filter(b => got.has(b.id));
  el.innerHTML += `${mine.length ? `<div class="bdgs">${mine.map(card).join('')}</div>` : ''}<details class="box bdgall"${openAll ? ' open' : ''}><summary>${mine.length ? 'Wszystkie odznaki' : 'Odznaki do zdobycia'} (${B.BADGES.length})</summary><div class="bdgs">${B.BADGES.map(card).join('')}</div></details>`;
  el.querySelector('.bdgall').addEventListener('toggle', e => { openAll = e.target.open; });
};

// ---------- ranking ----------
L3.NAV.push({ id: 'rank', t: 'RANKING' }, { id: 'admin', t: 'ADMIN', hidden: true });
L3.VIEWS.rank = async () => {
  const el = $('rankBody');
  el.innerHTML = '<div class="empty">Ładuję ranking…</div>';
  if (!L3.me) { el.innerHTML = '<div class="msg err">Ranking działa tylko po zalogowaniu (tryb offline).</div>'; return; }
  try {
    const d = await api('/api/leaderboard');
    el.innerHTML = `<div class="rkme"><span>Twoje miejsce: <b>${d.me.rank ? '#' + d.me.rank : '—'}</b></span><span>Punkty: <b>${d.me.score}</b></span><label><input type="checkbox" id="rkPub" ${d.me.public ? 'checked' : ''}> pokazuj mnie w rankingu</label><span class="dim">Punkty: level 10 · losowy wariant 5 · bez podpowiedzi 3 · odznaka 25</span></div>
      <div class="tw"><table class="rank"><thead><tr><th>#</th><th>Login</th><th>Punkty</th><th>Levele</th><th>Losowe</th><th>Odznaki</th><th>Seria</th><th>Aktywność</th></tr></thead><tbody>${d.rows.map(r => `<tr class="${r.me ? 'me' : ''}"><td>${r.rank <= 3 ? ['', '①', '②', '③'][r.rank] : r.rank}</td><td>${esc(r.username)}</td><td><b>${r.score}</b></td><td>${r.levels}/${r.total}</td><td>${r.rnd}</td><td>${r.badges}</td><td>${r.streak} d</td><td>${ago(r.last)}</td></tr>`).join('') || '<tr><td colspan="8" class="empty">Jeszcze nikt nie jest w rankingu.</td></tr>'}</tbody></table></div>`;
    $('rkPub').addEventListener('change', async e => { try { await post('/api/profile', { public: e.target.checked }); L3.VIEWS.rank(); } catch (er) { alert(er.message); } });
  } catch (e) { el.innerHTML = `<div class="msg err">Nie udało się pobrać rankingu: ${esc(e.message)}</div>`; }
};

// ---------- panel admina ----------
L3.VIEWS.admin = async () => {
  const el = $('adminBody');
  if (!L3.me || !L3.me.admin) { el.innerHTML = '<div class="msg err">Brak uprawnień administratora.</div>'; return; }
  el.innerHTML = '<div class="empty">Ładuję…</div>';
  let d;
  try { d = await api('/api/admin/overview'); } catch (e) { el.innerHTML = `<div class="msg err">${esc(e.message)}</div>`; return; }
  const counts = d.stats.counts || {}, gym = d.stats.gym || {}, n = d.users.length;
  const modStats = L3.MODULES.map(m => {
    const lv = m.gym ? window.RopGym.levels(m.gym).map(x => ({ id: x.id, name: x.name, c: gym[x.id] || 0 })) : m.levels.map(l => ({ id: l.id, name: l.name, c: counts[m.id + '/' + l.id] || 0 }));
    let worst = -1, drop = 0; lv.forEach((x, i) => { if (i && lv[i - 1].c - x.c > drop) { drop = lv[i - 1].c - x.c; worst = i; } });
    return `<div class="ams"><div class="amh"><b>${esc(m.tag)}</b> ${esc(m.title)}</div>${lv.map((x, i) => `<div class="amr ${i === worst ? 'stuck' : ''}" title="${esc(x.name)}"><span class="cn">${pad2(i + 1)}</span><span class="amn">${esc(x.name)}</span><span class="amb"><i style="width:${n ? x.c / n * 100 : 0}%"></i></span><span class="amc">${x.c}</span></div>`).join('')}</div>`;
  }).join('');
  el.innerHTML = `
    <div class="adgrid">
      <section class="pane"><h2><span class="t">[01] Rejestracja</span></h2><div class="body">
        <div class="fields"><label class="fld"><span>Tryb</span><select id="adReg"><option value="open">otwarta</option><option value="invite">tylko z kodem zaproszenia</option><option value="closed">zamknięta</option></select></label>
        <label class="fld"><span>Kod zaproszenia</span><input id="adInv" value="${esc(d.settings.invite || '')}" spellcheck="false" autocomplete="off"></label></div>
        <div class="row"><button class="btn pri sm" id="adSave">Zapisz</button><span class="dim" id="adMsg"></span></div>
      </div></section>
      <section class="pane"><h2><span class="t">[02] Statystyki</span></h2><div class="body"><div class="hstats"><div class="hs"><b>${n}</b><span>kont</span></div><div class="hs"><b>${d.users.filter(u => u.last && Date.now() - new Date(u.last) < 7 * 864e5).length}</b><span>aktywnych 7 dni</span></div><div class="hs"><b>${d.users.reduce((a, u) => a + u.levels, 0)}</b><span>zaliczeń</span></div><div class="hs"><b>${d.users.reduce((a, u) => a + u.rnd, 0)}</b><span>wariantów</span></div></div></div></section>
    </div>
    <section class="pane"><h2><span class="t">[03] Użytkownicy</span></h2><div class="tw"><table class="rank adu"><thead><tr><th>Login</th><th>Konto od</th><th>Aktywność</th><th>Levele</th><th>Losowe</th><th>Odznaki</th><th>Punkty</th><th>Sesje</th><th>Rola</th><th>Akcje</th></tr></thead><tbody>${d.users.map(u => `<tr class="${u.disabled ? 'off' : ''}"><td>${esc(u.username)}${u.self ? ' <span class="dim">(ty)</span>' : ''}</td><td>${esc((u.created || '').slice(0, 10))}</td><td>${ago(u.last)}</td><td>${u.levels}/${u.total}</td><td>${u.rnd}</td><td>${u.badges}</td><td>${u.score}</td><td>${u.sessions}</td><td>${u.admin ? 'admin' : 'user'}${u.disabled ? ' · <span class="bad">zablokowany</span>' : ''}</td><td class="acts">${u.self ? '' : `<button class="btn sm" data-u="${esc(u.username)}" data-a="reset">reset hasła</button><button class="btn sm" data-u="${esc(u.username)}" data-a="logout">wyloguj</button><button class="btn sm" data-u="${esc(u.username)}" data-a="${u.admin ? 'unadmin' : 'admin'}">${u.admin ? '− admin' : '+ admin'}</button><button class="btn sm" data-u="${esc(u.username)}" data-a="${u.disabled ? 'enable' : 'disable'}">${u.disabled ? 'odblokuj' : 'zablokuj'}</button><button class="btn sm danger" data-u="${esc(u.username)}" data-a="delete">usuń</button>`}</td></tr>`).join('')}</tbody></table></div><div id="adOut"></div></section>
    <section class="pane"><h2><span class="t">[04] Gdzie ludzie utykają</span><span class="tag">liczba kont, które zaliczyły level · największy spadek podświetlony</span></h2><div class="amgrid">${modStats}</div></section>`;
  $('adReg').value = d.settings.registration;
  $('adSave').addEventListener('click', async () => { try { await post('/api/admin/settings', { registration: $('adReg').value, invite: $('adInv').value.trim() }); $('adMsg').textContent = 'zapisano'; } catch (e) { $('adMsg').textContent = e.message; } });
  el.querySelector('.adu').addEventListener('click', async e => {
    const b = e.target.closest('button[data-a]'); if (!b) return;
    const a = b.dataset.a, who = b.dataset.u;
    const q = { delete: `Usunąć konto „${who}” razem z postępem? Tego nie da się cofnąć.`, reset: `Wygenerować nowe hasło dla „${who}”? Stare przestanie działać, a wszystkie sesje zostaną wylogowane.`, disable: `Zablokować „${who}”? Zostanie wylogowany i nie zaloguje się, dopóki nie odblokujesz.`, admin: `Dać „${who}” uprawnienia administratora?` }[a];
    if (q && !confirm(q)) return;
    try {
      const r = await post('/api/admin/user', { username: who, action: a });
      if (r.password) $('adOut').innerHTML = `<div class="msg ok">Nowe hasło dla <b>${esc(who)}</b> (pokazane tylko raz, przekaż je bezpiecznym kanałem): <code class="pwshow">${esc(r.password)}</code></div>`;
      else L3.VIEWS.admin();
    } catch (er) { alert(er.message); }
  });
};
})();
