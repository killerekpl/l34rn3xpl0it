/* L34RN3XPL0IT — core: helpers, store, router, home, lesson shell, generic widgets */
(() => {
'use strict';
const L3 = window.L3 = {};
const $ = L3.$ = id => document.getElementById(id);
const u = L3.u = v => v >>> 0;
L3.h = v => '0x' + u(v).toString(16).padStart(8, '0');
L3.hs = v => '0x' + u(v).toString(16);
L3.hb = b => (b & 255).toString(16).padStart(2, '0');
L3.bytesOf = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
const esc = L3.esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
// liczby: 0x1c6, 1c6h, 454, -0x40
L3.num = s => {
  let t = String(s ?? '').trim().toLowerCase().replace(/_/g, '');
  if (!t) return null;
  let neg = false; if (t[0] === '-') { neg = true; t = t.slice(1); }
  let v;
  if (/^0x[0-9a-f]{1,8}$/.test(t)) v = parseInt(t, 16);
  else if (/^[0-9a-f]{1,8}h$/.test(t)) v = parseInt(t, 16);
  else if (/^\d{1,10}$/.test(t)) v = parseInt(t, 10);
  else return null;
  if (v > 0xffffffff) return null;
  return u(neg ? -v : v);
};
L3.hexBytes = s => { const t = String(s || '').toLowerCase().replace(/\\x/g, '').replace(/0x/g, '').replace(/[^0-9a-f]/g, ''); if (t.length % 2) return null; const out = []; for (let i = 0; i < t.length; i += 2) out.push(parseInt(t.slice(i, i + 2), 16)); return out; };
L3.ror13 = name => { let h = 0; for (const c of name) { h = u((h >>> 13) | (h << 19)); h = u(h + c.charCodeAt(0)); } return h; };

// ---------- store ----------
const KEY = 'l34rn.v1';
L3.defaults = () => ({ done: {}, cur: {}, hints: {}, unlock: false, skin: 'matrix', ws: {}, last: null, rnd: {}, rndDone: {}, rndSeen: {}, sol: {}, clean: {}, days: [] });
const S = L3.S = L3.defaults();
// deterministyczny RNG (mulberry32) dla wariantów losowych
L3.rng = seed => { let a = seed >>> 0 || 1; const r = () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  r.int = (lo, hi) => lo + Math.floor(r() * (hi - lo + 1)); r.pick = arr => arr[Math.floor(r() * arr.length)];
  r.shuffle = arr => { const x = arr.slice(); for (let i = x.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [x[i], x[j]] = [x[j], x[i]]; } return x; };
  r.addr = (base, span, bad, align = 1) => { for (let t = 0; t < 400; t++) { const v = (base + Math.floor(r() * span / align) * align) >>> 0; if (L3.bytesOf(v).every(b => !bad.includes(b))) return v; } return base >>> 0; };
  return r; };
const VCACHE = new Map();
L3.variant = (l, seed) => { const k = (l._mod || '') + '/' + l.id + '#' + seed; if (!VCACHE.has(k)) { const v = l.rand(L3.rng(seed)); v.id = l.id; v.seed = seed; v.rand = l.rand; v._mod = l._mod; VCACHE.set(k, v); } return VCACHE.get(k); };
L3.today = () => new Date().toISOString().slice(0, 10);
try { const p = JSON.parse(localStorage.getItem(KEY) || 'null'); if (p) Object.assign(S, p); } catch (e) {}
L3.fixS = () => { const d = L3.defaults(); for (const k of Object.keys(d)) if (S[k] === undefined || S[k] === null) S[k] = d[k]; };
L3.fixS();
L3.save = () => { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch (e) {} };

const SKINS = ['matrix', 'blood', 'ice', 'amber', 'neon', 'cyber', 'mono'];
L3.applySkin = () => { const k = S.skin || 'matrix'; if (k === 'matrix') document.documentElement.removeAttribute('data-skin'); else document.documentElement.setAttribute('data-skin', k); };
L3.applySkin();

L3.MODULES = [];
L3.VIEWS = {};
L3.NAV = [];
L3.TYPES = {};
L3.TOOLS = {};
const pad2 = n => String(n).padStart(2, '0');

// ---------- module stats ----------
L3.stats = m => {
  if (m.gym) return window.RopGym ? window.RopGym.stats(m.gym) : { done: 0, total: 0 };
  const d = S.done[m.id] || [];
  return { done: m.levels.filter(l => d.includes(l.id)).length, total: m.levels.length };
};
function totals() { let d = 0, t = 0; L3.MODULES.forEach(m => { const s = L3.stats(m); d += s.done; t += s.total; }); return { d, t }; }
L3.refreshChrome = () => {
  const { d, t } = totals();
  $('gProg').textContent = `${d}/${t}`;
  $('gMods').textContent = `${L3.MODULES.filter(m => { const s = L3.stats(m); return s.total && s.done === s.total; }).length}/${L3.MODULES.length}`;
  $('unlockAll').checked = !!S.unlock;
  $('skins').innerHTML = SKINS.map(k => `<button class="tab ${k === (S.skin || 'matrix') ? 'on' : ''}" data-skin="${k}">${k}</button>`).join('');
  const id = (location.hash || '#home').slice(1);
  const known = L3.MODULES.find(m => m.id === id) || L3.VIEWS[id];
  $('mtabs').innerHTML = `<a class="mt ${id === 'home' || !known ? 'on' : ''}" href="#home">HOME</a>` + L3.MODULES.map(m => `<a class="mt ${m.id === id ? 'on' : ''}" href="#${m.id}" title="${esc(m.title)}">${esc(m.tag)}</a>`).join('') + (L3.NAV || []).filter(n => !n.hidden).map(n => `<a class="mt xt ${n.id === id ? 'on' : ''}" href="#${n.id}">${esc(n.t)}</a>`).join('');
};
function segBar(s) { const n = Math.max(s.total, 1); let h = ''; for (let i = 0; i < n; i++) h += `<i class="${i < s.done ? 'on' : ''}"></i>`; return `<span class="segbar">${h}</span>`; }

// ---------- home ----------
function renderHome() {
  const { d, t } = totals();
  const last = L3.MODULES.find(m => m.id === S.last);
  const next = last || L3.MODULES.find(m => { const s = L3.stats(m); return s.done < s.total; }) || L3.MODULES[0];
  const rn = Object.values(S.rndDone || {}).reduce((a, b) => a + b, 0);
  $('homeStats').innerHTML = `<div class="hs"><b>${L3.MODULES.length}</b><span>modułów</span></div><div class="hs"><b>${t}</b><span>leveli</span></div><div class="hs"><b>${d}</b><span>zaliczonych</span></div><div class="hs"><b>${rn}</b><span>losowych wariantów</span></div>`;
  $('homeGo').innerHTML = `<a class="btn pri" href="#${next.id}">${last ? 'Kontynuuj' : 'Zacznij'}: ${esc(next.title)} →</a><a class="btn out" href="#asm">Od podstaw: ASM</a>`;
  $('cards').innerHTML = L3.MODULES.map((m, i) => {
    const s = L3.stats(m), full = s.total && s.done === s.total;
    return `<a class="card ${full ? 'full' : ''}" href="#${m.id}">
      <div class="ch"><span class="cn">[${pad2(i + 1)}]</span><span class="ct">${esc(m.tag)}</span><span class="sq ${full ? 'on' : s.done ? 'mid' : ''}"></span></div>
      <h3>${esc(m.title)}</h3><p>${m.desc}</p>
      <div class="cf">${segBar(s)}<span>${s.done}/${s.total}</span></div>
      <div class="cg">${m.games}</div>
    </a>`;
  }).join('');
  if (L3.onHome) L3.onHome();
}

// ---------- lesson shell ----------
const cur = L3.cur = { m: null, i: 0, l: null, base: null, st: null, solArmed: false, res: null };
const lkey = (m, l) => m.id + '/' + l.id;
const wkey = () => lkey(cur.m, cur.l) + (cur.l.seed ? '#' + cur.l.seed : '');
const isDone = (m, l) => (S.done[m.id] || []).includes(l.id);
const unlocked = (m, i) => S.unlock || i === 0 || isDone(m, m.levels[i - 1]) || isDone(m, m.levels[i]);
function openModule(m) { cur.m = m; let i = S.cur[m.id] || 0; if (i >= m.levels.length) i = 0; loadLvl(i); }
function loadLvl(i) {
  const m = cur.m; cur.i = i; S.cur[m.id] = i; cur.base = m.levels[i];
  const seed = cur.base.rand ? S.rnd[lkey(m, cur.base)] : 0;
  cur.l = seed ? L3.variant(cur.base, seed) : cur.base;
  const k = wkey();
  if (!S.ws[k]) S.ws[k] = L3.TYPES[cur.l.type].init(cur.l);
  cur.st = S.ws[k]; cur.solArmed = false; cur.res = null; L3.save();
  renderLesson();
}
function markDone() {
  const m = cur.m, k = lkey(m, cur.l); S.done[m.id] = S.done[m.id] || [];
  const first = !S.done[m.id].includes(cur.l.id);
  if (first) S.done[m.id].push(cur.l.id);
  if (cur.l.seed && S.rndSeen[k] !== cur.l.seed) { S.rndSeen[k] = cur.l.seed; S.rndDone[k] = (S.rndDone[k] || 0) + 1; }
  if (first && !(S.hints[k] > 0) && !S.sol[k]) S.clean[k] = 1;
  L3.touchDay();
  L3.save();
  if (L3.onProgress) L3.onProgress();
}
L3.touchDay = () => { const d = L3.today(); if (!S.days.includes(d)) { S.days.push(d); if (S.days.length > 120) S.days.shift(); } };
function renderBar() {
  const m = cur.m, idx = L3.MODULES.indexOf(m);
  const s = L3.stats(m);
  $('lbarT').innerHTML = `<span class="cn">[${pad2(idx + 1)}]</span> ${esc(m.title)}`;
  $('lpills').innerHTML = m.levels.map((l, i) => `<button class="lv ${i === cur.i ? 'cur' : ''} ${isDone(m, l) ? 'done' : ''} ${unlocked(m, i) ? '' : 'locked'}" data-i="${i}" title="${esc(l.name)}"><span class="sq"></span><span class="n">${pad2(i + 1)}</span></button>`).join('');
  $('lsel').innerHTML = m.levels.map((l, i) => `<option value="${i}" ${i === cur.i ? 'selected' : ''} ${unlocked(m, i) ? '' : 'disabled'}>${pad2(i + 1)} · ${esc(l.name)}${isDone(m, l) ? ' ✔' : ''}</option>`).join('');
  $('lprog').innerHTML = `${segBar(s)} <span>${s.done}/${s.total}</span>`;
  const b = cur.base, k = lkey(m, b), can = isDone(m, b) || S.unlock, n = S.rndDone[k] || 0;
  $('lrnd').innerHTML = !b.rand ? '' : !cur.l.seed
    ? `<button class="btn sm rnd" id="lRnd" ${can ? '' : 'disabled'} title="${can ? 'Ten sam level z innymi liczbami: offsety, adresy, bad chars, stałe' : 'Najpierw zalicz wersję bazową'}">🎲 tryb losowy${n ? ` · ${n}` : ''}</button>`
    : `<span class="rndchip" title="Zaliczone warianty tego levelu: ${n}">🎲 #${cur.l.seed.toString(16)} · ${n} ✔</span><button class="btn sm rnd" id="lRnd">nowy wariant</button><button class="btn sm" id="lBase">bazowy</button>`;
}
function renderTheory() {
  const m = cur.m, l = cur.l, k = lkey(m, l);
  const shown = S.hints[k] || 0, hints = l.hints || [];
  $('ltheory').innerHTML = `<div class="sub">${esc(m.tag)} · level ${pad2(cur.i + 1)}/${pad2(m.levels.length)}${l.tagline ? ' · ' + esc(l.tagline) : ''}${l.seed ? ` · <span class="rndt">wariant #${l.seed.toString(16)}</span>` : ''}</div><h1>${esc(l.name)}</h1><div class="theory">${l.theory || ''}</div>${l.task ? `<div class="task"><div class="tt">// Zadanie</div><div class="tb">${l.task}</div></div>` : ''}`;
  $('lhintCount').textContent = `(${shown}/${hints.length})`;
  $('lhints').innerHTML = hints.slice(0, shown).map((t, i) => `<div class="hintc"><b>#${i + 1}</b> ${t}</div>`).join('') +
    (shown < hints.length ? `<div><button class="btn sm mag" id="lMoreHint">Pokaż podpowiedź ${shown + 1}</button></div>` : '<div style="color:var(--muted)">To wszystkie podpowiedzi.</div>');
  const T = L3.TYPES[l.type];
  $('lsol').innerHTML = !cur.solArmed
    ? `<p class="sum" style="border:0;padding:0">Najpierw spróbuj sam, z podpowiedziami. Rozwiązanie pokazuje pełną odpowiedź i wyjaśnia, dlaczego działa.</p><button class="btn sm amb" id="lArmSol">Pokaż rozwiązanie</button>`
    : `<div class="solx">${l.solution ? l.solution.html : ''}</div>${T.solve ? '<button class="btn sm amb" id="lLoadSol">Wczytaj do warsztatu</button>' : ''}`;
}
function renderWin() {
  const b = $('lwin');
  if (cur.res && cur.res.ok) {
    const m = cur.m, nxt = cur.i + 1 < m.levels.length;
    b.hidden = false;
    b.innerHTML = `<div class="win-banner"><span class="wt">LEVEL ${pad2(cur.i + 1)} · ZALICZONY</span><span>${nxt ? (cur.l.after || 'Dobra robota. Zajrzyj do rozwiązania z wyjaśnieniem, jeśli coś zadziałało „przypadkiem”.') : 'Moduł ukończony! Wróć do mapy i wybierz kolejny temat.'}</span>${nxt ? `<button class="btn pri" id="lNext">Level ${pad2(cur.i + 2)} →</button>` : '<a class="btn pri" href="#home">Mapa modułów →</a>'}</div>`;
  } else b.hidden = true;
}
const ctx = {
  save: () => L3.save(),
  run: () => runCheck(),
  rerender: () => renderWork(),
  get st() { return cur.st; },
};
function renderWork() {
  const l = cur.l, T = L3.TYPES[l.type];
  $('lworkTag').textContent = T.label || '';
  $('wrun').textContent = l.runLabel || T.runLabel || '▶ Sprawdź';
  $('wrun').hidden = !!T.noRun;
  T.render($('wbody'), l, cur.st, ctx);
  showRes();
}
function showRes() {
  const r = cur.res, st = $('wstat');
  $('wout').innerHTML = r ? r.html || '' : '';
  st.className = 'status ' + (r ? (r.ok ? 'win' : r.warn ? 'done' : 'crash') : '');
  st.textContent = r ? (r.ok ? 'zaliczone' : r.warn ? 'sprawdź' : 'nie tym razem') : 'gotowy';
}
function runCheck() {
  const l = cur.l, T = L3.TYPES[l.type];
  let r;
  try { r = T.check(l, cur.st); } catch (e) { r = { ok: false, html: `<div class="msg err">Błąd symulatora: ${esc(e.message)}</div>` }; console.error(e); }
  cur.res = r;
  if (r.ok) markDone();
  L3.save();
  showRes(); renderWin(); renderBar(); L3.refreshChrome();
  if (T.after) T.after($('wbody'), l, cur.st, ctx, r);
}
function renderLesson() { renderBar(); renderTheory(); renderWork(); renderWin(); L3.refreshChrome(); }

// ---------- views / router ----------
function show(v) { document.querySelectorAll('section.view').forEach(x => { x.hidden = x.id !== 'view-' + v; }); L3.view = v; }
function route() {
  const id = (location.hash || '#home').slice(1);
  const m = L3.MODULES.find(x => x.id === id);
  if (!m && L3.VIEWS[id]) { show(id); L3.VIEWS[id](); }
  else if (!m) { show('home'); renderHome(); }
  else { S.last = m.id; L3.save(); if (m.gym) { show('gym'); window.RopGym.open(m.gym, m, L3.MODULES.indexOf(m) + 1); } else { show('lesson'); openModule(m); } }
  L3.refreshChrome();
  window.scrollTo(0, 0);
}
L3.route = route;

// ---------- events ----------
document.addEventListener('click', e => {
  const t = e.target;
  const sk = t.closest('[data-skin]'); if (sk) { S.skin = sk.dataset.skin; L3.save(); L3.applySkin(); L3.refreshChrome(); return; }
  if (L3.view !== 'lesson') return;
  const pill = t.closest('#lpills .lv'); if (pill) { const i = +pill.dataset.i; if (unlocked(cur.m, i)) loadLvl(i); return; }
  const k = cur.l && lkey(cur.m, cur.l), wk = cur.l && wkey();
  if (t.id === 'lRnd') { let sd; do { sd = 1 + Math.floor(Math.random() * 0xfffffe); } while (sd === cur.l.seed); if (cur.l.seed) delete S.ws[wk]; S.rnd[k] = sd; L3.save(); loadLvl(cur.i); return; }
  if (t.id === 'lBase') { if (cur.l.seed) delete S.ws[wk]; delete S.rnd[k]; L3.save(); loadLvl(cur.i); return; }
  if (t.id === 'lMoreHint') { S.hints[k] = Math.min((S.hints[k] || 0) + 1, (cur.l.hints || []).length); L3.save(); renderTheory(); $('lhintBox').open = true; }
  if (t.id === 'lArmSol') { cur.solArmed = true; if (!isDone(cur.m, cur.base)) S.sol[k] = 1; L3.save(); renderTheory(); }
  if (t.id === 'lLoadSol') { S.ws[wk] = cur.st = L3.TYPES[cur.l.type].solve(cur.l, cur.st); cur.res = null; L3.save(); renderWork(); renderWin(); if (L3.TYPES[cur.l.type].noRun) runCheck(); }
  if (t.id === 'lNext') loadLvl(cur.i + 1);
  if (t.id === 'wrun') runCheck();
  if (t.id === 'wreset') { S.ws[wk] = cur.st = L3.TYPES[cur.l.type].init(cur.l); cur.res = null; L3.save(); renderWork(); renderWin(); }
});
$('lsel').addEventListener('change', e => { const i = +e.target.value; if (unlocked(cur.m, i)) loadLvl(i); });
$('unlockAll').addEventListener('change', e => { S.unlock = e.target.checked; L3.save(); if (L3.view === 'lesson') renderBar(); if (window.RopGym) window.RopGym.setUnlock(S.unlock); L3.refreshChrome(); });
window.addEventListener('hashchange', route);

// ---------- generic widgets ----------
// CHOICE: lvl.qs = [{q, opts:[{t, ok, why}]}]
L3.TYPES.choice = {
  label: 'quiz', noRun: true,
  init: () => ({ a: {} }),
  solve: l => ({ a: Object.fromEntries(l.qs.map((q, i) => [i, q.opts.findIndex(o => o.ok)])) }),
  render(el, l, st, c) {
    el.innerHTML = l.qs.map((q, qi) => {
      const a = st.a[qi];
      return `<div class="q"><div class="qq"><span class="cn">Q${qi + 1}</span> ${q.q}</div><div class="opts">${q.opts.map((o, oi) => {
        const chosen = a === oi; const cls = chosen ? (o.ok ? 'ok' : 'no') : '';
        return `<button class="opt ${cls}" data-q="${qi}" data-o="${oi}"><span class="ok-m"></span><span>${o.t}</span></button>${chosen && o.why ? `<div class="why ${o.ok ? 'ok' : 'no'}">${o.why}</div>` : ''}`;
      }).join('')}</div></div>`;
    }).join('');
    el.onclick = e => { const b = e.target.closest('.opt'); if (!b) return; st.a[+b.dataset.q] = +b.dataset.o; c.save(); this.render(el, l, st, c); c.run(); };
  },
  check(l, st) {
    const good = l.qs.filter((q, i) => st.a[i] !== undefined && q.opts[st.a[i]] && q.opts[st.a[i]].ok).length;
    const answered = Object.keys(st.a).length;
    const ok = good === l.qs.length;
    return { ok, warn: !ok && answered < l.qs.length, html: `<div class="msg ${ok ? 'ok' : answered < l.qs.length ? 'info' : 'err'}">Poprawne odpowiedzi: ${good}/${l.qs.length}${ok ? '. Komplet!' : answered < l.qs.length ? '. Odpowiedz na wszystkie pytania.' : '. Popraw zaznaczone na czerwono.'}</div>` };
  },
};
// ORDER: lvl.items = [{t, why}] w poprawnej kolejności
const shuffleIdx = (n, seed) => { const a = [...Array(n).keys()]; let s = seed || 7; for (let i = n - 1; i > 0; i--) { s = (s * 9301 + 49297) % 233280; const j = Math.floor(s / 233280 * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } if (a.every((v, i) => v === i)) a.reverse(); return a; };
L3.TYPES.order = {
  label: 'ułóż kolejność',
  init: l => ({ o: shuffleIdx(l.items.length, l.items.length * 31 + 3) }),
  solve: l => ({ o: l.items.map((_, i) => i) }),
  render(el, l, st, c) {
    el.innerHTML = `<div class="ord">${st.o.map((ix, p) => `<div class="or"><span class="cn">${pad2(p + 1)}</span><span class="ot">${l.items[ix].t}</span><span class="ops"><button data-p="${p}" data-d="-1" title="W górę">↑</button><button data-p="${p}" data-d="1" title="W dół">↓</button></span></div>`).join('')}</div>`;
    el.onclick = e => { const b = e.target.closest('button[data-p]'); if (!b) return; const p = +b.dataset.p, q = p + +b.dataset.d; if (q < 0 || q >= st.o.length) return; [st.o[p], st.o[q]] = [st.o[q], st.o[p]]; c.save(); this.render(el, l, st, c); };
  },
  check(l, st) {
    const okN = st.o.filter((ix, p) => ix === p).length, ok = okN === l.items.length;
    return { ok, html: `<div class="msg ${ok ? 'ok' : 'err'}">Na właściwym miejscu: ${okN}/${l.items.length}.</div>` + (ok ? `<div class="expl">${l.items.map((it, i) => `<div><span class="cn">${pad2(i + 1)}</span> ${it.t}${it.why ? ` <span class="dim">· ${it.why}</span>` : ''}</div>`).join('')}</div>` : '') };
  },
};
// ANSWER: lvl.content (html), lvl.fields=[{label, sol, ph, check?(v), kind:'num'|'str'}], lvl.tools=[..]
L3.fieldOk = (f, v) => {
  if (f.check) return f.check(v);
  if (f.kind === 'str') return String(v || '').trim().toLowerCase() === String(f.sol).toLowerCase();
  const n = L3.num(v); return n !== null && n === u(f.sol);
};
L3.renderTools = (names, el) => { el.innerHTML = (names || []).map((n, i) => `<div class="tool" id="tool${i}"></div>`).join(''); (names || []).forEach((n, i) => L3.TOOLS[n]($('tool' + i))); };
L3.TYPES.answer = {
  label: 'analiza',
  init: l => ({ v: l.fields.map(() => '') }),
  solve: l => ({ v: l.fields.map(f => f.solText || (typeof f.sol === 'number' ? L3.hs(f.sol) : String(f.sol))) }),
  render(el, l, st, c) {
    el.innerHTML = `${l.content || ''}<div class="fields">${l.fields.map((f, i) => `<label class="fld"><span>${f.label}</span><input id="fa${i}" data-i="${i}" value="${esc(st.v[i] || '')}" placeholder="${esc(f.ph || '')}" spellcheck="false" autocomplete="off"></label>`).join('')}</div><div id="atools"></div>`;
    el.querySelectorAll('.fld input').forEach(inp => inp.addEventListener('input', () => { st.v[+inp.dataset.i] = inp.value; c.save(); }));
    el.querySelectorAll('.fld input').forEach(inp => inp.addEventListener('keydown', e => { if (e.key === 'Enter') c.run(); }));
    L3.renderTools(l.tools, $('atools'));
  },
  check(l, st) {
    const res = l.fields.map((f, i) => L3.fieldOk(f, st.v[i]));
    const ok = res.every(Boolean);
    return { ok, html: `<div class="msg ${ok ? 'ok' : 'err'}">${l.fields.map((f, i) => `${res[i] ? '■' : '□'} ${f.label}: ${res[i] ? 'dobrze' : st.v[i] ? 'źle' : 'brak odpowiedzi'}`).join('<br>')}</div>` };
  },
};

// ---------- tools ----------
L3.TOOLS.ror13 = el => {
  el.innerHTML = `<div class="tt">// ror13_hash.py</div><div class="trow"><input id="trI" value="LoadLibraryA" spellcheck="false" aria-label="Nazwa funkcji"><code id="trO"></code></div>`;
  const f = () => { $('trO').textContent = L3.h(L3.ror13($('trI').value)); }; $('trI').addEventListener('input', f); f();
};
L3.TOOLS.conv = el => {
  el.innerHTML = `<div class="tt">// konwerter liczb</div><div class="trow"><input id="tcI" value="0x40" spellcheck="false" aria-label="Liczba"><code id="tcO"></code></div>`;
  const f = () => { const v = L3.num($('tcI').value); $('tcO').innerHTML = v === null ? 'hex (0x..), dec albo -0x..' : `hex ${L3.h(v)} · dec ${v} · signed ${v | 0} · neg ${L3.h(-v)} · not ${L3.h(~v)} · LE ${L3.bytesOf(v).map(L3.hb).join(' ')}`; };
  $('tcI').addEventListener('input', f); f();
};
L3.TOOLS.push = el => {
  el.innerHTML = `<div class="tt">// string → push (little endian)</div><div class="trow"><input id="tpI" value="calc" spellcheck="false" aria-label="Tekst"><code id="tpO"></code></div>`;
  const f = () => { const s = $('tpI').value; const b = [...s].map(c => c.charCodeAt(0) & 255); const out = []; for (let i = 0; i < b.length; i += 4) { const ch = b.slice(i, i + 4); while (ch.length < 4) ch.push(0); out.push(L3.h(ch[0] | ch[1] << 8 | ch[2] << 16 | ch[3] << 24)); } $('tpO').innerHTML = out.map((d, i) => `dword ${i}: ${d}`).join('<br>') || '—'; };
  $('tpI').addEventListener('input', f); f();
};
L3.TOOLS.jmp = el => {
  el.innerHTML = `<div class="tt">// kalkulator skoku (offsety w payloadzie)</div><div class="trow"><label>skok na offsecie <input id="tjA" value="528" spellcheck="false"></label><label>cel <input id="tjB" value="0" spellcheck="false"></label></div><div class="trow"><code id="tjO"></code></div>`;
  const f = () => { const a = L3.num($('tjA').value), b = L3.num($('tjB').value); if (a === null || b === null) { $('tjO').textContent = '—'; return; } const s = (b | 0) - ((a | 0) + 2), n = (b | 0) - ((a | 0) + 5); $('tjO').innerHTML = `jmp short: ${s >= -128 && s <= 127 ? 'eb ' + L3.hb(s) : 'poza zasięgiem (±127)'} · jmp near: e9 ${L3.bytesOf(u(n)).map(L3.hb).join(' ')}  (rel = ${n})`; };
  $('tjA').addEventListener('input', f); $('tjB').addEventListener('input', f); f();
};
})();
