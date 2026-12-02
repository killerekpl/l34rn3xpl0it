/* L34RN3XPL0IT — emulator x86 (podzbiór) + widgety 'asm' i 're' */
(() => {
'use strict';
const { u, h, esc, $ } = L3;
const R32 = ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'];
const R8 = { al: 'eax', bl: 'ebx', cl: 'ecx', dl: 'edx' };
const R8H = { ah: 'eax', bh: 'ebx', ch: 'ecx', dh: 'edx' };
const R16 = { ax: 'eax', bx: 'ebx', cx: 'ecx', dx: 'edx', si: 'esi', di: 'edi', bp: 'ebp', sp: 'esp' };
const CODE = 0x00401000, SENT = 0xdeadc0de, STACK_TOP = 0x0019ff00;

function splitArgs(s) { const out = []; let d = 0, cur = ''; for (const ch of s) { if (ch === '[') d++; if (ch === ']') d--; if (ch === ',' && !d) { out.push(cur); cur = ''; } else cur += ch; } if (cur.trim()) out.push(cur); return out.map(x => x.trim()); }
function parseImm(s) {
  let m;
  if ((m = s.match(/^'(.)'$/))) return m[1].charCodeAt(0);
  return L3.num(s);
}
function parseOperand(raw) {
  const s = raw.trim().toLowerCase();
  let m;
  if ((m = s.match(/^(?:(dword|word|byte)\s*(?:ptr\s*)?)?\[(.+)\]$/))) {
    const e = { base: null, index: null, scale: 1, disp: 0 };
    const terms = m[2].replace(/\s+/g, '').match(/[+-]?[^+-]+/g) || [];
    for (let t of terms) {
      let sign = 1; if (t[0] === '-') { sign = -1; t = t.slice(1); } else if (t[0] === '+') t = t.slice(1);
      let mm;
      if ((mm = t.match(/^([a-z]+)\*([1248])$/)) && R32.includes(mm[1])) { e.index = mm[1]; e.scale = +mm[2]; continue; }
      if (R32.includes(t)) { if (sign < 0) return { err: `ujemny rejestr w adresie: ${raw}` }; if (!e.base) e.base = t; else if (!e.index) e.index = t; else return { err: `za dużo rejestrów: ${raw}` }; continue; }
      const v = parseImm(t); if (v === null) return { err: `nie rozumiem adresu: ${raw}` };
      e.disp += sign * v;
    }
    return { k: 'm', size: m[1] === 'byte' ? 1 : m[1] === 'word' ? 2 : m[1] === 'dword' ? 4 : 0, e };
  }
  if (R32.includes(s)) return { k: 'r', r: s, size: 4 };
  if (R8[s]) return { k: 'r8', r: R8[s], size: 1 };
  if (R8H[s]) return { k: 'r8', r: R8H[s], hi: true, size: 1 };
  if (R16[s]) return { k: 'r16', r: R16[s], size: 2 };
  const v = parseImm(s); if (v !== null) return { k: 'i', v, size: 0 };
  if (/^[a-z_.][\w.]*$/.test(s)) return { k: 'l', name: s, size: 0 };
  return { err: `nie rozumiem operandu: ${raw}` };
}
function parseProgram(src) {
  const ins = [], labels = {}, errs = [];
  String(src || '').split('\n').forEach((raw, ln) => {
    let t = raw.replace(/;.*$/, '').trim(); if (!t) return;
    let m;
    while ((m = t.match(/^([A-Za-z_.][\w.]*):\s*(.*)$/))) { labels[m[1].toLowerCase()] = ins.length; t = m[2].trim(); if (!t) return; }
    const sp = t.match(/^([A-Za-z]\w*)\s*(.*)$/);
    if (!sp) { errs.push(`Linia ${ln + 1}: nie rozumiem „${esc(raw.trim())}”`); return; }
    const args = sp[2] ? splitArgs(sp[2]).map(parseOperand) : [];
    const bad = args.find(a => a.err); if (bad) { errs.push(`Linia ${ln + 1}: ${esc(bad.err)}`); return; }
    ins.push({ op: sp[1].toLowerCase(), args, ln: ln + 1, src: raw.trim() });
  });
  return { ins, labels, errs };
}
L3.parseProgram = parseProgram;

function newMachine() {
  const regs = {}; R32.forEach(r => regs[r] = 0); regs.esp = STACK_TOP;
  return { regs, f: { zf: 0, sf: 0, cf: 0, of: 0 }, mem: new Map(), maps: [[0x0019e000, 0x001a0000], [0x00403000, 0x00405000]], ip: 0, steps: 0, done: false, err: null, trace: [], how: '' };
}
const mapped = (M, a) => M.maps.some(([lo, hi]) => a >= lo && a < hi);
function rdb(M, a) { a = u(a); if (!mapped(M, a)) throw new Error(`Access violation: odczyt z ${h(a)}`); return M.mem.get(a) || 0; }
function wrb(M, a, v) { a = u(a); if (!mapped(M, a)) throw new Error(`Access violation: zapis do ${h(a)}`); M.mem.set(a, v & 255); }
function rd(M, a, size) { if (size === 1) return rdb(M, a); if (size === 2) return rdb(M, a) | rdb(M, a + 1) << 8; return u(rdb(M, a) | rdb(M, a + 1) << 8 | rdb(M, a + 2) << 16 | rdb(M, a + 3) << 24); }
function wr(M, a, v, size) { if (size === 1) return wrb(M, a, v); if (size === 2) { wrb(M, a, v); wrb(M, a + 1, v >>> 8); return; } for (let i = 0; i < 4; i++) wrb(M, a + i, v >>> (8 * i)); }
L3.memWrite = (M, a, data) => { if (typeof data === 'string') { [...data].forEach((c, i) => wrb(M, a + i, c.charCodeAt(0))); wrb(M, a + data.length, 0); } else if (Array.isArray(data)) data.forEach((b, i) => wrb(M, a + i, b)); else if (data && data.d) data.d.forEach((d, i) => wr(M, a + 4 * i, d, 4)); };
const ea = (M, e) => u((e.base ? M.regs[e.base] : 0) + (e.index ? M.regs[e.index] * e.scale : 0) + e.disp);
function opSize(a, b) { return (a && a.size) || (b && b.size) || 4; }
function get(M, o, size) {
  if (o.k === 'r') return M.regs[o.r];
  if (o.k === 'r8') return o.hi ? (M.regs[o.r] >>> 8) & 255 : M.regs[o.r] & 255;
  if (o.k === 'r16') return M.regs[o.r] & 0xffff;
  if (o.k === 'i') return size === 1 ? o.v & 255 : size === 2 ? o.v & 0xffff : u(o.v);
  if (o.k === 'm') return rd(M, ea(M, o.e), o.size || size);
  throw new Error('zły operand');
}
function set(M, o, v, size) {
  if (o.k === 'r') { M.regs[o.r] = u(v); return; }
  if (o.k === 'r8') { M.regs[o.r] = o.hi ? u((M.regs[o.r] & ~0xff00) | ((v & 255) << 8)) : u((M.regs[o.r] & ~255) | (v & 255)); return; }
  if (o.k === 'r16') { M.regs[o.r] = u((M.regs[o.r] & ~0xffff) | (v & 0xffff)); return; }
  if (o.k === 'm') { wr(M, ea(M, o.e), v, o.size || size); return; }
  throw new Error('nie można zapisać do stałej');
}
function flags(M, r, size, cf, of) {
  const mask = size === 1 ? 0xff : size === 2 ? 0xffff : 0xffffffff, sb = size === 1 ? 0x80 : size === 2 ? 0x8000 : 0x80000000;
  const v = (size === 4 ? u(r) : r & mask);
  M.f.zf = v === 0 ? 1 : 0; M.f.sf = (v & sb) ? 1 : 0;
  if (cf !== undefined) M.f.cf = cf; if (of !== undefined) M.f.of = of;
  return v & mask;
}
function push(M, v) { M.regs.esp = u(M.regs.esp - 4); wr(M, M.regs.esp, v, 4); }
function pop(M) { const v = rd(M, M.regs.esp, 4); M.regs.esp = u(M.regs.esp + 4); return v; }
const COND = {
  je: f => f.zf, jz: f => f.zf, jne: f => !f.zf, jnz: f => !f.zf,
  jg: f => !f.zf && f.sf === f.of, jge: f => f.sf === f.of, jl: f => f.sf !== f.of, jle: f => f.zf || f.sf !== f.of,
  ja: f => !f.cf && !f.zf, jae: f => !f.cf, jnb: f => !f.cf, jb: f => f.cf, jc: f => f.cf, jbe: f => f.cf || f.zf, js: f => f.sf, jns: f => !f.sf,
};
function jumpTo(M, P, o) { if (o.k !== 'l' || P.labels[o.name] === undefined) throw new Error(`nieznana etykieta: ${o.name || '?'}`); M.ip = P.labels[o.name]; }
function exec(M, P, I) {
  const [a, b, c] = I.args, op = I.op;
  const sz = opSize(a, b);
  const sb = sz === 1 ? 0x80 : sz === 2 ? 0x8000 : 0x80000000, full = sz === 1 ? 0x100 : sz === 2 ? 0x10000 : 0x100000000;
  const sgn = v => (v & sb) ? 1 : 0;
  M.ip++;
  switch (op) {
    case 'nop': break;
    case 'mov': set(M, a, get(M, b, sz), sz); break;
    case 'movzx': { const s2 = b.size || 1; set(M, a, get(M, b, s2), a.size || 4); break; }
    case 'movsx': { const s2 = b.size || 1, v = get(M, b, s2); set(M, a, s2 === 1 ? (v << 24 >> 24) : (v << 16 >> 16), a.size || 4); break; }
    case 'bswap': { const v = get(M, a, 4); set(M, a, u((v >>> 24) | ((v >>> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24)), 4); break; }
    case 'cdq': M.regs.edx = (M.regs.eax & 0x80000000) ? 0xffffffff : 0; break;
    case 'rol': case 'ror': { const bits = sz * 8, x = get(M, a, sz), n = (get(M, b, 1) & 31) % bits; if (!n) break; const mask = bits === 32 ? 0xffffffff : (1 << bits) - 1; const r = op === 'rol' ? ((x << n) | (x >>> (bits - n))) & mask : ((x >>> n) | (x << (bits - n))) & mask; M.f.cf = op === 'rol' ? r & 1 : (r >>> (bits - 1)) & 1; set(M, a, u(r), sz); break; }
    case 'sar': { const x = get(M, a, sz), n = get(M, b, 1) & 31; if (!n) break; const sx = sz === 1 ? x << 24 >> 24 : sz === 2 ? x << 16 >> 16 : x | 0; M.f.cf = (sx >> (n - 1)) & 1; set(M, a, flags(M, sx >> n, sz), sz); break; }
    case 'lea': if (b.k !== 'm') throw new Error('lea wymaga [adresu]'); set(M, a, ea(M, b.e), 4); break;
    case 'add': case 'sub': case 'cmp': {
      const x = get(M, a, sz), y = get(M, b, sz);
      let r, cf, of;
      if (op === 'add') { r = x + y; cf = r >= full ? 1 : 0; of = (sgn(x) === sgn(y) && sgn(r % full) !== sgn(x)) ? 1 : 0; }
      else { r = x - y; cf = x < y ? 1 : 0; of = (sgn(x) !== sgn(y) && sgn(((r % full) + full) % full) !== sgn(x)) ? 1 : 0; }
      const v = flags(M, ((r % full) + full) % full, sz, cf, of);
      if (op !== 'cmp') set(M, a, v, sz);
      break;
    }
    case 'and': case 'or': case 'xor': case 'test': {
      const x = get(M, a, sz), y = get(M, b, sz);
      const r = op === 'or' ? x | y : op === 'xor' ? x ^ y : x & y;
      const v = flags(M, u(r), sz, 0, 0);
      if (op !== 'test') set(M, a, v, sz);
      break;
    }
    case 'inc': case 'dec': { const x = get(M, a, sz); const r = op === 'inc' ? x + 1 : x - 1; const v = flags(M, ((r % full) + full) % full, sz, undefined, 0); set(M, a, v, sz); break; }
    case 'neg': { const x = get(M, a, sz); const v = flags(M, ((full - x) % full), sz, x ? 1 : 0, 0); set(M, a, v, sz); break; }
    case 'not': set(M, a, ~get(M, a, sz), sz); break;
    case 'shl': case 'sal': case 'shr': { const x = get(M, a, sz), n = get(M, b, 1) & 31; if (!n) break; let r, cf; if (op === 'shr') { cf = (x >>> (n - 1)) & 1; r = x >>> n; } else { cf = (x >>> (sz * 8 - n)) & 1; r = x << n; } set(M, a, flags(M, sz === 4 ? u(r) : r & (full - 1), sz, cf), sz); break; }
    case 'imul': {
      if (c) set(M, a, u(Math.imul(get(M, b, 4), get(M, c, 4))), 4);
      else if (b) set(M, a, u(Math.imul(get(M, a, 4), get(M, b, 4))), 4);
      else { const p = BigInt.asIntN(32, BigInt(M.regs.eax)) * BigInt.asIntN(32, BigInt(get(M, a, 4))); M.regs.eax = Number(BigInt.asUintN(32, p)); M.regs.edx = Number(BigInt.asUintN(32, p >> 32n)); }
      break;
    }
    case 'mul': { const p = BigInt(M.regs.eax) * BigInt(get(M, a, 4)); M.regs.eax = Number(p & 0xffffffffn); M.regs.edx = Number(p >> 32n); break; }
    case 'push': push(M, get(M, a, 4)); break;
    case 'pop': set(M, a, pop(M), 4); break;
    case 'xchg': { const x = get(M, a, sz), y = get(M, b, sz); set(M, a, y, sz); set(M, b, x, sz); break; }
    case 'jmp': if (a.k === 'l') jumpTo(M, P, a); else { const t = get(M, a, 4), idx = (t - CODE) / 16; if (Number.isInteger(idx) && idx >= 0 && idx < P.ins.length) M.ip = idx; else throw new Error(`jmp ${h(t)}: tam nie ma kodu`); } break;
    case 'loop': M.regs.ecx = u(M.regs.ecx - 1); if (M.regs.ecx) jumpTo(M, P, a); break;
    case 'call': {
      if (a.k === 'l') { if (P.labels[a.name] === undefined) throw new Error(`call do zewnętrznej funkcji ${a.name} nie jest symulowany`); push(M, CODE + M.ip * 16); jumpTo(M, P, a); break; }
      const t = get(M, a, 4);
      if (M.apis && M.apis[t]) { const api = M.apis[t]; const args = []; for (let i = 0; i < api.n; i++) args.push(rd(M, M.regs.esp + 4 * i, 4)); M.regs.esp = u(M.regs.esp + 4 * api.n); const r = api.fn(M, args); M.calls = M.calls || []; M.calls.push({ name: api.name, args, r }); M.regs.eax = u(r === undefined ? 1 : r); M.regs.ecx = 0x7ffd0000; M.regs.edx = 0; break; }
      const idx = (t - CODE) / 16; if (Number.isInteger(idx) && idx >= 0 && idx < P.ins.length) { push(M, CODE + M.ip * 16); M.ip = idx; break; }
      throw new Error(`call ${h(t)}: pod tym adresem nie ma kodu ani znanej funkcji API`);
    }
    case 'ret': {
      const v = pop(M); if (a) M.regs.esp = u(M.regs.esp + get(M, a, 4));
      if (v === SENT) { M.done = true; M.how = 'ret'; break; }
      const idx = (v - CODE) / 16;
      if (Number.isInteger(idx) && idx >= 0 && idx <= P.ins.length) M.ip = idx; else throw new Error(`ret do ${h(v)}: tam nie ma kodu (stos rozjechany?)`);
      break;
    }
    case 'hlt': case 'int3': M.done = true; M.how = op; break;
    default:
      if (COND[op]) { if (COND[op](M.f)) jumpTo(M, P, a); break; }
      throw new Error(`nieobsługiwana instrukcja: ${op}`);
  }
}
function runProgram(P, M, limit = 20000) {
  while (!M.done && !M.err) {
    if (M.ip >= P.ins.length) { M.done = true; M.how = 'end'; break; }
    if (++M.steps > limit) { M.err = 'Przekroczono limit kroków. Pętla nieskończona?'; break; }
    const I = P.ins[M.ip];
    try { exec(M, P, I); M.trace.push(`${String(I.ln).padStart(3)}: ${I.src}`); if (M.trace.length > 40) M.trace.shift(); }
    catch (e) { M.err = `Linia ${I.ln} (${I.src}): ${e.message}`; }
  }
  return M;
}
function setupMachine(t) {
  const M = newMachine();
  if (t.maps) M.maps.push(...t.maps);
  if (t.apis) M.apis = t.apis;
  Object.assign(M.regs, Object.fromEntries(Object.entries(t.regs || {}).map(([k, v]) => [k, u(v)])));
  for (const [a, d] of Object.entries(t.mem || {})) L3.memWrite(M, +a, d);
  M.esp0 = M.regs.esp;
  if (t.args) { [...t.args].reverse().forEach(v => push(M, u(v))); push(M, SENT); }
  return M;
}
L3.setupMachine = setupMachine; L3.runProgram = runProgram; L3.CODE = CODE;
L3.runAsm = (src, t) => { const P = parseProgram(src); if (P.errs.length) return { P, M: null }; const M = setupMachine(t); runProgram(P, M); return { P, M }; };
const regsHtml = M => `<div class="regs mini">${R32.map(r => `<div class="reg"><span class="rn">${r}</span><span class="rv">${h(M.regs[r])}</span></div>`).join('')}<div class="reg eip"><span class="rn">flagi</span><span class="rv">ZF=${M.f.zf} SF=${M.f.sf} CF=${M.f.cf} OF=${M.f.of}</span></div></div>`;
L3.regsHtml = regsHtml;
const hl = src => esc(src).replace(/(;.*)$/gm, '<span class="cm">$1</span>').replace(/^(\s*)([A-Za-z_.][\w.]*:)/gm, '$1<span class="lb">$2</span>');
L3.hlAsm = hl;

// ---------- widget: ASM (piszesz kod) ----------
L3.TYPES.asm = {
  label: 'emulator x86', runLabel: '▶ Uruchom testy',
  init: l => ({ code: l.starter || '; twój kod\n' }),
  solve: l => ({ code: l.solution.code }),
  render(el, l, st, c) {
    el.innerHTML = `${l.setupInfo ? `<div class="setup">${l.setupInfo}</div>` : ''}<textarea class="code" id="asmCode" spellcheck="false" aria-label="Kod asemblera">${esc(st.code)}</textarea><div class="note">${l.allowed ? 'Dozwolone instrukcje: <code>' + l.allowed.join(' ') + '</code>' : 'Składnia Intel: <code>mov eax, 5</code>, <code>[esi+4]</code>, <code>byte [esi]</code>, etykiety <code>petla:</code>, komentarze po <code>;</code>. Ctrl+Enter uruchamia.'}</div>`;
    const ta = $('asmCode');
    ta.addEventListener('input', () => { st.code = ta.value; c.save(); });
    ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); c.run(); } if (e.key === 'Tab') { e.preventDefault(); const p = ta.selectionStart; ta.setRangeText('  ', p, ta.selectionEnd, 'end'); st.code = ta.value; c.save(); } });
  },
  check(l, st) {
    const P = parseProgram(st.code);
    if (P.errs.length) return { ok: false, html: `<div class="msg err">${P.errs.join('<br>')}</div>` };
    if (!P.ins.length) return { ok: false, html: '<div class="msg err">Brak instrukcji.</div>' };
    const ops = P.ins.map(i => i.op);
    if (l.allowed) { const bad = ops.filter(o => !l.allowed.includes(o)); if (bad.length) return { ok: false, html: `<div class="msg err">Niedozwolone w tym levelu: <code>${[...new Set(bad)].join(', ')}</code></div>` }; }
    if (l.forbid) { const bad = ops.filter(o => l.forbid.includes(o)); if (bad.length) return { ok: false, html: `<div class="msg err">Bez <code>${[...new Set(bad)].join(', ')}</code> w tym levelu!</div>` }; }
    const rows = []; let firstFail = null, okAll = true;
    l.tests.forEach((t, i) => {
      const M = setupMachine(t); runProgram(P, M);
      let res = M.err ? M.err : (t.args && M.how !== 'ret') ? 'Funkcja nie wróciła przez ret.' : l.expect(M, t);
      const ok = res === true; if (!ok) { okAll = false; if (!firstFail) firstFail = { M, res, t, i }; }
      rows.push(`<tr class="${ok ? 'ok' : 'no'}"><td><span class="sqm"></span></td><td>${esc(t.label || 'test ' + (i + 1))}</td><td>${ok ? 'OK' : esc(String(res))}</td></tr>`);
    });
    let html = `<div class="msg ${okAll ? 'ok' : 'err'}">${okAll ? `Wszystkie testy (${l.tests.length}) przechodzą.` : 'Część testów nie przechodzi.'}</div><div class="tw"><table class="tests"><tbody>${rows.join('')}</tbody></table></div>`;
    const show = firstFail || { M: (() => { const M = setupMachine(l.tests[0]); runProgram(P, M); return M; })(), i: 0 };
    html += `<div class="subh">Stan CPU po teście ${show.i + 1}</div>${regsHtml(show.M)}<details class="box"><summary>Ślad wykonania (ostatnie instrukcje)</summary><pre class="trace">${esc(show.M.trace.join('\n'))}</pre></details>`;
    return { ok: okAll, html };
  },
};

// ---------- widget: RE (czytasz kod, podajesz wejście) ----------
L3.TYPES.re = {
  label: 'crackme', runLabel: '▶ Uruchom program',
  init: l => ({ v: l.inputs.map(i => i.def || '') }),
  solve: l => ({ v: l.solution.inputs.slice() }),
  render(el, l, st, c) {
    el.innerHTML = `<div class="listing"><div class="lh">${esc(l.fname || 'check')} · disassembly</div><pre>${hl(l.listing)}</pre></div>${l.data ? `<div class="setup">${l.data}</div>` : ''}<div class="fields">${l.inputs.map((f, i) => `<label class="fld"><span>${f.label}</span><input id="re${i}" data-i="${i}" value="${esc(st.v[i] || '')}" placeholder="${esc(f.ph || '')}" spellcheck="false" autocomplete="off"></label>`).join('')}</div><div id="retools"></div>`;
    el.querySelectorAll('.fld input').forEach(inp => { inp.addEventListener('input', () => { st.v[+inp.dataset.i] = inp.value; c.save(); }); inp.addEventListener('keydown', e => { if (e.key === 'Enter') c.run(); }); });
    L3.renderTools(l.tools || ['conv'], $('retools'));
  },
  check(l, st) {
    const vals = l.inputs.map((f, i) => f.kind === 'str' ? String(st.v[i] || '') : L3.num(st.v[i]));
    const badIdx = vals.findIndex((v, i) => l.inputs[i].kind !== 'str' && v === null);
    if (badIdx >= 0) return { ok: false, html: `<div class="msg err">„${esc(l.inputs[badIdx].label)}”: podaj liczbę (np. 1337, 0x539, 539h).</div>` };
    const t = l.setup(vals);
    const P = parseProgram(l.listing);
    const M = setupMachine(t); runProgram(P, M);
    const ok = !M.err && (l.ok ? l.ok(M, vals) : M.regs.eax === 1);
    return { ok, html: `<div class="granted ${ok ? 'ok' : 'no'}">${ok ? 'ACCESS GRANTED' : 'ACCESS DENIED'}</div>${M.err ? `<div class="msg err">${esc(M.err)}</div>` : ''}<div class="subh">Rejestry na końcu</div>${regsHtml(M)}<details class="box"><summary>Ślad wykonania</summary><pre class="trace">${esc(M.trace.join('\n'))}</pre></details>` };
  },
};
})();
