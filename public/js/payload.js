/* L34RN3XPL0IT — symulator przepełnienia stosu: vanilla, SEH, egghunter */
(() => {
'use strict';
const { u, h, hb, esc, $ } = L3;
const BUF = 0x0019f4c0;           // początek bufora na stosie
const STK_LO = BUF - 0x1000, STK_HI = BUF + 0x1000;
const HEAP = 0x02f4b8a0;          // drugi bufor (egghunter) na stercie
const SC_LEN = 351;

// ---------- pattern (styl msf-pattern_create) ----------
const PATTERN = (() => { let s = ''; const U = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', l = 'abcdefghijklmnopqrstuvwxyz', d = '0123456789'; for (const a of U) for (const b of l) for (const c of d) { s += a + b + c; if (s.length > 20000) return s; } return s; })();
L3.patternOffset = v => { const s = String.fromCharCode(...L3.bytesOf(u(v))); const i = PATTERN.indexOf(s); return i; };

// ---------- shellcode (pseudolosowe bajty bez bad chars, jak z msfvenom -b) ----------
function shellcode(bad) { const out = [0xda, 0xc1]; let s = 1337; while (out.length < SC_LEN) { s = (s * 1103515245 + 12345) & 0x7fffffff; const b = (s >>> 16) & 255; if (!bad.includes(b) && b !== 0x00) out.push(b); } return out; }
function hunter(tag, imm) {
  const t = [...String(tag || '')].map(c => c.charCodeAt(0) & 255);
  while (t.length < 4) t.push(0);
  return [0x66, 0x81, 0xca, 0xff, 0x0f, 0x42, 0x52, 0xb8, ...L3.bytesOf(u(imm)), 0xf7, 0xd8, 0xcd, 0x2e, 0x3c, 0x05, 0x5a, 0x74, 0xec, 0xb8, ...t.slice(0, 4), 0x89, 0xd7, 0xaf, 0x75, 0xe7, 0xaf, 0x75, 0xe4, 0xff, 0xe7];
}
const SEG = {
  fill:   { name: 'Znak × N', p: [['c', 'znak', 'A'], ['n', 'ile', '100']] },
  pattern:{ name: 'Pattern (cyclic)', p: [['n', 'długość', '1000']] },
  hex:    { name: 'Bajty hex', p: [['v', 'bajty', '90 90 cc cc']] },
  addr:   { name: 'Adres p32 (LE)', p: [['v', 'adres', '0x10090c83']] },
  nop:    { name: 'NOP × N', p: [['n', 'ile', '16']] },
  bad:    { name: 'Bad chars \\x01–\\xff', p: [['ex', 'pomiń (hex)', '']] },
  sc:     { name: 'Shellcode (351 B)', p: [] },
  txt:    { name: 'Tekst ASCII', p: [['v', 'tekst', 'w00tw00t']] },
  hunter: { name: 'Egghunter (36 B)', p: [['tag', 'tag', 'w00t'], ['sys', 'mov eax,', '0xfffffe3a']] },
};
L3.SEG = SEG;
function segBytes(sg, lvl) {
  const n = () => Math.max(0, Math.min(5000, L3.num(sg.n) ?? 0));
  switch (sg.t) {
    case 'fill': return Array(n()).fill((String(sg.c || 'A').charCodeAt(0) || 0x41) & 255);
    case 'pattern': return [...PATTERN.slice(0, n())].map(c => c.charCodeAt(0));
    case 'hex': return L3.hexBytes(sg.v) || [];
    case 'addr': { const v = L3.num(sg.v); return v === null ? [] : L3.bytesOf(v); }
    case 'nop': return Array(n()).fill(0x90);
    case 'bad': { const ex = L3.hexBytes(sg.ex) || []; const o = []; for (let b = 1; b < 256; b++) if (!ex.includes(b)) o.push(b); return o; }
    case 'sc': return shellcode(Object.keys(lvl.bad || {}).map(Number));
    case 'txt': return [...String(sg.v || '')].map(c => c.charCodeAt(0) & 255);
    case 'hunter': return hunter(sg.tag, L3.num(sg.sys) ?? 0);
  }
  return [];
}
function build(segs, lvl) { const bytes = [], map = []; segs.forEach((sg, i) => { const b = segBytes(sg, lvl); map.push({ i, t: sg.t, s: bytes.length, e: bytes.length + b.length, sg }); bytes.push(...b); }); return { bytes, map }; }
// przetwarzanie przez aplikację: bad chars (t = ucina, m = zmienia), limit długości
function applyApp(bytes, lvl, maxLen) {
  const out = []; let cut = null;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i], k = (lvl.bad || {})[b];
    if (k === 't') { cut = { i, b }; break; }
    out.push(k === 'm' ? (b ^ 0x10) : b);
  }
  let lim = null;
  if (maxLen && out.length > maxLen) { lim = out.length; out.length = maxLen; }
  return { out, cut, lim };
}
const segAt = (map, off) => map.find(m => off >= m.s && off < m.e);
const segLabel = m => m ? `${SEG[m.t].name.replace(/ \(.*\)/, '')} #${m.i + 1}` : 'poza payloadem';

function simulate(lvl, st) {
  const P1 = build(st.segs, lvl), A1 = applyApp(P1.bytes, lvl, lvl.maxLen);
  const P2 = lvl.egg ? build(st.segs2 || [], lvl) : null, A2 = P2 ? applyApp(P2.bytes, lvl, lvl.maxLen2 || 4000) : null;
  const stack = new Uint8Array(STK_HI - STK_LO);
  // oryginalna zawartość stosu: saved EBP, saved EIP, SEH
  const put32 = (a, v) => L3.bytesOf(v).forEach((b, i) => { stack[a - STK_LO + i] = b; });
  const off = lvl.off;
  if (lvl.mode === 'seh') { put32(BUF + lvl.sehOff, 0x0019ffcc); put32(BUF + lvl.sehOff + 4, 0x77e1c5a0); }
  else { put32(BUF + off - 4, 0x0019f8f4); put32(BUF + off, 0x00402c1b); }
  A1.out.forEach((b, i) => { stack[BUF - STK_LO + i] = b; });
  // strcpy dopisuje terminator 0x00
  if (BUF + A1.out.length < STK_HI) stack[BUF - STK_LO + A1.out.length] = 0;
  const heap = A2 ? Uint8Array.from([...A2.out, 0]) : null;
  const R = { log: [], A1, A2, P1, P2, stack, heap, status: 'crash', eip: null, esp: null, why: '', int3: false, sc: false, nseh: null, handler: null };
  const rd8 = a => { a = u(a); if (a >= STK_LO && a < STK_HI) return stack[a - STK_LO]; if (heap && a >= HEAP && a < HEAP + heap.length) return heap[a - HEAP]; return null; };
  const rd32 = a => { const b = [0, 1, 2, 3].map(i => rd8(a + i)); if (b.some(x => x === null)) return null; return u(b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24); };
  R.rd32 = rd32;
  const where = a => { if (a >= BUF && a < BUF + A1.out.length) return { buf: 1, off: a - BUF, seg: segAt(P1.map, a - BUF) }; if (heap && a >= HEAP && a < HEAP + A2.out.length) return { buf: 2, off: a - HEAP, seg: segAt(P2.map, a - HEAP) }; return null; };
  const findG = a => { for (const m of lvl.modules || []) for (const g of m.g) if (g.a === a) return { m, g }; return null; };
  const findAslr = a => (lvl.modules || []).find(m => m.aslr && m.g.some(g => g.a === a));
  if (A1.cut) R.log.push(`Bad char <b>\\x${hb(A1.cut.b)}</b> na offsecie ${A1.cut.i} ucina payload (aplikacja widzi tylko ${A1.cut.i} B).`);
  if (A1.lim) R.log.push(`Aplikacja kopiuje maksymalnie ${lvl.maxLen} B: obcięto ${A1.lim - lvl.maxLen} B z końca.`);
  if (A2 && A2.cut) R.log.push(`Bufor 2: bad char \\x${hb(A2.cut.b)} ucina dane na offsecie ${A2.cut.i}.`);
  const len = A1.out.length;

  // ---- wykonanie bajtów (NOP, skoki, int3, shellcode, egghunter) ----
  function execAt(p, esp) {
    let steps = 0; const zf = 1; const trail = [];
    let nops = 0;
    const flush = () => { if (nops) { trail.push(`NOP-y ×${nops}`); nops = 0; } };
    while (steps++ < 6000) {
      const w = where(p);
      if (w && w.seg && w.seg.t === 'sc') {
        flush();
        const scStart = (w.buf === 1 ? BUF : HEAP) + w.seg.s;
        if (p !== scStart) { trail.push(`skok w środek shellcode'u (+${p - scStart})`); return { end: 'crash', why: `Wylądowałeś w środku shellcode'u (offset +${p - scStart} od jego początku), więc procesor wykonuje śmieci.`, trail }; }
        const full = w.seg.e - w.seg.s === SC_LEN && (w.buf === 1 ? len : A2.out.length) >= w.seg.e;
        if (!full) return { end: 'crash', why: 'Shellcode jest ucięty (bad char albo limit długości), więc dekoder rozpakował śmieci.', trail };
        if (esp > scStart - 16 && esp < scStart + SC_LEN) return { end: 'crash', why: `Dekoder shellcode'u (GetPC przez fnstenv) nadpisał sam siebie: ESP = ${h(esp)} jest tuż przy shellcodzie. Daj przed nim co najmniej 16 B NOP-ów albo odsuń ESP.`, trail };
        trail.push('shellcode ✓'); return { end: 'sc', trail };
      }
      if (w && w.seg && w.seg.t === 'hunter') {
        flush();
        const hs = (w.buf === 1 ? BUF : HEAP) + w.seg.s;
        if (p !== hs) return { end: 'crash', why: 'Skok w środek egghuntera.', trail };
        const hb_ = segBytes(w.seg.sg, lvl);
        if ((w.buf === 1 ? len : A2.out.length) < w.seg.e) return { end: 'crash', why: 'Egghunter jest ucięty (bad char w jego bajtach albo limit długości).', trail };
        const imm = L3.num(w.seg.sg.sys) ?? 0, sys = u(-imm);
        trail.push(`egghunter: syscall ${L3.hs(sys)}, tag "${esc(w.seg.sg.tag)}"`);
        if (lvl.syscall !== undefined && sys !== lvl.syscall) return { end: 'crash', why: `Hunter woła syscall ${L3.hs(sys)} zamiast NtAccessCheckAndAuditAlarm (${L3.hs(lvl.syscall)}). Pierwsza niezmapowana strona kończy się wyjątkiem, więc proces padł.`, trail };
        const tag = hb_.slice(22, 26), egg = [...tag, ...tag];
        const scan = (arr, base) => { for (let i = 0; i + 8 <= arr.length; i++) if (egg.every((b, j) => arr[i + j] === b)) return base + i; return -1; };
        let f = scan(stack, STK_LO); if (f < 0 && heap) f = scan(heap, HEAP);
        if (f < 0) return { end: 'crash', why: `Hunter skanuje całą pamięć i nie znajduje „${esc(String.fromCharCode(...tag))}” powtórzonego 2× pod rząd. Kręci się w nieskończoność (aplikacja wisi).`, trail };
        trail.push(`jajko znalezione pod ${h(f)} → jmp edi (${h(f + 8)})`);
        p = f + 8; continue;
      }
      const b = rd8(p);
      if (b === null) { flush(); return { end: 'crash', why: `Access violation: wykonanie pod ${h(p)} (poza pamięcią).`, trail }; }
      if (b === 0x90) { nops++; p++; continue; }
      flush();
      if (b === 0xcc) { trail.push(`INT3 pod ${h(p)}`); return { end: 'int3', p, trail }; }
      if (b === 0xeb) { const r = rd8(p + 1); const s = r > 127 ? r - 256 : r; trail.push(`jmp short ${s >= 0 ? '+' : ''}${s} (${h(p)} → ${h(p + 2 + s)})`); p = p + 2 + s; continue; }
      if (b === 0x74 || b === 0x75) { const r = rd8(p + 1); const s = r > 127 ? r - 256 : r; const take = b === 0x74 ? zf : !zf; trail.push(`${b === 0x74 ? 'je' : 'jne'} ${s >= 0 ? '+' : ''}${s} → ${take ? 'skok' : 'brak skoku'} (ZF=${zf})`); p = take ? p + 2 + s : p + 2; continue; }
      if (b === 0xe9) { const r = rd32(p + 1); const s = r | 0; trail.push(`jmp near ${s} (${h(p)} → ${h(p + 5 + s)})`); p = u(p + 5 + s); continue; }
      if (b >= 0x40 && b <= 0x4f) { trail.push(`${b < 0x48 ? 'inc' : 'dec'} r32 (bajt \\x${hb(b)} „${String.fromCharCode(b)}”)`); if (b === 0x44) esp++; if (b === 0x4c) esp--; p++; if (trail.length > 30) return { end: 'crash', why: 'Wykonujesz długi ciąg liter jako kod. Nic nie dociera do shellcode\'u.', trail }; continue; }
      const ws = where(p);
      return { end: 'crash', why: `Nieprawidłowa instrukcja: bajt \\x${hb(b)} pod ${h(p)}${ws ? ` (${segLabel(ws.seg)}, bufor ${ws.buf})` : ''}. Procesor wykonuje dane jako kod.`, trail };
    }
    return { end: 'crash', why: 'Pętla w skokach.', trail };
  }

  if (lvl.mode === 'seh') {
    if (len < lvl.crashLen) { R.status = 'nocrash'; R.why = `Brak crasha. ${len} B to za mało, żeby wyjść poza stos i wywołać wyjątek.`; return R; }
    R.nseh = rd32(BUF + lvl.sehOff); R.handler = rd32(BUF + lvl.sehOff + 4);
    R.log.push(`Wyjątek: Access violation przy zapisie (kopiowanie wyszło poza stos). Dispatcher woła handler z SEH.`);
    R.exc = true;
    if (len < lvl.sehOff + 8) { R.status = 'nocrash'; R.why = 'Rekord SEH nie został nadpisany. Oryginalny handler obsłużył wyjątek.'; return R; }
    const hv = R.handler; R.eip = hv;
    const g = findG(hv);
    if (!g) { const am = findAslr(hv); R.why = am ? `Handler ${h(hv)} leżał w ${am.name}, ale ten moduł ma ASLR: po restarcie jest gdzie indziej.` : `EIP = ${h(hv)}${hv === 0x41414141 ? ' (AAAA)' : ''}. Pod tym adresem nie ma kodu.${L3.patternOffset(hv) >= 0 ? ` To fragment patternu: offset ${L3.patternOffset(hv)}.` : ''}`; return R; }
    if (g.m.safeseh) { R.why = `${g.m.name} jest skompilowany z /SAFESEH: handler ${h(hv)} nie jest na liście, więc system go odrzuca.`; return R; }
    if (!/^pop \w+ ; pop \w+ ; ret$/.test(g.g.i)) { R.why = `Handler wskazuje na „${g.g.i}”, ale w momencie wywołania handlera ESP wskazuje na stos dispatchera, nie na Twój bufor. Potrzebujesz POP POP RET.`; return R; }
    R.log.push(`Handler = ${g.m.name}!${h(hv)}: ${g.g.i} → zdejmuje 2 DWORD-y, ret zwraca do EstablisherFrame = adres nSEH (${h(BUF + lvl.sehOff)}).`);
    const r = execAt(BUF + lvl.sehOff, BUF - 0x900);
    R.trail = r.trail; R.status = r.end; R.why = r.why || ''; R.int3 = r.end === 'int3'; R.sc = r.end === 'sc';
    return R;
  }
  // vanilla
  if (len <= off) { R.status = 'nocrash'; R.why = `Brak crasha: payload ma ${len} B, a adres powrotu leży ${off} B od początku bufora.`; return R; }
  const eip = rd32(BUF + off); R.eip = eip; R.esp = BUF + off + 4 + (lvl.retN || 0);
  R.log.push(`Funkcja wykonuje ${lvl.retN ? 'retn 0x' + lvl.retN.toString(16) : 'ret'}: EIP = ${h(eip)}, ESP = ${h(R.esp)} (offset ${R.esp - BUF} w buforze).`);
  const g = findG(eip);
  if (!g) {
    const am = findAslr(eip), po = L3.patternOffset(eip);
    R.why = am ? `${h(eip)} to adres w ${am.name}, który ma ASLR: przy każdym starcie systemu jest pod innym adresem.` : `Access violation: EIP = ${h(eip)}${eip === 0x41414141 ? ' (AAAA)' : eip === 0x42424242 ? ' (BBBB)' : ''}.${po >= 0 ? ` To fragment patternu: offset = ${po}.` : ''}`;
    return R;
  }
  if (!/esp/.test(g.g.i)) { R.why = `${g.g.i} nie przenosi wykonania na stos.`; return R; }
  R.log.push(`${g.m.name}!${h(eip)}: ${g.g.i} → skok na ESP (${h(R.esp)}).`);
  const r = execAt(R.esp, R.esp);
  R.trail = r.trail; R.status = r.end; R.why = r.why || ''; R.int3 = r.end === 'int3'; R.sc = r.end === 'sc';
  return R;
}
L3.simulate = simulate;

// ---------- widget ----------
function segRow(sg, i, n) {
  const d = SEG[sg.t];
  return `<div class="sgr" data-i="${i}"><span class="cn">${String(i + 1).padStart(2, '0')}</span><span class="sgn">${d.name}</span><span class="sgp">${d.p.map(([k, lab]) => `<label>${lab}<input data-i="${i}" data-k="${k}" value="${esc(sg[k] ?? '')}" spellcheck="false" autocomplete="off"></label>`).join('')}</span><span class="sgl" id="sgl${n}_${i}"></span><span class="ops"><button data-op="up" data-i="${i}" title="W górę">↑</button><button data-op="dn" data-i="${i}" title="W dół">↓</button><button data-op="rm" data-i="${i}" title="Usuń">✕</button></span></div>`;
}
function newSeg(t) { const o = { t }; SEG[t].p.forEach(([k, , def]) => { o[k] = def; }); return o; }
const COLORS = { fill: 'var(--muted)', pattern: 'var(--acc2)', hex: 'var(--warn)', addr: 'var(--bad)', nop: 'var(--line-strong)', bad: 'var(--acc2)', sc: 'var(--acc)', txt: 'var(--warn)', hunter: 'var(--acc)' };
function layoutBar(lvl, segsBuilt) {
  const total = Math.max(segsBuilt.bytes.length, (lvl.mode === 'seh' ? lvl.sehOff + 8 : lvl.off + 4) + 16);
  const segs = segsBuilt.map.map(m => `<i style="left:${m.s / total * 100}%;width:${Math.max(0.4, (m.e - m.s) / total * 100)}%;background:${COLORS[m.t]}" title="${esc(SEG[m.t].name)} #${m.i + 1}: ${m.e - m.s} B"></i>`).join('');
  const marks = lvl.mode === 'seh' ? [[lvl.sehOff, 'nSEH'], [lvl.sehOff + 4, 'SEH']] : [[lvl.off, 'EIP']];
  return `<div class="lay"><div class="lay-b">${segs}${marks.map(([o, t]) => `<b style="left:${o / total * 100}%"><span>${t}<br>+${o}</span></b>`).join('')}</div></div>`;
}
function buildPanel(lvl, st, key, title, c) {
  const segs = st[key];
  return `<div class="pb"><div class="subh">${title}</div><div class="sgl-list" data-key="${key}">${segs.map((sg, i) => segRow(sg, i, key)).join('') || '<div class="empty">Pusto. Dodaj segment poniżej.</div>'}</div>
  <div class="sgadd" data-key="${key}">${(lvl.segTypes || Object.keys(SEG)).map(t => `<button class="btn sm add" data-add="${t}">+ ${SEG[t].name.replace(/ \(.*\)/, '')}</button>`).join('')}</div><div class="plen" id="plen_${key}"></div></div>`;
}
function modTable(lvl) {
  if (!lvl.modules) return '';
  return `<div class="subh">Moduły procesu <span class="dim">(lm + checksec)</span></div><div class="tw"><table class="mods"><thead><tr><th>Moduł</th><th>Base</th><th>ASLR</th><th>SafeSEH</th><th>Gadżety (rp++ / msf-nasm)</th></tr></thead><tbody>${lvl.modules.map(m => `<tr><td>${esc(m.name)}</td><td>${h(m.base)}</td><td class="${m.aslr ? 'y' : 'n'}">${m.aslr ? 'tak' : 'nie'}</td><td class="${m.safeseh ? 'y' : 'n'}">${m.safeseh ? 'tak' : 'nie'}</td><td>${m.g.map(g => `<code>${h(g.a)}</code> ${esc(g.i)}`).join('<br>')}</td></tr>`).join('')}</tbody></table></div>`;
}
L3.TYPES.payload = {
  label: 'symulator stosu', runLabel: '▶ Wyślij payload',
  init: l => ({ segs: JSON.parse(JSON.stringify(l.starter || [])), segs2: JSON.parse(JSON.stringify(l.starter2 || [])), ans: '' }),
  solve: l => ({ segs: JSON.parse(JSON.stringify(l.solution.segs)), segs2: JSON.parse(JSON.stringify(l.solution.segs2 || [])), ans: l.solution.ans || '' }),
  render(el, l, st, c) {
    el.innerHTML = `${l.setupInfo ? `<div class="setup">${l.setupInfo}</div>` : ''}
      ${buildPanel(l, st, 'segs', l.egg ? 'Bufor 1: request z przepełnieniem' : 'Payload', c)}
      <div id="layBar"></div>
      ${l.egg ? buildPanel(l, st, 'segs2', 'Bufor 2: inny request (ląduje na stercie)', c) : ''}
      ${l.answer ? `<div class="fields"><label class="fld"><span>${l.answer.label}</span><input id="pAns" value="${esc(st.ans || '')}" placeholder="${esc(l.answer.ph || '')}" spellcheck="false" autocomplete="off"></label></div>` : ''}
      ${modTable(l)}<div id="ptools"></div>`;
    const upd = () => {
      const b1 = build(st.segs, l);
      $('layBar').innerHTML = layoutBar(l, b1);
      ['segs', 'segs2'].forEach(k => { const pl = $('plen_' + k); if (!pl) return; const b = build(st[k], l); const a = applyApp(b.bytes, l, k === 'segs' ? l.maxLen : l.maxLen2 || 4000); pl.innerHTML = `Długość: <b>${b.bytes.length} B</b>${a.cut ? ` · <span class="bad">bad char \\x${hb(a.cut.b)} na offsecie ${a.cut.i}</span>` : ''}${a.lim ? ` · <span class="bad">aplikacja przyjmie tylko ${k === 'segs' ? l.maxLen : l.maxLen2} B</span>` : ''}`; b.map.forEach(m => { const s = $(`sgl${k}_${m.i}`); if (s) s.textContent = `${m.e - m.s} B @${m.s}`; }); });
    };
    el.querySelectorAll('.sgl-list').forEach(list => {
      const key = list.dataset.key;
      list.addEventListener('input', e => { const i = e.target.dataset.i, k = e.target.dataset.k; if (i === undefined) return; st[key][+i][k] = e.target.value; c.save(); upd(); });
      list.addEventListener('click', e => { const b = e.target.closest('button[data-op]'); if (!b) return; const i = +b.dataset.i, a = st[key]; if (b.dataset.op === 'rm') a.splice(i, 1); if (b.dataset.op === 'up' && i > 0) [a[i - 1], a[i]] = [a[i], a[i - 1]]; if (b.dataset.op === 'dn' && i < a.length - 1) [a[i + 1], a[i]] = [a[i], a[i + 1]]; c.save(); this.render(el, l, st, c); });
    });
    el.querySelectorAll('.sgadd').forEach(box => box.addEventListener('click', e => { const b = e.target.closest('[data-add]'); if (!b) return; st[box.dataset.key].push(newSeg(b.dataset.add)); c.save(); this.render(el, l, st, c); }));
    if ($('pAns')) $('pAns').addEventListener('input', e => { st.ans = e.target.value; c.save(); });
    L3.renderTools(l.tools, $('ptools'));
    upd();
  },
  check(l, st) {
    const R = simulate(l, st);
    let html = '';
    const crashTxt = R.status === 'nocrash' ? 'brak crasha' : R.status === 'sc' ? 'shellcode wykonany' : R.status === 'int3' ? 'INT3 (breakpoint)' : 'crash';
    html += `<div class="dbg"><div class="dh">// WinDbg</div>`;
    if (R.status !== 'nocrash' || R.exc) {
      html += `<pre>${R.exc ? '(1f04.2a8c): Access violation - code c0000005 (first chance)\n0:009&gt; !exchain\n' + `${h(BUF + l.sehOff)}: ${R.handler !== null ? h(R.handler) : '????????'}${R.handler === 0x41414141 ? '  (AAAA)' : ''}\nInvalid exception stack at ${R.nseh !== null ? h(R.nseh) : '????????'}\n` : ''}${R.eip !== null && !R.exc ? `eip=${h(R.eip)} esp=${h(R.esp)}\n0:009&gt; dds esp L4\n${[0, 1, 2, 3].map(i => `${h(R.esp + 4 * i)}  ${R.rd32(R.esp + 4 * i) !== null ? h(R.rd32(R.esp + 4 * i)) : '????????'}`).join('\n')}` : ''}</pre>`;
    }
    html += `${R.log.map(x => `<div class="lgl">&gt; ${x}</div>`).join('')}${(R.trail || []).length ? `<div class="lgl">&gt; wykonanie: ${R.trail.join(' → ')}</div>` : ''}${R.why ? `<div class="lgl ${R.status === 'nocrash' ? '' : 'bad'}">&gt; ${R.why}</div>` : ''}<div class="lgl acc">&gt; wynik: ${crashTxt}</div></div>`;
    // porównanie bad chars
    const bseg = R.P1.map.find(m => m.t === 'bad');
    if (bseg) {
      const exp = R.P1.bytes.slice(bseg.s, bseg.e), got = R.A1.out.slice(bseg.s, bseg.e);
      let rows = ''; let first = -1;
      for (let i = 0; i < exp.length; i += 16) {
        rows += `<div class="hxr"><span class="dim">+${String(i).padStart(3, '0')}</span> ${exp.slice(i, i + 16).map((b, j) => { const g = got[i + j]; const bad = g === undefined || g !== b; if (bad && first < 0) first = b; return `<span class="${bad ? (g === undefined ? 'cut' : 'mg') : ''}" title="oczekiwane ${hb(b)}, w pamięci ${g === undefined ? '--' : hb(g)}">${g === undefined ? '--' : hb(g)}</span>`; }).join(' ')}</div>`;
      }
      html += `<div class="subh">db esp: porównanie tablicy bad chars (oczekiwane vs pamięć)</div><div class="hexv">${rows}</div><div class="note">${first >= 0 ? `Pierwsza rozbieżność: oczekiwano <b>\\x${hb(first)}</b>. Dopisz go do „pomiń”, wyślij ponownie i powtarzaj, aż wszystko się zgodzi.` : 'Wszystkie bajty dotarły nienaruszone.'}</div>`;
    }
    const ok = l.goal(R, st);
    html = `<div class="msg ${ok ? 'ok' : 'err'}">${ok ? 'Cel osiągnięty!' : (l.goalText || 'Cel jeszcze nie osiągnięty.')}</div>` + html;
    return { ok, html };
  },
};
L3.TOOLS.pattern = el => {
  el.innerHTML = `<div class="tt">// msf-pattern_offset -q</div><div class="trow"><input id="tpq" value="" placeholder="EIP z crasha, np. 0x39654138" spellcheck="false" aria-label="Wartość EIP"><code id="tpo"></code></div>`;
  const f = () => { const v = L3.num($('tpq').value); if (v === null) { $('tpo').textContent = '—'; return; } const o = L3.patternOffset(v); $('tpo').textContent = o >= 0 ? `[*] Exact match at offset ${o}` : 'Brak dopasowania (to nie fragment patternu?)'; };
  $('tpq').addEventListener('input', f); f();
};
})();
