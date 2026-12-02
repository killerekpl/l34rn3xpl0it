/* L34RN3XPL0IT — moduł NET: reverse engineering protokołu sieciowego, kreator pakietów */
(() => {
'use strict';
const { u, h, hb, esc, $ } = L3;
const PKT = 0x00403000;
const hx = v => '0x' + u(v).toString(16);
const KINDS = {
  u8:    { n: 'u8',        ph: '0x41',      py: v => `pack("<B", ${v})` },
  u16:   { n: 'u16 LE',    ph: '0x0101',    py: v => `pack("<H", ${v})` },
  u16be: { n: 'u16 BE',    ph: '0x0101',    py: v => `pack(">H", ${v})` },
  u32:   { n: 'u32 LE',    ph: '0x41414141', py: v => `pack("<L", ${v})` },
  u32be: { n: 'u32 BE',    ph: '0x00000040', py: v => `pack(">L", ${v})` },
  ascii: { n: 'ASCII',     ph: 'HELO',      py: v => `b"${v.replace(/["\\]/g, '\\$&')}"` },
  hex:   { n: 'hex',       ph: '41 42 43',  py: v => `bytes.fromhex("${(L3.hexBytes(v) || []).map(hb).join('')}")` },
  fill:  { n: 'znak × N',  ph: 'A*32',      py: v => { const m = String(v).match(/^(.)\*(\d+)$/); return m ? `b"${m[1]}"*${m[2]}` : '?'; } },
};
function fieldBytes(f) {
  const v = String(f.v ?? '');
  const n = () => { const x = L3.num(v); if (x === null) throw new Error(`„${v}” to nie liczba`); return x; };
  const lim = (x, max) => { if (x > max) throw new Error(`${hx(x)} nie mieści się w ${KINDS[f.k].n}`); return x; };
  switch (f.k) {
    case 'u8': return [lim(n(), 0xff)];
    case 'u16': { const x = lim(n(), 0xffff); return [x & 255, x >> 8]; }
    case 'u16be': { const x = lim(n(), 0xffff); return [x >> 8, x & 255]; }
    case 'u32': return L3.bytesOf(n());
    case 'u32be': return L3.bytesOf(n()).reverse();
    case 'ascii': return [...v].map(c => c.charCodeAt(0) & 255);
    case 'hex': { const b = L3.hexBytes(v); if (!b) throw new Error('zły hex'); return b; }
    case 'fill': { const m = v.match(/^(.)\*(\d+)$/); if (!m) throw new Error('format: A*32'); return Array(Math.min(+m[2], 4096)).fill(m[1].charCodeAt(0) & 255); }
  }
  throw new Error('nieznany typ pola');
}
function packet(fs) { const bytes = [], map = []; let err = null; fs.forEach((f, i) => { try { const b = fieldBytes(f); map.push({ i, s: bytes.length, e: bytes.length + b.length }); bytes.push(...b); } catch (e) { if (!err) err = `Pole ${i + 1}: ${e.message}`; map.push({ i, s: bytes.length, e: bytes.length }); } }); return { bytes, map, err }; }
const COLS = ['var(--acc)', 'var(--acc2)', 'var(--warn)', '#c58bff', '#ff7aa8', '#7ad7ff', '#d7ff7a', '#ffb27a'];
function dump(P) {
  const col = i => { const m = P.map.find(x => i >= x.s && i < x.e); return m ? COLS[m.i % COLS.length] : 'var(--muted)'; };
  let out = '';
  for (let i = 0; i < Math.max(P.bytes.length, 1); i += 16) {
    const row = P.bytes.slice(i, i + 16);
    out += `<div class="hxr"><span class="dim">${(PKT + i).toString(16).padStart(8, '0')}</span> ${row.map((b, j) => `<span style="color:${col(i + j)}">${hb(b)}</span>`).join(' ')}<span class="asc">${row.map(b => esc(b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('')}</span></div>`;
  }
  return `<div class="hexv pkt">${out}</div>`;
}
const pyLine = fs => 'pkt  = ' + fs.map(f => { try { fieldBytes(f); return KINDS[f.k].py(f.v); } catch (e) { return '???'; } }).join('\n     + ');

L3.TYPES.packet = {
  label: 'kreator pakietów', runLabel: '▶ Wyślij pakiet',
  init: l => ({ f: JSON.parse(JSON.stringify(l.starter || [{ k: 'ascii', v: 'AAAA' }])) }),
  solve: l => ({ f: JSON.parse(JSON.stringify(l.solution.f)) }),
  render(el, l, st, c) {
    el.innerHTML = `<div class="listing"><div class="lh">${esc(l.fname || 'syncsrv!parse_packet')} · disassembly</div><pre>${L3.hlAsm(l.listing)}</pre></div>
      <div class="subh">Pakiet <span class="dim">(pola po kolei, jak w struct.pack)</span></div>
      <div class="pfl">${st.f.map((f, i) => `<div class="pfr"><span class="cn" style="color:${COLS[i % COLS.length]}">${String(i + 1).padStart(2, '0')}</span><select data-i="${i}" aria-label="Typ pola ${i + 1}">${Object.entries(KINDS).map(([k, d]) => `<option value="${k}" ${k === f.k ? 'selected' : ''}>${d.n}</option>`).join('')}</select><input data-i="${i}" value="${esc(f.v ?? '')}" placeholder="${esc(KINDS[f.k].ph)}" spellcheck="false" autocomplete="off" aria-label="Wartość pola ${i + 1}"><span class="pfo" id="pfo${i}"></span><span class="ops"><button data-op="up" data-i="${i}" title="W górę">↑</button><button data-op="dn" data-i="${i}" title="W dół">↓</button><button data-op="rm" data-i="${i}" title="Usuń">✕</button></span></div>`).join('') || '<div class="empty">Brak pól.</div>'}</div>
      <div class="sgadd">${Object.entries(KINDS).map(([k, d]) => `<button class="btn sm add" data-add="${k}">+ ${d.n}</button>`).join('')}</div>
      <div id="pktLive"></div><div id="ntools"></div>`;
    const upd = () => { const P = packet(st.f); P.map.forEach(m => { const o = $('pfo' + m.i); if (o) o.textContent = `+${m.s} · ${m.e - m.s} B`; }); $('pktLive').innerHTML = `<div class="plen">Długość: <b>${P.bytes.length} B</b>${P.err ? ` · <span class="bad">${esc(P.err)}</span>` : ''}</div>${dump(P)}<details class="box"><summary>Python (struct.pack)</summary><pre class="py">${esc(pyLine(st.f))}\ns.send(pkt)</pre></details>`; };
    el.querySelector('.pfl').addEventListener('input', e => { const i = e.target.dataset.i; if (i === undefined) return; if (e.target.tagName === 'SELECT') { st.f[+i].k = e.target.value; c.save(); this.render(el, l, st, c); return; } st.f[+i].v = e.target.value; c.save(); upd(); });
    el.querySelector('.pfl').addEventListener('change', e => { if (e.target.tagName === 'SELECT') { st.f[+e.target.dataset.i].k = e.target.value; c.save(); this.render(el, l, st, c); } });
    el.querySelector('.pfl').addEventListener('click', e => { const b = e.target.closest('button[data-op]'); if (!b) return; const i = +b.dataset.i, a = st.f; if (b.dataset.op === 'rm') a.splice(i, 1); if (b.dataset.op === 'up' && i > 0) [a[i - 1], a[i]] = [a[i], a[i - 1]]; if (b.dataset.op === 'dn' && i < a.length - 1) [a[i + 1], a[i]] = [a[i], a[i + 1]]; c.save(); this.render(el, l, st, c); });
    el.querySelector('.sgadd').addEventListener('click', e => { const b = e.target.closest('[data-add]'); if (!b) return; st.f.push({ k: b.dataset.add, v: '' }); c.save(); this.render(el, l, st, c); });
    L3.renderTools(l.tools || ['conv'], $('ntools'));
    upd();
  },
  check(l, st) {
    const P = packet(st.f);
    if (P.err) return { ok: false, html: `<div class="msg err">${esc(P.err)}</div>` };
    if (!P.bytes.length) return { ok: false, html: '<div class="msg err">Pusty pakiet.</div>' };
    const prog = L3.parseProgram(l.listing);
    const M = L3.setupMachine({ regs: { esi: PKT, ecx: P.bytes.length, ...(l.regs || {}) }, mem: { [PKT]: P.bytes }, args: [] });
    L3.runProgram(prog, M);
    const res = M.err ? M.err : l.ok ? l.ok(M, P.bytes) : (M.regs.eax === (l.want ?? 1) ? true : 'Pakiet odrzucony (drop).');
    const ok = res === true;
    return { ok, html: `<div class="granted ${ok ? 'ok' : 'no'}">${ok ? (l.okText || 'HANDLER OSIĄGNIĘTY') : 'DROP'}</div>${ok ? '' : `<div class="msg err">${M.err ? esc(M.err) : res}</div>`}<div class="dbg"><div class="dh">// recv() = ${P.bytes.length} B</div>${dump(P)}</div><div class="subh">Rejestry na końcu parsera</div>${L3.regsHtml(M)}<details class="box"><summary>Ślad wykonania</summary><pre class="trace">${esc(M.trace.join('\n'))}</pre></details>` };
  },
};

// ---------- levele ----------
const MAGICS = ['L33T', 'SYNC', 'OSED', 'XPL0', 'R00T', 'HAX!', 'PKT1', 'D3V!'];
const DATAS = ['HELO', 'PING', 'AUTH', 'LIST', 'PWND', 'EXEC', 'DATA', 'LOGIN'];
const dw = s => u([...s].reduce((a, c, i) => a | (c.charCodeAt(0) << (8 * i)), 0));
const NET_P0 = { magic: 'L33T', op: 0x0101, len: 0x20, data: 'PING', opb: 0x23, key: 0x41, base: 0x0200, k: 0x10, op6: 0x0800, lim: 0x200 };
const netP = r => ({ magic: r.pick(MAGICS), op: r.int(0x0101, 0x7f7f), len: r.int(4, 24) * 4, data: r.pick(DATAS), opb: r.int(0x11, 0x7e), key: r.int(0x21, 0x7e), base: r.int(1, 0x40) * 0x100, k: r.int(2, 0x30), op6: r.int(1, 0x7f) * 0x100 + r.int(1, 0xff), lim: r.int(2, 16) * 0x100 });
const netLevels = P => {
  const mg = dw(P.magic), mgB = [...P.magic].map(c => hb(c.charCodeAt(0))).join(' ');
  const sum = [...P.data].reduce((a, c) => a + c.charCodeAt(0), 0) & 0xff;
  const op5 = P.base + 3 + P.k;
  const hdr = `  cmp dword [esi], ${hx(mg)}     ; magic „${P.magic}”\n  jne drop\n`;
  const tail = '  mov eax, 1\n  ret\ndrop:\n  xor eax, eax\n  ret';
  return [
{ id: 'hdr', name: 'Nagłówek pakietu', type: 'packet', tagline: 'magic + opcode',
  theory: `<p>Serwer czyta z gniazda bajty (<code>recv</code>) i parsuje je jak strukturę. Twoim zadaniem w RE jest odtworzyć tę strukturę z disassembly: <b>offset</b> każdego pola (z <code>[esi+N]</code>), <b>rozmiar</b> (<code>dword</code>/<code>word</code>/<code>byte</code>) i <b>wartość</b>, której oczekuje <code>cmp</code>.</p><p>Uwaga na little endian: <code>cmp dword [esi], ${hx(mg)}</code> oznacza bajty <code>${mgB}</code>, czyli tekst „${esc(P.magic)}”.</p>`,
  task: 'Zbuduj pakiet, który przejdzie parser i dotrze do handlera (EAX = 1).',
  listing: `parse_packet:           ; ESI = pakiet, ECX = liczba bajtów z recv()\n  cmp ecx, 8\n  jb drop                ; za krótki\n${hdr}  movzx eax, word [esi+4]   ; opcode (16 bit)\n  cmp eax, ${hx(P.op)}\n  jne drop\n${tail}`,
  starter: [{ k: 'ascii', v: 'AAAA' }, { k: 'u32', v: '0' }],
  hints: ['Magic to 4 bajty na offsecie 0. Wpisz go jako ASCII.', `Opcode to <code>word</code> na offsecie 4: pole u16 LE = ${hx(P.op)}. Pakiet musi mieć co najmniej 8 B, więc dołóż 2 bajty.`],
  solution: { f: [{ k: 'ascii', v: P.magic }, { k: 'u16', v: hx(P.op) }, { k: 'u16', v: '0' }], html: `<pre>pkt = b"${P.magic}" + pack("&lt;H", ${hx(P.op)}) + pack("&lt;H", 0)</pre><p>Magic „${esc(P.magic)}”, opcode ${hx(P.op)} jako u16 LE (bajty ${hb(P.op & 255)} ${hb(P.op >> 8)}) i 2 bajty dopełnienia do minimalnych 8 B.</p>` } },
{ id: 'be', name: 'Długość w big endian', type: 'packet', tagline: 'ntohl / bswap',
  theory: '<p>Protokoły sieciowe często trzymają liczby w <b>big endian</b> (network byte order). W kodzie rozpoznasz to po <code>bswap</code>, <code>ntohl</code>/<code>ntohs</code> albo <code>xchg al, ah</code>. Pole długości musi się zgadzać z tym, co faktycznie przyszło, inaczej serwer odrzuca pakiet.</p>',
  task: 'Wyślij pakiet z poprawnym polem długości (dowolna sensowna długość).',
  listing: `parse_packet:\n${hdr}  mov eax, [esi+4]          ; długość CAŁEGO pakietu\n  bswap eax                 ; ntohl()\n  cmp eax, ecx              ; = liczba odebranych bajtów?\n  jne drop\n  cmp eax, 0x10\n  jb drop\n${tail}`,
  starter: [{ k: 'ascii', v: P.magic }, { k: 'u32', v: hx(P.len) }, { k: 'fill', v: `A*${P.len - 8}` }],
  hints: ['<code>bswap</code> odwraca kolejność bajtów: pole jest zapisane jako big endian. Zmień typ pola na u32 BE.', `Długość liczy cały pakiet: 4 (magic) + 4 (długość) + dane. Z ${P.len - 8} B danych to ${hx(P.len)}.`],
  solution: { f: [{ k: 'ascii', v: P.magic }, { k: 'u32be', v: hx(P.len) }, { k: 'fill', v: `A*${P.len - 8}` }], html: `<pre>data = b"A"*${P.len - 8}\npkt  = b"${P.magic}" + pack("&gt;L", 8 + len(data)) + data</pre><p><code>&gt;L</code> = big endian. W little endian ${hx(P.len)} dałoby po <code>bswap</code> zupełnie inną liczbę i pakiet by nie przeszedł.</p>` } },
{ id: 'sum', name: 'Suma kontrolna', type: 'packet', tagline: 'pętla po danych',
  theory: '<p>Wiele protokołów ma sumę kontrolną. Z disassembly odczytujesz: <b>które bajty</b> są sumowane (od którego offsetu, ile), <b>jak</b> (suma, xor, crc) i <b>gdzie</b> leży wynik. Potem liczysz ją w exploicie w Pythonie.</p>',
  task: `Wyślij pakiet z danymi „${esc(P.data)}” i poprawną sumą kontrolną.`,
  listing: `parse_packet:\n${hdr}  movzx ecx, byte [esi+5]     ; n = długość danych\n  test ecx, ecx\n  jz drop\n  xor eax, eax                ; suma\n  xor edx, edx                ; i = 0\npetla:\n  cmp edx, ecx\n  jae koniec\n  movzx ebx, byte [esi+edx+6] ; dane[i]\n  add eax, ebx\n  inc edx\n  jmp petla\nkoniec:\n  and eax, 0xff\n  cmp al, byte [esi+4]        ; checksum\n  jne drop\n${tail}`,
  starter: [{ k: 'ascii', v: P.magic }, { k: 'u8', v: '0' }, { k: 'u8', v: String(P.data.length) }, { k: 'ascii', v: P.data }],
  hints: ['Układ: magic(4) | checksum(1) | n(1) | dane(n).', `Suma bajtów „${esc(P.data)}” modulo 256. W Pythonie: <code>sum(b"${esc(P.data)}") &amp; 0xff</code>.`],
  solution: { f: [{ k: 'ascii', v: P.magic }, { k: 'u8', v: hx(sum) }, { k: 'u8', v: String(P.data.length) }, { k: 'ascii', v: P.data }], html: `<pre>data = b"${esc(P.data)}"\npkt  = b"${P.magic}" + pack("&lt;BB", sum(data) &amp; 0xff, len(data)) + data</pre><p>Suma = ${[...P.data].map(c => hb(c.charCodeAt(0))).join(' + ')} = ${hx([...P.data].reduce((a, c) => a + c.charCodeAt(0), 0))} → mod 256 = <b>${hx(sum)}</b>.</p>` } },
{ id: 'xor', name: 'Zaszyfrowany opcode', type: 'packet', tagline: 'xor z kluczem z pakietu',
  theory: '<p>Prosta „obfuskacja”: opcode jest XOR-owany kluczem, który przychodzi w tym samym pakiecie. W RE wystarczy zauważyć, że <code>opcode = enc ^ key</code>, więc dla dowolnego klucza liczysz <code>enc = opcode ^ key</code>. Pułapka: klucz 0 jest odrzucany.</p>',
  task: `Doprowadź do handlera opcode ${hx(P.opb)}.`,
  listing: `parse_packet:\n${hdr}  mov al, byte [esi+5]        ; zaszyfrowany opcode\n  xor al, byte [esi+4]        ; ^ klucz\n  cmp al, ${hx(P.opb)}\n  jne drop\n  cmp byte [esi+4], 0\n  je drop                     ; klucz 0 = odrzuć\n${tail}`,
  starter: [{ k: 'ascii', v: P.magic }, { k: 'u8', v: '0' }, { k: 'u8', v: hx(P.opb) }], tools: ['conv'],
  hints: ['[esi+4] = klucz, [esi+5] = zaszyfrowany opcode.', `Np. klucz ${hx(P.key)} → enc = ${hx(P.opb)} ^ ${hx(P.key)} = ${hx(P.opb ^ P.key)}.`],
  solution: { f: [{ k: 'ascii', v: P.magic }, { k: 'u8', v: hx(P.key) }, { k: 'u8', v: hx(P.opb ^ P.key) }], html: `<p>Klucz ${hx(P.key)}, enc = ${hx(P.opb)} ^ ${hx(P.key)} = <b>${hx(P.opb ^ P.key)}</b>. Każdy niezerowy klucz działa, jeśli policzysz enc tak samo. Wybierz klucz, który nie daje bad chars.</p>` } },
{ id: 'switch', name: 'Dispatcher opcode\'ów', type: 'packet', tagline: 'switch po kompilacji', want: 0x14, okText: 'handle_upload()',
  theory: '<p>Kompilator zamienia <code>switch(opcode)</code> na łańcuch <code>sub</code>/<code>dec</code> + <code>je</code> (albo tablicę skoków). Żeby dojść do konkretnego handlera, odtwarzasz arytmetykę: każde <code>sub</code>/<code>dec</code> odejmuje od opcode\'u, a <code>je</code> skacze, gdy wynik = 0.</p>',
  task: 'Doprowadź wykonanie do <code>op_upload</code> (EAX = 0x14): tam jest podatny memcpy.',
  listing: `parse_packet:\n${hdr}  movzx eax, word [esi+4]     ; opcode\n  sub eax, ${hx(P.base)}\n  je op_login\n  dec eax\n  je op_list\n  dec eax\n  je op_get\n  sub eax, ${hx(P.k + 1)}\n  je op_upload                ; ← memcpy(buf, data, size)\n  jmp drop\nop_login:\n  mov eax, 0x11\n  ret\nop_list:\n  mov eax, 0x12\n  ret\nop_get:\n  mov eax, 0x13\n  ret\nop_upload:\n  mov eax, 0x14\n  ret\ndrop:\n  xor eax, eax\n  ret`,
  ok: M => M.regs.eax === 0x14 ? true : M.regs.eax >= 0x11 && M.regs.eax <= 0x13 ? `Dotarłeś do innego handlera (EAX = ${hx(M.regs.eax)}). Policz jeszcze raz.` : 'Pakiet odrzucony (drop).',
  starter: [{ k: 'ascii', v: P.magic }, { k: 'u16', v: hx(P.base) }, { k: 'u16', v: '0' }], tools: ['conv'],
  hints: [`login = ${hx(P.base)}, list = ${hx(P.base + 1)}, get = ${hx(P.base + 2)}.`, `upload: ${hx(P.base)} + 2 (dwa dec) + ${hx(P.k + 1)} = ${hx(op5)}.`],
  solution: { f: [{ k: 'ascii', v: P.magic }, { k: 'u16', v: hx(op5) }, { k: 'u16', v: '0' }], html: `<p>opcode − ${hx(P.base)} − 1 − 1 − ${hx(P.k + 1)} = 0 → opcode = <b>${hx(op5)}</b>. W IDA nazwij handlery (login/list/get/upload) i zapisz opcode\'y: na egzaminie szukasz tego, który kopiuje dane bez sprawdzania.</p>` } },
{ id: 'signed', name: 'Boss: ujemny rozmiar', type: 'packet', tagline: 'jg vs ja',
  okText: 'memcpy(buf, data, 0xffffffff…) → overflow',
  theory: `<p>Handler sprawdza rozmiar, ale <code>jg</code> porównuje <b>ze znakiem</b>. Potem ten sam rozmiar trafia do <code>memcpy</code>, które traktuje go jako <code>size_t</code> (bez znaku). Liczba ujemna przechodzi check (bo &lt; ${hx(P.lim)}) i staje się gigantycznym rozmiarem kopiowania. To klasyczny bug prowadzący do przepełnienia.</p>`,
  task: 'Przejdź check rozmiaru tak, żeby memcpy dostało rozmiar większy niż bufor (ECX > ' + hx(P.lim) + ' bez znaku).',
  listing: `handle_upload:\n${hdr}  movzx eax, word [esi+4]\n  cmp eax, ${hx(P.op6)}\n  jne drop\n  mov ecx, [esi+8]            ; size (int!)\n  cmp ecx, ${hx(P.lim)}\n  jg drop                     ; if (size > ${hx(P.lim)}) drop;\n  mov eax, 1                  ; memcpy(buf[${hx(P.lim)}], data, size)\n  ret\ndrop:\n  xor eax, eax\n  ret`,
  ok: M => M.regs.eax !== 1 ? 'Pakiet odrzucony (drop).' : M.regs.ecx > P.lim ? true : `Check przeszedł, ale size = ${hx(M.regs.ecx)} mieści się w buforze. Żadnego przepełnienia. Jak obejść <code>jg</code>?`,
  starter: [{ k: 'ascii', v: P.magic }, { k: 'u16', v: hx(P.op6) }, { k: 'u16', v: '0' }, { k: 'u32', v: hx(P.lim) }, { k: 'fill', v: 'A*64' }], tools: ['conv'],
  hints: ['Układ: magic(4) | opcode u16 | 2 B paddingu | size u32 | dane.', '<code>jg</code> = signed. 0xffffffff to −1, a −1 &lt; limit.'],
  solution: { f: [{ k: 'ascii', v: P.magic }, { k: 'u16', v: hx(P.op6) }, { k: 'u16', v: '0' }, { k: 'u32', v: '0xffffffff' }, { k: 'fill', v: 'A*64' }], html: `<p>size = <code>0xffffffff</code> (−1): <code>cmp</code>/<code>jg</code> widzi −1 ≤ ${hx(P.lim)}, więc przepuszcza. <code>memcpy</code> dostaje 0xffffffff i kopiuje aż do wyjścia poza stos, czyli SEH overflow. Poprawka po stronie programisty: <code>ja</code> zamiast <code>jg</code> (unsigned).</p>` } },
]; };
const ls = netLevels(NET_P0);
ls.forEach((l, i) => { l._mod = 'net'; l.rand = r => { const v = netLevels(netP(r))[i]; v._mod = 'net'; return v; }; });
L3.MODULES.push({ id: 'net', tag: 'NET', title: 'RE protokołu sieciowego', games: 'kreator pakietów · emulator', desc: 'Odtwórz strukturę pakietu z disassembly: magic, endianness, sumy kontrolne, dispatcher opcode\'ów i błąd znaku w rozmiarze.', levels: ls });
})();
