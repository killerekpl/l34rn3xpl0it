/* L34RN3XPL0IT — moduł GAD: szukanie gadżetów w surowym wyniku rp++ */
(() => {
'use strict';
const { u, h, hb, esc, $ } = L3;
const hx = v => '0x' + u(v).toString(16);
const RG = ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp'];
const NOISE = [
  r => `pop ${r.pick(RG)} ; ret`, r => `pop ${r.pick(RG)} ; pop ${r.pick(RG)} ; ret`, r => `pop ${r.pick(RG)} ; pop ${r.pick(RG)} ; pop ${r.pick(RG)} ; ret`,
  r => `mov ${r.pick(RG)}, ${r.pick(RG)} ; ret`, r => `add ${r.pick(RG)}, ${r.pick(RG)} ; ret`, r => { const x = r.pick(RG); return `xor ${x}, ${x} ; ret`; },
  r => `inc ${r.pick(RG)} ; ret`, r => `dec ${r.pick(RG)} ; ret`, r => `push ${r.pick(RG)} ; call dword [${r.pick(RG)}+0x${(r.int(1, 0x3f) * 4).toString(16)}]`,
  r => `mov ${r.pick(RG)}, dword [${r.pick(RG)}+0x${(r.int(1, 0x20) * 4).toString(16).padStart(2, '0')}] ; ret`, r => `retn 0x${(r.int(1, 8) * 4).toString(16).padStart(4, '0')}`,
  r => `pop ${r.pick(RG)} ; retn 0x${(r.int(1, 4) * 4).toString(16).padStart(4, '0')}`, r => `xchg ${r.pick(RG)}, ${r.pick(RG)} ; ret`, r => 'leave ; ret',
  r => `sub ${r.pick(RG)}, ${r.pick(RG)} ; ret`, r => `neg ${r.pick(RG)} ; ret`, r => `and ${r.pick(RG)}, 0x${r.int(1, 0xff).toString(16).padStart(2, '0')} ; ret`, r => `call ${r.pick(RG)}`,
  r => `jmp ${r.pick(RG)}`, r => `push ${r.pick(RG)} ; ret`, r => `or ${r.pick(RG)}, ${r.pick(RG)} ; ret`, r => { const x = r.pick(RG); return `test ${x}, ${x} ; ret`; },
  r => `mov dword [${r.pick(RG)}+0x${(r.int(1, 0x10) * 4).toString(16).padStart(2, '0')}], ${r.pick(RG)} ; pop ${r.pick(RG)} ; ret`, r => `add ${r.pick(RG)}, 0x${r.int(1, 0x80).toString(16).padStart(2, '0')} ; ret`,
  r => `mov ${r.pick(RG)}, dword [${r.pick(RG)}] ; ret`, r => `cmp ${r.pick(RG)}, ${r.pick(RG)} ; ret`, r => `pop ${r.pick(RG)} ; add esp, 0x${(r.int(1, 6) * 4).toString(16).padStart(2, '0')} ; ret`,
];
function genList(P, plant) {
  const r = L3.rng(P.seed), seen = new Set(), out = [];
  const addr = (bad) => { for (let t = 0; t < 500; t++) { const a = u(P.base + r.int(0x1000, 0x7ffff)); if (seen.has(a)) continue; const hasBad = L3.bytesOf(a).some(b => P.bad.includes(b)); if (bad === undefined || bad === hasBad) { seen.add(a); return a; } } return u(P.base + 0x1000 + out.length); };
  for (let i = 0; i < 170; i++) { const ins = r.pick(NOISE)(r); if (plant.reject && plant.reject(ins)) continue; out.push({ a: addr(), ins }); }
  plant.items(r).forEach(([ins, bad]) => out.push({ a: addr(bad), ins, planted: true }));
  out.sort((x, y) => x.a - y.a);
  return out;
}
const hasBad = (a, bad) => L3.bytesOf(a).find(b => bad.includes(b));

L3.TYPES.gadhunt = {
  label: 'rp++ · grep', runLabel: '▶ Sprawdź gadżet',
  init: l => ({ q: l.q0 || '', rx: false, hide: false, v: l.fields.map(() => '') }),
  solve: l => ({ q: l.solution.q || '', rx: !!l.solution.rx, hide: true, v: l.solution.v(l).slice() }),
  render(el, l, st, c) {
    const list = l.list();
    el.innerHTML = `<div class="setup">${l.setupInfo}</div>
      <div class="ghbar"><span class="dim">$ rp-win.exe -f ${esc(l.file || 'libspp.dll')} -r 5 | </span><input id="ghQ" value="${esc(st.q)}" placeholder="grep, np. pop eax" spellcheck="false" autocomplete="off" aria-label="Filtr"><label><input type="checkbox" id="ghRx" ${st.rx ? 'checked' : ''}> regex</label><label><input type="checkbox" id="ghHide" ${st.hide ? 'checked' : ''}> ukryj z bad chars</label><span class="dim" id="ghN"></span></div>
      <div class="ghl" id="ghL" role="listbox" aria-label="Gadżety"></div>
      <div class="note">Klik w wiersz = wpisz adres do pierwszego pola. Bad chars: <code>${l.bad.map(b => '\\x' + hb(b)).join(' ')}</code></div>
      <div class="fields">${l.fields.map((f, i) => `<label class="fld"><span>${f.label}</span><input id="gf${i}" data-i="${i}" value="${esc(st.v[i] || '')}" placeholder="${esc(f.ph || '')}" spellcheck="false" autocomplete="off"></label>`).join('')}</div><div id="gtools"></div>`;
    const draw = () => {
      let re = null, err = '';
      if (st.rx && st.q) { try { re = new RegExp(st.q, 'i'); } catch (e) { err = 'zły regex'; } }
      const q = st.q.toLowerCase();
      const rows = list.filter(g => (!st.hide || hasBad(g.a, l.bad) === undefined) && (!st.q || (re ? re.test(g.ins) : g.ins.toLowerCase().includes(q))));
      $('ghN').textContent = err || `${rows.length}/${list.length}`;
      $('ghL').innerHTML = rows.slice(0, 400).map(g => { const b = hasBad(g.a, l.bad); return `<div class="gh" data-a="${hx(g.a)}"><code class="${b !== undefined ? 'bada' : ''}" title="${b !== undefined ? 'zawiera \\x' + hb(b) : ''}">${h(g.a)}</code>: ${esc(g.ins)} ;  <span class="dim">(1 found)</span></div>`; }).join('') || '<div class="empty">Brak wyników.</div>';
    };
    $('ghQ').addEventListener('input', e => { st.q = e.target.value; c.save(); draw(); });
    $('ghRx').addEventListener('change', e => { st.rx = e.target.checked; c.save(); draw(); });
    $('ghHide').addEventListener('change', e => { st.hide = e.target.checked; c.save(); draw(); });
    $('ghL').addEventListener('click', e => { const g = e.target.closest('.gh'); if (!g) return; st.v[0] = g.dataset.a; $('gf0').value = g.dataset.a; c.save(); });
    el.querySelectorAll('.fld input').forEach(inp => { inp.addEventListener('input', () => { st.v[+inp.dataset.i] = inp.value; c.save(); }); inp.addEventListener('keydown', e => { if (e.key === 'Enter') c.run(); }); });
    L3.renderTools(l.tools || ['conv'], $('gtools'));
    draw();
  },
  check(l, st) {
    const a = L3.num(st.v[0]);
    if (a === null) return { ok: false, html: '<div class="msg err">Wpisz adres gadżetu (np. kliknij wiersz).</div>' };
    const g = l.list().find(x => x.a === a);
    if (!g && !l.noFind) return { ok: false, html: `<div class="msg err">${h(a)}: nie ma takiego adresu w wyniku rp++.</div>` };
    const res = l.judge(g, st, a);
    return { ok: res === true, html: `<div class="msg ${res === true ? 'ok' : 'err'}">${res === true ? (l.okText ? l.okText(g, st) : `Dobry wybór: <code>${h(a)}: ${esc(g.ins)}</code>`) : res}</div>` };
  },
};

// ---------- levele ----------
const GAD_P0 = { seed: 1337, base: 0x10000000, bad: [0x00, 0x0a, 0x0d], pivLo: 0x40, pivHi: 0x100, run: 0x5c3a0000, sideR: 'edx' };
const gadP = r => { const pool = r.shuffle([0x0a, 0x0d, 0x20, 0x25, 0x2f, 0x3d, 0x26, 0x3b, 0x40, 0x5c, 0x0b, 0x1a]); const lo = r.int(2, 12) * 0x10;
  return { seed: r.int(1, 0x7fffffff), base: r.pick([0x10000000, 0x62500000, 0x6d000000, 0x1c000000]), bad: [0x00, ...pool.slice(0, r.int(2, 4))].sort((x, y) => x - y), pivLo: lo, pivHi: lo + r.int(4, 16) * 0x10, run: u(((0x50 + r.int(0, 0x2a)) << 24) | (r.int(0x11, 0xef) << 16)), sideR: r.pick(['edx', 'ecx', 'ebx', 'esi']) }; };
const gadLevels = P => {
  const memo = {}; const L = (id, plant) => () => memo[id] || (memo[id] = genList({ ...P, seed: P.seed + id.length * 7919 }, plant));
  const badOf = (g) => { const b = hasBad(g.a, P.bad); return b !== undefined ? `Adres ${h(g.a)} zawiera bad char <code>\\x${hb(b)}</code>. Payload zostałby ucięty. Zaznacz „ukryj z bad chars” albo użyj <code>rp++ --bad-bytes</code>.` : null; };
  const base = { type: 'gadhunt', bad: P.bad, tools: ['conv'] };
  const first = (list, pred) => list().find(g => pred(g) && hasBad(g.a, P.bad) === undefined);
  const sR = P.sideR, other = RG.filter(x => x !== sR && x !== 'eax');
  const lv = [
{ ...base, id: 'pop', name: 'Pierwszy gadżet', tagline: 'grep + bad chars',
  theory: '<p>rp++ (albo ROPgadget, mona) wypisuje <b>tysiące</b> gadżetów: każdy ciąg instrukcji kończący się <code>ret</code>. Nie czytasz tego ręcznie, tylko filtrujesz: najpierw po instrukcji, potem po bad chars w adresie. Na egzaminie robisz to grepem albo <code>findstr</code>.</p><p>Najlepszy gadżet jest <b>krótki i czysty</b>: tylko to, czego potrzebujesz, i <code>ret</code>.</p>',
  setupInfo: 'Szukasz: <code>pop eax ; ret</code> (dokładnie to, bez dodatków), z adresem bez bad chars.',
  task: 'Znajdź czysty <code>pop eax ; ret</code> i podaj jego adres.',
  list: L('pop', { reject: i => i === 'pop eax ; ret', items: () => [['pop eax ; ret', true], ['pop eax ; ret', true], ['pop eax ; ret', false], ['pop eax ; retn 0x0004', false], ['pop eax ; pop ebp ; ret', false], ['pop eax ; call ecx', false]] }),
  fields: [{ label: 'Adres gadżetu', ph: '0x........' }],
  judge: g => badOf(g) || (g.ins === 'pop eax ; ret' ? true : /^pop eax/.test(g.ins) ? `<code>${esc(g.ins)}</code> zadziała tylko z dodatkami (junk, retn). Tu szukamy czystego <code>pop eax ; ret</code>.` : `To nie jest <code>pop eax ; ret</code>, tylko <code>${esc(g.ins)}</code>.`),
  hints: ['Wpisz w filtr <code>pop eax ; ret</code>.', 'Zostanie kilka wyników. Zaznacz „ukryj z bad chars” i odrzuć te z dodatkami.'],
  solution: { q: 'pop eax ; ret', v: l => [hx(first(l.list, g => g.ins === 'pop eax ; ret').a)], html: '<p>Filtr <code>pop eax ; ret</code> daje kilka adresów, ale część zawiera bad chars. Zostaje jeden. Wersje z <code>retn 4</code> albo dodatkowym <code>pop</code> też by działały, ale wymagają junku w łańcuchu.</p>' } },
{ ...base, id: 'getesp', name: 'ESP do rejestru', tagline: 'regex',
  theory: '<p>Prawie każdy łańcuch DEP zaczyna się od zdobycia <b>adresu stosu</b> (żeby policzyć, gdzie leży shellcode albo szablon). Nie ma jednej instrukcji do wyszukania: działa <code>push esp ; pop REG ; ret</code> i <code>mov REG, esp ; ret</code>. Tu przydaje się regex, np. <code>push esp ; pop|mov e.., esp</code>.</p>',
  setupInfo: 'Szukasz gadżetu, który kopiuje <b>ESP do innego rejestru</b> i wraca przez <code>ret</code>.',
  task: 'Znajdź gadżet „ESP → rejestr” bez bad chars.',
  list: L('getesp', { items: r => { const a = r.pick(['eax', 'esi', 'ecx']), b = r.pick(['edi', 'ebx', 'edx']); return [[`push esp ; pop ${a} ; ret`, true], [`mov ${b}, esp ; ret`, false], ['push esp ; ret', false], [`push esp ; add esp, 0x10 ; pop ${a} ; ret`, false], ['mov esp, ebp ; ret', false], [`push esp ; pop ${b} ; ret`, true]]; } }),
  fields: [{ label: 'Adres gadżetu', ph: '0x........' }],
  judge: g => badOf(g) || (/^(push esp ; pop (e[a-d]x|esi|edi|ebp)|mov (e[a-d]x|esi|edi|ebp), esp) ; ret$/.test(g.ins) ? true : g.ins === 'push esp ; ret' ? '<code>push esp ; ret</code> skacze na stos (jak jmp esp), a przy DEP stos nie jest wykonywalny.' : /^push esp ; add esp/.test(g.ins) ? 'Po <code>add esp</code> pop zdejmie inną wartość, nie adres stosu.' : /^mov esp/.test(g.ins) ? 'To ustawia ESP (pivot), a nie odczytuje go.' : `<code>${esc(g.ins)}</code> nie kopiuje ESP do rejestru.`),
  hints: ['Włącz regex i wpisz <code>esp ; (pop|ret)|, esp ; ret</code>.', 'Pasują dwa kształty: <code>push esp ; pop X ; ret</code> i <code>mov X, esp ; ret</code>.'],
  solution: { q: 'push esp ; pop|, esp ; ret', rx: true, v: l => [hx(first(l.list, g => /^(push esp ; pop \w+|mov \w+, esp) ; ret$/.test(g.ins)).a)], html: '<p>Każdy z kształtów <code>push esp ; pop X ; ret</code> / <code>mov X, esp ; ret</code> działa. <code>push esp ; ret</code> wygląda podobnie, ale to skok na stos.</p>' } },
{ ...base, id: 'www', name: 'Write-what-where', tagline: 'mov [r1], r2',
  theory: '<p>Gadżet zapisu <code>mov dword [r1], r2 ; ret</code> pozwala wpisać wartość z r2 pod adres z r1. To podstawa metody skeleton (wypełnianie szablonu wywołania). Uważaj: <code>mov r, [r]</code> to odczyt, a nie zapis. Gadżet z <code>call</code> zamiast <code>ret</code> nie wróci do łańcucha.</p>',
  setupInfo: 'Szukasz zapisu do pamięci: <code>mov dword [REG1], REG2 ; ret</code> (dwa różne rejestry, bez ESP).',
  task: 'Znajdź czysty gadżet write-what-where.',
  list: L('www', { reject: i => /^mov dword \[/.test(i), items: r => { const a = r.pick(['ecx', 'edx', 'esi']), b = r.pick(['eax', 'ebx']); return [[`mov dword [${a}], ${b} ; ret`, false], [`mov dword [${a}], ${b} ; ret`, true], ['mov dword [eax], eax ; ret', false], [`mov ${b}, dword [${a}] ; ret`, false], [`mov dword [${a}], ${b} ; call edi`, false], [`mov dword [esp], ${b} ; ret`, false]]; } }),
  fields: [{ label: 'Adres gadżetu', ph: '0x........' }],
  judge: g => { const b = badOf(g); if (b) return b; const m = g.ins.match(/^mov dword \[(\w+)(?:\+0x[0-9a-f]+)?\], (\w+) ; ret$/); if (m) return m[1] === 'esp' ? 'Zapis pod [esp] nadpisze Twój własny łańcuch.' : m[1] === m[2] ? 'Ten sam rejestr jako adres i wartość: zapiszesz adres sam w sobie, a nie dowolną wartość.' : true; return /^mov \w+, dword \[/.test(g.ins) ? 'To odczyt z pamięci, nie zapis.' : /call/.test(g.ins) ? 'Kończy się <code>call</code>, więc nie wróci do łańcucha.' : `<code>${esc(g.ins)}</code> to nie zapis do pamięci.`; },
  hints: ['Filtr: <code>mov dword [</code>.', 'Odrzuć: ten sam rejestr po obu stronach, [esp], call na końcu, adresy z bad chars.'],
  solution: { q: 'mov dword [', v: l => [hx(first(l.list, g => /^mov dword \[(e(?!sp)\w\w)\], (?!\1)(e\w\w) ; ret$/.test(g.ins)).a)], html: '<p>Dobry write-what-where ma dwa różne rejestry, kończy się <code>ret</code> i nie pisze pod ESP. Para do niego: <code>pop</code> dla obu rejestrów albo gadżety, które je ustawiają.</p>' } },
{ ...base, id: 'side', name: 'Efekty uboczne', tagline: 'junk w łańcuchu',
  theory: `<p>Idealnego gadżetu często nie ma. Wtedy bierzesz taki z <b>efektami ubocznymi</b>, które nie przeszkadzają: dodatkowy <code>pop</code> zdejmie junk z łańcucha, a <code>add esp, N</code> przeskoczy N bajtów (N/4 DWORD-ów junku). Ważne, żeby gadżet <b>nie psuł</b> rejestrów, które już ustawiłeś.</p>`,
  setupInfo: `Stan: w <b>EAX</b> masz już ważną wartość. Potrzebujesz <code>pop ${sR}</code>, ale czysty <code>pop ${sR} ; ret</code> ma bad chars w adresie.`,
  task: `Wybierz gadżet, który ustawi ${sR.toUpperCase()} z łańcucha, nie ruszając EAX, i podaj ile DWORD-ów junku trzeba dać za wartością.`,
  list: L('side', { reject: i => i.startsWith(`pop ${sR}`), items: r => { const o = r.pick(other), o2 = r.pick(other); return [[`pop ${sR} ; ret`, true], [`pop ${sR} ; xor eax, eax ; ret`, false], [`pop ${sR} ; pop eax ; ret`, false], [`pop ${sR} ; mov eax, ${o} ; ret`, false], [`pop ${sR} ; pop ${o} ; ret`, false], [`pop ${sR} ; add esp, 0x08 ; ret`, false], [`pop ${sR} ; pop ${o} ; pop ${o2} ; ret`, true]]; } }),
  fields: [{ label: 'Adres gadżetu', ph: '0x........' }, { label: 'DWORD-y junku za wartością', ph: 'np. 1' }],
  judge: (g, st) => { const b = badOf(g); if (b) return b; const parts = g.ins.split(' ; '); if (parts[0] !== `pop ${sR}` || parts[parts.length - 1] !== 'ret') return `Gadżet musi zaczynać się od <code>pop ${sR}</code> i kończyć <code>ret</code>.`;
    let junk = 0; for (const p of parts.slice(1, -1)) { let m; if ((m = p.match(/^pop (\w+)$/))) { if (m[1] === 'eax') return '<code>pop eax</code> nadpisze EAX.'; junk++; } else if ((m = p.match(/^add esp, 0x([0-9a-f]+)$/))) junk += parseInt(m[1], 16) / 4; else return `<code>${esc(p)}</code> psuje EAX.`; }
    const j = L3.num(st.v[1]); return j === junk ? true : `Gadżet jest OK, ale junk się nie zgadza: ${j === null ? 'brak liczby' : j} zamiast właściwej liczby DWORD-ów zdejmowanych przez resztę gadżetu.`; },
  okText: (g) => `Dobrze: <code>${h(g.a)}: ${esc(g.ins)}</code>. W łańcuchu: adres, wartość dla ${sR.toUpperCase()}, potem junk.`,
  hints: [`Filtr: <code>pop ${sR}</code>.`, 'Odrzuć wszystko, co dotyka EAX. Każdy dodatkowy pop = 1 DWORD junku, add esp, 0x8 = 2 DWORD-y.'],
  solution: { q: `pop ${sR}`, v: l => { const g = first(l.list, x => { const p = x.ins.split(' ; '); return p[0] === `pop ${sR}` && p[p.length - 1] === 'ret' && p.length > 2 && p.slice(1, -1).every(y => /^pop (?!eax)\w+$/.test(y) || /^add esp, 0x[0-9a-f]+$/.test(y)); }); const p = g.ins.split(' ; ').slice(1, -1); const j = p.reduce((a, y) => a + (y.startsWith('pop') ? 1 : parseInt(y.split('0x')[1], 16) / 4), 0); return [hx(g.a), String(j)]; }, html: `<p>Dobre są gadżety, gdzie po <code>pop ${sR}</code> są tylko kolejne popy (nie do EAX) albo <code>add esp</code>. Junk = liczba dodatkowych popów + N/4 z add esp.</p>` } },
{ ...base, id: 'pivot', name: 'Stack pivot', tagline: 'add esp, N',
  theory: `<p>Czasem po przejęciu EIP ESP wskazuje <b>za nisko</b>, a Twój łańcuch leży wyżej na stosie. <b>Pivot</b> przesuwa ESP: <code>add esp, N ; ret</code>. N musi trafić w obszar, który kontrolujesz. Za mało: ret trafi w śmieci. Za dużo: wyskoczysz poza bufor. Kolejne popy w gadżecie dokładają po 4 bajty.</p>`,
  setupInfo: `Po crashu ESP jest ${hx(P.pivLo)} bajtów pod początkiem Twojego łańcucha. Łańcuch poprzedzasz ROP NOP-ami (<code>ret</code>), więc dowolne przesunięcie z zakresu <b>${hx(P.pivLo)}–${hx(P.pivHi)}</b> (łącznie z popami) trafi w łańcuch.`,
  task: `Znajdź pivot, który przesuwa ESP o ${hx(P.pivLo)}–${hx(P.pivHi)} bajtów.`,
  list: L('pivot', { reject: i => /^(add|sub) esp/.test(i), items: r => { const ok1 = Math.floor((P.pivLo + r.int(0, (P.pivHi - P.pivLo) / 2)) / 4) * 4; return [[`add esp, ${hx(P.pivLo - 0x10)} ; ret`, false], [`add esp, ${hx(ok1)} ; ret`, true], [`add esp, ${hx(ok1)} ; ret`, false], [`add esp, ${hx(P.pivHi + 0x100)} ; ret`, false], [`sub esp, ${hx(ok1)} ; ret`, false], [`add esp, ${hx(P.pivLo - 4)} ; pop ebp ; pop ebx ; ret`, false], ['leave ; ret', false]]; } }),
  fields: [{ label: 'Adres pivota', ph: '0x........' }],
  judge: g => { const b = badOf(g); if (b) return b; if (g.ins === 'leave ; ret') return '<code>leave</code> = <code>mov esp, ebp</code>: przenosi ESP tam, gdzie wskazuje EBP, a EBP nie kontrolujesz.'; if (/^sub esp/.test(g.ins)) return '<code>sub esp</code> przesuwa ESP w dół, czyli w złą stronę.'; const m = g.ins.match(/^add esp, 0x([0-9a-f]+)((?: ; pop \w+)*) ; ret$/); if (!m) return `<code>${esc(g.ins)}</code> to nie pivot.`; const sh = parseInt(m[1], 16) + 4 * (m[2].match(/pop/g) || []).length; return sh < P.pivLo ? `Przesunięcie ${hx(sh)} to za mało (min ${hx(P.pivLo)}).` : sh > P.pivHi ? `Przesunięcie ${hx(sh)} to za dużo (max ${hx(P.pivHi)}).` : true; },
  hints: ['Filtr: <code>add esp</code>.', 'Licz całkowite przesunięcie: N z add esp + 4 za każdy pop.'],
  solution: { q: 'add esp', v: l => [hx(first(l.list, g => { const m = g.ins.match(/^add esp, 0x([0-9a-f]+)((?: ; pop \w+)*) ; ret$/); if (!m) return false; const sh = parseInt(m[1], 16) + 4 * (m[2].match(/pop/g) || []).length; return sh >= P.pivLo && sh <= P.pivHi; }).a)], html: '<p>Pivot sprawdzasz w WinDbg: breakpoint na gadżecie i <code>dds esp</code> po jego wykonaniu. Jeśli trafiasz w ROP NOP-y, działa.</p>' } },
{ ...base, id: 'rva', name: 'ASLR: RVA i baza', tagline: 'base + offset', file: 'libsync.dll',
  theory: `<p>rp++ czyta plik z dysku, więc wypisuje adresy dla <b>preferowanej bazy</b> (tu ${h(P.base)}). Gdy moduł ma ASLR, w procesie jest gdzie indziej. Liczysz <b>RVA</b> = adres z rp++ − preferowana baza, a w exploicie: <code>adres = wyciekła_baza + RVA</code>.</p>`,
  setupInfo: `libsync.dll ma ASLR. Preferowana baza: <code>${h(P.base)}</code>. Z wycieku znasz bazę w tym uruchomieniu: <code>${h(P.run)}</code>. Szukasz pivota <code>xchg eax, esp ; ret</code>.`,
  task: 'Podaj RVA gadżetu <code>xchg eax, esp ; ret</code> i jego adres w działającym procesie.',
  list: L('rva', { reject: i => /esp/.test(i), items: () => [['xchg eax, esp ; ret', false], ['xchg eax, esp ; retn 0x0008', false], ['mov esp, eax ; pop ebp ; ret', false]] }),
  noFind: true,
  fields: [{ label: 'RVA (adres − baza)', ph: '0x....' }, { label: 'Adres w procesie', ph: '0x........' }],
  judge: (g, st) => { const x = l => l.find(q => q.ins === 'xchg eax, esp ; ret'); const t = x(lv[5].list()); const rva = u(t.a - P.base), run = u(P.run + rva); const a = L3.num(st.v[0]), b = L3.num(st.v[1]); if (a !== rva) return a === t.a ? 'Wpisałeś adres z rp++, a RVA to adres minus preferowana baza.' : 'RVA się nie zgadza. Znajdź <code>xchg eax, esp ; ret</code> i odejmij preferowaną bazę.'; return b !== run ? 'RVA dobrze, ale adres w procesie = baza z wycieku + RVA.' : true; },
  okText: () => 'Dokładnie tak liczysz adresy przy ASLR: <code>base + RVA</code>.',
  hints: ['Filtr: <code>xchg eax, esp</code>. Wybierz wersję z samym <code>ret</code>.', `RVA = adres − ${h(P.base)}. Adres w procesie = ${h(P.run)} + RVA.`],
  solution: { q: 'xchg eax, esp', v: l => { const t = l.list().find(q => q.ins === 'xchg eax, esp ; ret'); const rva = u(t.a - P.base); return [hx(rva), h(u(P.run + rva))]; }, html: `<p>W Pythonie: <code>base = leak - LEAK_RVA</code>, potem <code>pack("&lt;L", base + ${'RVA'})</code>. Ten sam łańcuch działa po każdym restarcie, bo liczysz od wycieku.</p>` } },
  ];
  return lv;
};
const ls = gadLevels(GAD_P0);
ls.forEach((l, i) => { l._mod = 'gad'; l.rand = r => { const v = gadLevels(gadP(r))[i]; v._mod = 'gad'; return v; }; });
L3.MODULES.push({ id: 'gad', tag: 'GAD', title: 'Szukanie gadżetów', games: 'rp++ · grep · regex', desc: 'Surowy wynik rp++: filtruj, odrzucaj bad chars i efekty uboczne, licz junk, pivoty i RVA przy ASLR.', levels: ls });
})();
