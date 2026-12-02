/* L34RN3XPL0IT — moduł SCE: shellcode w emulatorze (asembler → bajty → bad chars → testy) */
(() => {
'use strict';
const { u, h, hb, esc, $ } = L3;
const hx = v => '0x' + u(v).toString(16);
const DATA = 0x00403000, DLL = 0x6b800000;
const rdStr = (M, a, max = 260) => { let s = ''; for (let i = 0; i < max; i++) { const b = M.mem.get(u(a + i)); if (!b) break; s += String.fromCharCode(b); } return s; };
const rdB = (M, a, n) => [...Array(n)].map((_, i) => M.mem.get(u(a + i)) || 0);

L3.TYPES.scasm = {
  label: 'asembler + emulator', runLabel: '▶ Asembluj i testuj',
  init: l => ({ code: l.starter || '; twój shellcode\n' }),
  solve: l => ({ code: l.solution.code }),
  render(el, l, st, c) {
    el.innerHTML = `${l.setupInfo ? `<div class="setup">${l.setupInfo}</div>` : ''}<textarea class="code" id="scCode" spellcheck="false" aria-label="Kod shellcode'u">${esc(st.code)}</textarea><div class="note">Bad chars: <code>${l.bad.map(b => '\\x' + hb(b)).join(' ')}</code> · Ctrl+Enter uruchamia. Podgląd bajtów (jak <code>objdump -d</code>) odświeża się na bieżąco.</div><div id="scLive"></div>`;
    const ta = $('scCode');
    const live = () => {
      const P = L3.parseProgram(st.code);
      if (P.errs.length) { $('scLive').innerHTML = `<div class="msg err">${P.errs.join('<br>')}</div>`; return; }
      const A = L3.assemble(P), nb = A.bytes.filter(b => l.bad.includes(b)).length;
      $('scLive').innerHTML = `<div class="plen">Shellcode: <b>${A.bytes.length} B</b> · bad chars: <b class="${nb ? 'bad' : 'okc'}">${nb}</b>${A.errs.length ? ` · <span class="bad">${A.errs.length} nieznanych instrukcji</span>` : ''}</div>${L3.asmDump(A, l.bad)}${A.errs.length ? `<div class="msg err">${A.errs.map(esc).join('<br>')}</div>` : ''}`;
    };
    ta.addEventListener('input', () => { st.code = ta.value; c.save(); live(); });
    ta.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); c.run(); } if (e.key === 'Tab') { e.preventDefault(); const p = ta.selectionStart; ta.setRangeText('  ', p, ta.selectionEnd, 'end'); st.code = ta.value; c.save(); live(); } });
    live();
  },
  check(l, st) {
    const P = L3.parseProgram(st.code);
    if (P.errs.length) return { ok: false, html: `<div class="msg err">${P.errs.join('<br>')}</div>` };
    if (!P.ins.length) return { ok: false, html: '<div class="msg err">Brak instrukcji.</div>' };
    const A = L3.assemble(P);
    if (A.errs.length) return { ok: false, html: `<div class="msg err">Asembler: ${A.errs.map(esc).join('<br>')}</div>` };
    const badAt = A.lines.filter(x => x.bytes.some(b => l.bad.includes(b)));
    const dump = `<div class="subh">Kod maszynowy (${A.bytes.length} B)</div>${L3.asmDump(A, l.bad)}<details class="box"><summary>Python</summary><pre class="py">shellcode  = b"${A.bytes.map(b => '\\x' + hb(b)).join('')}"</pre></details>`;
    if (badAt.length) return { ok: false, html: `<div class="msg err">Bad chars w ${badAt.length} instrukcjach: ${badAt.map(x => `<code>${esc(x.I.src)}</code>`).join(', ')}. Payload zostałby ucięty na pierwszym z nich.</div>${dump}` };
    if (l.maxBytes && A.bytes.length > l.maxBytes) return { ok: false, html: `<div class="msg err">Za długi: ${A.bytes.length} B, a limit to ${l.maxBytes} B.</div>${dump}` };
    const rows = []; let okAll = true, show = null;
    l.tests.forEach((t, i) => {
      const M = L3.setupMachine(t); L3.runProgram(P, M);
      const res = M.err ? M.err : l.expect(M, t);
      const ok = res === true; if (!ok) okAll = false; if (!ok && !show) show = { M, i };
      rows.push(`<tr class="${ok ? 'ok' : 'no'}"><td><span class="sqm"></span></td><td>${esc(t.label || 'test ' + (i + 1))}</td><td>${ok ? 'OK' : res}</td></tr>`);
    });
    if (!show) { const M = L3.setupMachine(l.tests[0]); L3.runProgram(P, M); show = { M, i: 0 }; }
    const calls = (show.M.calls || []).map(c => `<div class="lgl">&gt; ${esc(c.name)}(${c.args.map(hx).join(', ')})${c.note ? ' · ' + esc(c.note) : ''}</div>`).join('');
    return { ok: okAll, html: `<div class="msg ${okAll ? 'ok' : 'err'}">${okAll ? `Bez bad chars (${A.bytes.length} B) i wszystkie testy (${l.tests.length}) przechodzą.` : 'Bajty czyste, ale część testów nie przechodzi.'}</div><div class="tw"><table class="tests"><tbody>${rows.join('')}</tbody></table></div>${calls ? `<div class="dbg"><div class="dh">// wywołania API</div>${calls}</div>` : ''}<div class="subh">Stan CPU po teście ${show.i + 1}</div>${L3.regsHtml(show.M)}${dump}<details class="box"><summary>Ślad wykonania</summary><pre class="trace">${esc(show.M.trace.join('\n'))}</pre></details>` };
  },
};

// ---------- generatory rozwiązań ----------
// string → kod budujący go na stosie bez null bajtów; kończy się mov REG, esp
function pushStr(s, reg = 'ebx') {
  const b = [...s].map(c => c.charCodeAt(0)); const n = b.length, out = [];
  const pad = [...b, 0]; while (pad.length % 4) pad.push(0);
  if (n % 4 === 0) out.push('xor eax, eax', 'push eax            ; terminator \\0\\0\\0\\0');
  for (let i = pad.length - 4; i >= 0; i -= 4) {
    if (n % 4 === 0 && i === pad.length - 4) continue;
    const ch = pad.slice(i, i + 4), v = u(ch[0] | ch[1] << 8 | ch[2] << 16 | ch[3] << 24), txt = ch.map(x => x ? String.fromCharCode(x) : '\\0').join('');
    if (ch.includes(0)) out.push(`mov eax, ${hx(u(~v))}    ; not → ${h(v)}`, 'not eax', `push eax            ; "${txt}"`);
    else out.push(`push ${hx(v)}        ; "${txt}"`);
  }
  out.push(`mov ${reg}, esp`);
  return out.join('\n');
}
const RNDREG = r => ({ eax: r.int(1, 0xffffffff), ebx: r.int(1, 0xffffffff), ecx: r.int(1, 0xffffffff), edx: r.int(1, 0xffffffff), esi: r.int(1, 0xffffffff), edi: r.int(1, 0xffffffff) });
const fixedRegs = [{ eax: 0x0019f7a4, ebx: 0x7ffdf000, ecx: 0x6f3c1a90, edx: 0x0019f6b0, esi: 0x00e31f28, edi: 0x00e3ef10 }, { eax: 0xffffffff, ebx: 0x41414141, ecx: 0x00000001, edx: 0x80000000, esi: 0x12345678, edi: 0xdeadbeef }];

const STRS = ['cmd.exe', 'calc.exe', 'notepad', 'whoami', 'net user', 'mspaint', 'regedit', 'calc'];
const NAMES = ['LoadLibraryA', 'GetProcAddress', 'WinExec', 'ExitProcess', 'CreateProcessA', 'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory', 'GetModuleHandleA', 'Sleep', 'WSAStartup', 'WSASocketA', 'connect', 'TerminateProcess'];
const SCE_P0 = { small: 0x40, big: 0x10, str: 'cmd.exe', port: 4444, ip: [192, 168, 45, 5], cmd: 'calc.exe', winexec: 0x76e5c3a0, names: ['WinExec', 'LoadLibraryA', 'GetProcAddress'], exports: ['ExitProcess', 'LoadLibraryA', 'GetProcAddress', 'Sleep', 'WinExec', 'VirtualAlloc', 'CreateProcessA'], targets: ['WinExec', 'GetProcAddress', 'ExitProcess'] };
const sceP = r => { let port; do { port = r.int(1025, 64000); } while ((port >> 8) === 0xff || (port & 255) === 0xff);
  const ex = r.shuffle(NAMES).slice(0, r.int(6, 10));
  return { small: r.int(1, 0x7f), big: r.int(1, 0x7f), str: r.pick(STRS), port, ip: [r.pick([10, 172, 192]), r.int(1, 254), r.int(1, 254), r.int(2, 254)], cmd: r.pick(STRS), winexec: u(0x76e00000 + r.int(0x10, 0xff) * 0x1000 + r.int(0x10, 0xff) * 0x10), names: r.shuffle(NAMES).slice(0, 3), exports: ex, targets: r.shuffle(ex).slice(0, 3) }; };
const BAD = [0x00];
const sceLevels = P => {
  const big = P.big << 8;
  const ph = (P.port >> 8) & 255, pl = P.port & 255, d1 = u(2 | ph << 16 | pl << 24), d2 = u(P.ip[0] | P.ip[1] << 8 | P.ip[2] << 16 | P.ip[3] << 24);
  const expStr = (s, reg) => (M) => { const got = rdStr(M, M.regs[reg]); return got === s ? true : `${reg.toUpperCase()} → „${esc(got)}”, oczekiwano „${esc(s)}”`; };
  const winApi = { [P.winexec]: { name: 'WinExec', n: 2, fn: (M, a) => { const s = rdStr(M, a[0]); M.calls = M.calls || []; M.lastCmd = s; M.lastShow = a[1]; return 0x21; } } };
  const dllTests = P.targets.map(t => {
    const mem = {}, rvas = [];
    let at = 0x2000;
    P.exports.forEach(n => { rvas.push(at); mem[DLL + at] = n; at += n.length + 1 + 3 & ~3; });
    mem[DLL + 0x1000] = { d: rvas };
    return { label: `szukam ${t} (${h(L3.ror13(t))})`, regs: { ebx: DLL, ecx: P.exports.length, edi: DLL + 0x1000, ebp: L3.ror13(t), eax: 0x41414141, edx: 0x42424242, esi: 0x43434343 }, mem, maps: [[DLL, DLL + 0x10000]], want: P.exports.indexOf(t) };
  });
  return [
{ id: 'zero', name: 'Bez null bajtów', type: 'scasm', bad: BAD, tagline: 'xor, mov r8',
  theory: '<p>Shellcode to <b>bajty</b>, a nie tekst asemblera. <code>mov eax, 0</code> działa, ale koduje się jako <code>b8 00 00 00 00</code>: cztery nulle, które utną payload w <code>strcpy</code>. Ta sama wartość da się uzyskać innymi instrukcjami: <code>xor r, r</code> zeruje, a operacje na 8-bitowych częściach rejestrów (<code>bl</code>, <code>ch</code>) wpisują pojedyncze bajty bez nulli.</p><p>Edytor pokazuje bajty każdej instrukcji na żywo, a bad chars są podświetlone.</p>',
  task: `Ustaw <code>EAX = 0</code>, <code>EBX = ${hx(P.small)}</code>, <code>ECX = ${hx(big)}</code> bez ani jednego bajtu <code>\\x00</code>. Rejestry startują z losowymi wartościami.`,
  starter: `mov eax, 0\nmov ebx, ${hx(P.small)}\nmov ecx, ${hx(big)}`,
  tests: fixedRegs.map((r, i) => ({ label: `rejestry startowe #${i + 1}`, regs: r })),
  expect: M => M.regs.eax !== 0 ? `EAX = ${h(M.regs.eax)}` : M.regs.ebx !== P.small ? `EBX = ${h(M.regs.ebx)}, oczekiwano ${h(P.small)}` : M.regs.ecx !== big ? `ECX = ${h(M.regs.ecx)}, oczekiwano ${h(big)}` : true,
  hints: ['<code>xor eax, eax</code> = <code>31 c0</code>.', `EBX: wyzeruj i wpisz bajt do BL: <code>mov bl, ${hx(P.small)}</code>.`, `${hx(big)} to bajt ${hx(P.big)} w drugim bajcie rejestru, czyli w CH.`],
  solution: { code: `xor eax, eax\nxor ebx, ebx\nmov bl, ${hx(P.small)}\nxor ecx, ecx\nmov ch, ${hx(P.big)}`, html: `<pre>31 c0        xor eax, eax\n31 db        xor ebx, ebx\nb3 ${hb(P.small)}        mov bl, ${hx(P.small)}\n31 c9        xor ecx, ecx\nb5 ${hb(P.big)}        mov ch, ${hx(P.big)}</pre><p>Zerowanie przez xor, a potem wpisanie bajtu do 8-bitowej części. Inne opcje: <code>push ${hx(P.small)} / pop ebx</code> (6a ${hb(P.small)} 5b).</p>` } },
{ id: 'str', name: 'String na stosie', type: 'scasm', bad: BAD, tagline: 'push + not',
  theory: `<p>Stringi budujesz na stosie <code>push</code>-ami od końca. Problem pojawia się, gdy długość nie jest wielokrotnością 4: ostatni DWORD zawiera terminator <code>\\0</code>, więc <code>push 0x00657865</code> ma null. Trik: wpisz do rejestru <b>negację bitową</b> wartości (bez nulli) i zrób <code>not</code>, potem <code>push</code>.</p>`,
  task: `Zbuduj na stosie string „${esc(P.str)}” (z terminatorem) i ustaw <code>EBX</code> na jego początek. Zero null bajtów w kodzie.`,
  starter: `; "${P.str}" ma ${P.str.length} znaków\n`,
  tests: [{ label: 'EBX → string', regs: fixedRegs[0] }],
  expect: expStr(P.str, 'ebx'),
  tools: ['push', 'conv'],
  hints: ['Narzędzie „string → push” rozbije tekst na DWORD-y. Pushuj od ostatniego.', 'Gdy ostatni DWORD ma 00: <code>mov eax, ~wartość</code>, <code>not eax</code>, <code>push eax</code>. Konwerter liczy „not”.', 'Jeśli długość dzieli się przez 4, najpierw <code>xor eax, eax / push eax</code> jako terminator.'],
  solution: { code: pushStr(P.str), html: `<pre>${esc(pushStr(P.str))}</pre><p>Ostatni fragment z nullem robisz przez <code>not</code> (albo <code>sub</code>/<code>xor</code> z inną stałą). EBX = ESP wskazuje na pierwszy znak.</p>` } },
{ id: 'sock', name: 'sockaddr_in bez nulli', type: 'scasm', bad: BAD, tagline: 'port + IP',
  theory: `<p><code>sockaddr_in</code> zaczyna się od <code>02 00</code> (AF_INET) i portu w big endian. Ten <code>00</code> trzeba ominąć tym samym trikiem co przy stringach. Prawdziwa struktura ma jeszcze 8 bajtów zer (sin_zero), ale tu sprawdzamy tylko pierwsze 8.</p>`,
  task: `Zbuduj na stosie <code>sockaddr_in</code> dla <code>${P.ip.join('.')}:${P.port}</code> i ustaw <code>ESI</code> na jej początek.`,
  starter: `; family=2, port=${P.port} (BE), ip=${P.ip.join('.')}\n`,
  tests: [{ label: 'ESI → sockaddr_in', regs: fixedRegs[1] }],
  expect: M => { const got = rdB(M, M.regs.esi, 8), want = [2, 0, ph, pl, ...P.ip]; return got.join() === want.join() ? true : `[ESI] = ${got.map(hb).join(' ')}, oczekiwano ${want.map(hb).join(' ')}`; },
  tools: ['conv'],
  hints: [`IP jako DWORD: ${h(d2)}: bez nulli, więc zwykły push.`, `family+port: ${h(d1)} ma 00. Konwerter: not ${h(d1)} = ${h(u(~d1))}.`, 'Kolejność: najpierw push IP (wyżej w pamięci), potem family+port, na końcu mov esi, esp.'],
  solution: { code: `push ${hx(d2)}       ; ${P.ip.join('.')}\nmov eax, ${hx(u(~d1))}\nnot eax             ; ${h(d1)} = 02 00 ${hb(ph)} ${hb(pl)}\npush eax\nmov esi, esp`, html: `<p>IP <code>${h(d2)}</code> idzie wprost. family+port <code>${h(d1)}</code> przez <code>not</code>. W reverse shellu ESI (albo ESP) przekazujesz potem jako <code>name</code> do <code>connect()</code>.</p>` } },
{ id: 'winexec', name: 'Wywołaj WinExec', type: 'scasm', bad: BAD, tagline: 'stdcall z shellcode\'u',
  theory: `<p>Mając adres funkcji (z find_function albo z IAT), wywołujesz ją jak każdy program: argumenty <code>push</code>-ujesz od ostatniego, potem <code>call rejestr</code>. <code>WinExec(LPCSTR lpCmdLine, UINT uCmdShow)</code>: lpCmdLine to wskaźnik na string, uCmdShow = 1 (SW_SHOWNORMAL).</p>`,
  setupInfo: `EDI = adres <code>kernel32!WinExec</code> (<code>${h(P.winexec)}</code>), już znaleziony.`,
  task: `Wywołaj <code>WinExec("${esc(P.cmd)}", 1)</code> bez null bajtów.`,
  starter: '',
  tests: [{ label: `WinExec("${P.cmd}", 1)`, regs: { ...fixedRegs[0], edi: P.winexec }, apis: winApi }],
  expect: M => M.lastCmd === undefined ? 'WinExec nie został wywołany.' : M.lastCmd !== P.cmd ? `WinExec dostał lpCmdLine = „${esc(M.lastCmd)}”.` : (M.lastShow !== 1 && M.lastShow !== 5) ? `uCmdShow = ${hx(M.lastShow)} (oczekiwano 1).` : true,
  hints: ['Najpierw string na stosie (jak w levelu 2), wskaźnik w EBX.', 'Potem <code>push 1</code>? Zakoduj bez nulli: <code>xor ecx, ecx / inc ecx / push ecx</code> albo <code>push 1</code> (6a 01).', 'Na końcu: <code>push ebx</code>, <code>call edi</code>. Argumenty idą od ostatniego.'],
  solution: { code: `${pushStr(P.cmd)}\nxor ecx, ecx\ninc ecx\npush ecx            ; uCmdShow = 1\npush ebx            ; lpCmdLine\ncall edi            ; WinExec`, html: `<p>Kolejność push: od ostatniego argumentu. <code>call edi</code> to <code>ff d7</code>, bez nulli. W prawdziwym shellcodzie po WinExec wołasz jeszcze <code>ExitProcess</code>, żeby proces nie padł.</p>` } },
{ id: 'ror13', name: 'Hash ROR13 w asm', type: 'scasm', bad: BAD, tagline: 'pętla po znakach',
  theory: '<p>W prawdziwym shellcodzie hash liczy się w pętli po nazwie funkcji: <code>ror edx, 13</code> i <code>add edx, znak</code>, aż do bajtu 0. Ten sam algorytm co kalkulator z modułu SC, tylko w asemblerze.</p>',
  setupInfo: 'ESI → nazwa funkcji (ASCII, zakończona 0). Wynik zostaw w EDX.',
  task: 'Policz ROR13 nazwy spod ESI do EDX. Bez null bajtów.',
  starter: 'xor edx, edx\n; pętla...\n',
  tests: P.names.map(n => ({ label: `${n} → ${h(L3.ror13(n))}`, regs: { ...fixedRegs[1], esi: DATA }, mem: { [DATA]: n }, want: L3.ror13(n) })),
  expect: (M, t) => M.regs.edx === t.want ? true : `EDX = ${h(M.regs.edx)}, oczekiwano ${h(t.want)}`,
  tools: ['ror13'],
  hints: ['Szkielet: <code>movzx eax, byte [esi]</code>, <code>test al, al</code>, <code>jz koniec</code>.', 'W pętli: <code>ror edx, 13</code>, <code>add edx, eax</code>, <code>inc esi</code>, <code>jmp</code> na początek.'],
  solution: { code: 'xor edx, edx\nnext:\n  movzx eax, byte [esi]\n  test al, al\n  jz done\n  ror edx, 13\n  add edx, eax\n  inc esi\n  jmp next\ndone:', html: '<pre>xor edx, edx\nnext:\n  movzx eax, byte [esi]   ; 0f b6 06\n  test al, al\n  jz done\n  ror edx, 13             ; c1 ca 0d\n  add edx, eax\n  inc esi\n  jmp next\ndone:</pre><p>Skoki są krótkie (<code>74 xx</code>, <code>eb xx</code>), więc bez nulli. Uwaga: 13 = <code>0x0d</code>. Gdyby \\x0d był bad charem, robisz <code>ror edx, 7</code> + <code>ror edx, 6</code>.</p>' } },
{ id: 'find', name: 'Boss: find_function', type: 'scasm', bad: BAD, tagline: 'eksporty + hash',
  theory: '<p>Serce każdego custom shellcode\'u: przejdź po tablicy <b>AddressOfNames</b> modułu, policz hash każdej nazwy i porównaj z szukanym. Tablica trzyma <b>RVA</b> nazw, więc adres nazwy = baza DLL + RVA. Zwykle iteruje się od końca (<code>dec ecx</code>).</p>',
  setupInfo: 'EBX = baza DLL · ECX = NumberOfNames · EDI = adres tablicy AddressOfNames (DWORD-y z RVA) · EBP = szukany hash.',
  task: 'Zostaw w EAX <b>indeks</b> nazwy, której ROR13 = EBP. Bez null bajtów.',
  starter: 'find:\n  dec ecx\n  mov esi, [edi+ecx*4]   ; RVA nazwy\n  ; ...\n',
  tests: dllTests,
  expect: (M, t) => M.regs.eax === t.want ? true : `EAX = ${h(M.regs.eax)}, oczekiwano indeksu ${t.want}`,
  tools: ['ror13'],
  hints: ['Po <code>mov esi, [edi+ecx*4]</code> dodaj bazę: <code>add esi, ebx</code>.', 'Wklej pętlę z poprzedniego levelu (hash do EDX), a potem <code>cmp edx, ebp</code> / <code>jnz find</code>.', 'Na końcu <code>mov eax, ecx</code>. Pamiętaj o wyzerowaniu EDX przed każdą nazwą.'],
  solution: { code: 'find:\n  dec ecx\n  mov esi, [edi+ecx*4]   ; RVA nazwy\n  add esi, ebx           ; VA nazwy\n  xor edx, edx\nnext:\n  movzx eax, byte [esi]\n  test al, al\n  jz check\n  ror edx, 13\n  add edx, eax\n  inc esi\n  jmp next\ncheck:\n  cmp edx, ebp\n  jnz find\n  mov eax, ecx           ; indeks', html: '<p>To jest rdzeń find_function z kursu. Dalej indeks idzie do <b>AddressOfNameOrdinals</b> (WORD), a ordinal do <b>AddressOfFunctions</b> (RVA funkcji) + baza = adres.</p>' } },
]; };
const ls = sceLevels(SCE_P0);
ls.forEach((l, i) => { l._mod = 'sce'; l.rand = r => { const v = sceLevels(sceP(r))[i]; v._mod = 'sce'; return v; }; });
L3.MODULES.push({ id: 'sce', tag: 'SCE', title: 'Shellcode w emulatorze', games: 'asembler · bajty · testy', desc: 'Piszesz shellcode w asemblerze, widzisz bajty jak w objdump: bez nulli, stringi i sockaddr na stosie, WinExec, ROR13 i find_function.', levels: ls });
})();
