
window.RopGym = (() => {
'use strict';
const $ = id => document.getElementById(id);
const u = v => v >>> 0;
const h = v => '0x' + u(v).toString(16).padStart(8, '0');
const hs = v => '0x' + u(v).toString(16);
const bytesOf = v => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const REGS = ['eax','ebx','ecx','edx','esi','edi','ebp','esp'];

const MOD = 0x10000000;               // preferowana baza libsync.dll
const DEF_BASE = 0x0019fa00;          // ESP przy powrocie z podatnej funkcji
const DATA = 0x1006a000, DATA_SZ = 0x1000;
const IAT_VP = 0x10061234, IAT_VA = 0x10061238, IAT_WPM = 0x1006123c;
const CAVE = 0x1004c4c0;             // code cave w .text libsync (wolne bajty, RX)
const VULN_RET = 0x10009a7c;
const END = 0x43434343;               // padding za łańcuchem = koniec
const CLOB = 0xbaadf00d;

// ---------- gadżety (fikcyjny libsync.dll) ----------
const G = {
  popeax:[0x10013d1c,'pop eax ; ret'], popecx_ebx:[0x1001a6e7,'pop ecx ; pop ebx ; ret'], xoreax:[0x10024f31,'xor eax, eax ; ret'],
  moveaxecx:[0x1002c158,'mov eax, ecx ; ret'], incebx:[0x10031b46,'inc ebx ; ret'], negeax:[0x1001f4a2,'neg eax ; ret'],
  xchgeaxedx:[0x10027e53,'xchg eax, edx ; ret'], popedx:[0x10015a37,'pop edx ; ret'], popecx:[0x10012c6f,'pop ecx ; ret'],
  subeaxecx:[0x1003e214,'sub eax, ecx ; ret'], addeax10:[0x10029b71,'add eax, 0x10 ; ret'], popeaxebp:[0x10014e83,'pop eax ; pop ebp ; ret'],
  xchgeaxebx4:[0x1002f6c5,'xchg eax, ebx ; retn 0x4'], popecxadd4:[0x10037a19,'pop ecx ; add esp, 0x4 ; ret'],
  movebxeaxj:[0x1003b2d6,'mov ebx, eax ; pop esi ; pop edi ; retn 0x8'], decebx:[0x10018f5e,'dec ebx ; ret'],
  deref4:[0x10021c7b,'mov eax, dword [eax+0x4] ; ret'], pushpopesi:[0x1002d849,'push eax ; pop esi ; ret'], popesi:[0x10016b25,'pop esi ; ret'],
  movecxeax:[0x10033e8a,'mov ecx, eax ; ret'], wwwecx:[0x1003c51f,'mov dword [ecx], eax ; ret'], wwwedx4:[0x10026d93,'mov dword [edx+0x4], eax ; ret'],
  incecx:[0x10019a47,'inc ecx ; ret'], deref:[0x1002a3e6,'mov eax, dword [eax] ; ret'], xchgeaxesi:[0x10035f71,'xchg eax, esi ; ret'],
  xchgeaxebx:[0x1001c2d4,'xchg eax, ebx ; ret'], popedi:[0x10017e95,'pop edi ; ret'], popebp:[0x10023a68,'pop ebp ; ret'],
  retnop:[0x10011f43,'ret'], jmpesp:[0x1003d7b2,'jmp esp'], pushad:[0x10028c5d,'pushad ; ret'], popedx_ebx:[0x10032f19,'pop edx ; pop ebx ; ret'],
  // nowe
  noteax:[0x10021f86,'not eax ; ret'], xchgeaxecx:[0x1001b7e4,'xchg eax, ecx ; ret'], addeaxecx:[0x1002e7b3,'add eax, ecx ; ret'],
  xoredx:[0x10018c37,'xor edx, edx ; ret'], incedx:[0x1001d2e9,'inc edx ; ret'], popebx:[0x10015c92,'pop ebx ; ret'],
  popecx8:[0x1002a7c1,'pop ecx ; retn 0x8'], pop3:[0x10019e2c,'pop esi ; pop edi ; pop ebp ; ret'],
  xchgedx_popecx:[0x1002e4c6,'xchg eax, edx ; pop ecx ; ret'], movedxeax_popebx:[0x10034b28,'mov edx, eax ; pop ebx ; ret'],
  popeax_bad:[0x1000d41e,'pop eax ; ret'], popebx_bad:[0x10010a3d,'pop ebx ; ret'],
  movmeaxecx:[0x10025ab1,'mov eax, dword [ecx] ; ret'], xchgeaxedi:[0x1003c9b6,'xchg eax, edi ; ret'],
  addecx4:[0x10017b4c,'add ecx, 0x4 ; ret'], pushesppopeax:[0x10024b6e,'push esp ; pop eax ; ret'], addeax20:[0x1002b8e4,'add eax, 0x20 ; ret'],
  subeax4:[0x10036c17,'sub eax, 0x4 ; ret'], addesp10:[0x1002c9f3,'add esp, 0x10 ; ret'], xchgeaxesp:[0x10031e5a,'xchg eax, esp ; ret'],
  pushespret:[0x10038e19,'push esp ; ret'], subecxedx:[0x1003a6c1,'sub ecx, edx ; ret'], subeaxedx:[0x10027a4d,'sub eax, edx ; ret'],
  addeaxedx:[0x1003f4a8,'add eax, edx ; ret'], deceax:[0x10022d7f,'dec eax ; ret'], xchgeaxebp:[0x1003a8d5,'xchg eax, ebp ; ret'],
};
const GAD = new Map(Object.values(G).map(([a, t]) => [a, t]));
const A = k => G[k][0];

// ---------- levele ----------
const INIT = { eax:0x0019f7a4, ebx:0x7ffdf000, ecx:0x6f3c1a90, edx:0x0019f6b0, esi:0x00e31f28, edi:0x00e3ef10, ebp:0x41414141 };
const regIs = (r, v, label) => ({ label: label || `${r.toUpperCase()} = ${h(v)}`, test: s => s.regs[r] === u(v) });
const memIs = (a, v) => ({ label: `DWORD [${h(a)}] = ${h(v)}`, test: s => s.mem.get(u(a + s.D)) === u(v) });
const B3 = [0x00, 0x0a, 0x0d];
const M = off => ctx => u(MOD + off + ctx.D);    // adres w module (uwzględnia ASLR)
const vpBossGoals = api => [
  { label: `${api} wywołany z ochroną 0x40 (RWX)`, test: s => !!(s.apiCall && s.apiCall.ok && s.apiCall.name === api && s.apiCall.prot === 0x40) },
  { label: 'Shellcode wykonany (stos wykonywalny)', test: s => !!s.shellcodeRan },
];
const wpmGoals = [
  { label: 'WriteProcessMemory skopiował shellcode do code cave', test: s => !!(s.apiCall && s.apiCall.ok && s.apiCall.name === 'WriteProcessMemory' && s.caveSc) },
  { label: 'Shellcode wykonany z code cave', test: s => !!s.shellcodeRan },
];
const WPM_GADGETS = ['pushesppopeax','movecxeax','popedx','subecxedx','popeax','deref','wwwecx','addecx4','moveaxecx','subeaxedx','addeaxedx','negeax','xchgeaxesp'];
const wpmSol = (iat, cave, data) => [
    ['pushesppopeax','EAX = start + 4.'],['movecxeax','ECX = start + 4.'],['popedx',''],[0xffffff94,'−0x6c: szablon = start + 0x70 (wpis 28).'],['subecxedx','ECX = szablon.'],
    ['popeax','WriteProcessMemory z IAT.'],[iat,''],['deref',''],['wwwecx','[szablon+0x00] = WPM.'],
    ['addecx4',''],['addecx4',''],['addecx4',''],['addecx4','ECX = szablon + 0x10 (lpBuffer).'],
    ['popedx','EDX ← −0x0c.'],[0xfffffff4,''],['moveaxecx','EAX = szablon + 0x10.'],['subeaxedx','EAX = szablon + 0x1c = shellcode.'],['wwwecx','[+0x10] = lpBuffer.'],['addecx4','ECX = szablon + 0x14 (nSize).'],
    ['popeax',''],[0xfffffdff,''],['negeax',''],['wwwecx','[+0x14] = nSize 0x201.'],
    ['moveaxecx','EAX = szablon + 0x14.'],['popedx',''],[0xffffffec,'−0x14.'],['addeaxedx','EAX = szablon.'],['xchgeaxesp','ESP = szablon; ret → WriteProcessMemory.'],
    [0x41414141,'Placeholder: WriteProcessMemory.'],[cave,'Powrót = code cave (tam trafi skopiowany shellcode).'],[0xffffffff,'hProcess = −1 (bieżący proces).'],[cave,'lpBaseAddress = code cave.'],[0x43434343,'Placeholder: lpBuffer.'],[0x44444444,'Placeholder: nSize.'],[data,'lpNumberOfBytesWritten = zapisywalny DWORD.']];

const LEVELS = [
// ===== 0 =====
{ id:'tut', grp:'Podstawy', name:'Samouczek', sub:'Level 00 · tutorial',
  intro:`<p>Nadpisałeś bufor na stosie. Podatna funkcja wykona <code>ret</code> i zdejmie <b>pierwszy DWORD Twojego łańcucha</b> do EIP. DEP blokuje wykonanie kodu na stosie, więc układasz adresy małych fragmentów kodu z modułu (<b>gadżetów</b>) zakończonych <code>ret</code>.</p><p>Cel: wpisz do EAX wartość <code>0x41414141</code>.</p>`,
  bad:[], gadgets:['popeax','xoreax','incebx'], goals:[regIs('eax',0x41414141)],
  hints:['Potrzebujesz gadżetu, który pobiera wartość ze stosu do EAX.','<code>pop eax ; ret</code> zdejmie DWORD leżący zaraz za jego adresem.','Łańcuch: adres <code>pop eax ; ret</code>, a pod nim <code>0x41414141</code>.'],
  solution:[['popeax','Pierwszy wpis trafia do EIP przez <code>ret</code> podatnej funkcji. ESP wskazuje teraz na drugi wpis.'],[0x41414141,'<code>pop eax</code> zdejmuje go do EAX, a <code>ret</code> gadżetu bierze kolejny wpis (koniec łańcucha).']],
  summary:'Wzorzec „adres gadżetu + jego argumenty” to podstawa każdego łańcucha. Każdy <code>pop</code> konsumuje jeden DWORD, każdy <code>ret</code> konsumuje kolejny jako adres następnego gadżetu.',
  tutorial:[
    { t:'Po lewej masz misję i gadżety z <code>libsync.dll</code> (moduł bez ASLR, więc adresy są stałe). Na środku budujesz łańcuch, a po prawej obserwujesz CPU i stos jak w WinDbg.', next:true },
    { t:'Kliknij gadżet <code>pop eax ; ret</code> na liście, aby dodać jego adres jako pierwszy wpis łańcucha.', target:'gadgetPane', done:() => chainVals()[0] === A('popeax') },
    { t:'<code>pop eax</code> zdejmie kolejny DWORD ze stosu. Kliknij <b>+ wartość</b> i wpisz <code>0x41414141</code>.', target:'chainPane', done:() => chainVals()[1] === 0x41414141 },
    { t:'Klikaj <b>Step</b> (F10) i obserwuj, jak ESP przesuwa się po łańcuchu, a EAX zmienia wartość. Na stosie <span style="color:var(--warn)">▶</span> to ESP.', target:'stepBtn', done:() => sim && sim.steps >= 3 },
    { t:'Dokończ wykonanie przyciskiem <b>Run</b> (F5). Gdy łańcuch się skończy, sprawdzę cele.', target:'runBtn', done:() => progress.done.includes('tut') },
    { t:'Gotowe! Każdy kolejny level dokłada nowy trik. Podpowiedzi i rozwiązanie z wyjaśnieniem znajdziesz pod misją.', next:'Dalej → Level 01', go:1 },
  ] },
// ===== 1 =====
{ id:'l1', grp:'Podstawy', name:'Rozgrzewka', sub:'Level 01 · kolejność popów',
  intro:`<p>Ustaw trzy rejestry. Nie każdy rejestr ma własny <code>pop r ; ret</code>: czasem gadżet zdejmuje kilka wartości naraz i liczy się kolejność.</p>`,
  bad:[], gadgets:['popeax','popecx_ebx','xoreax','moveaxecx','incebx'],
  goals:[regIs('eax',0x11111111), regIs('ebx',0x22222222), regIs('ecx',0x1006a010)],
  hints:['<code>pop ecx ; pop ebx ; ret</code> konsumuje dwa DWORD-y: najpierw ECX, potem EBX.','<code>mov eax, ecx</code> nadpisze EAX. Nie potrzebujesz go.'],
  solution:[['popecx_ebx','Jeden gadżet ustawia dwa rejestry.'],[0x1006a010,'Pierwszy pop: ECX.'],[0x22222222,'Drugi pop: EBX.'],['popeax','EAX osobno.'],[0x11111111,'Wartość dla EAX.']],
  summary:'Czytaj gadżet od lewej: każdy <code>pop</code> to kolejny DWORD w łańcuchu, w tej samej kolejności.' },
// ===== 2 =====
{ id:'l2', grp:'Bad chars', name:'Null bajty', sub:'Level 02 · neg',
  intro:`<p>Payload idzie przez <code>strcpy</code>, więc <code>\\x00</code> kończy bufor. Potrzebujesz <code>EDX = 0x00000040</code> (PAGE_EXECUTE_READWRITE), ale tej wartości nie da się wpisać wprost.</p>`,
  bad:[0x00], gadgets:['popedx','popeax','negeax','xchgeaxedx','popecx','subeaxecx','addeax10'],
  goals:[regIs('edx',0x40,'EDX = 0x00000040')],
  hints:['Wpisz wartość, z której <em>arytmetyka</em> zrobi 0x40, a sama nie zawiera 0x00.','<code>neg</code>: −0x40 w U2 to <code>0xffffffc0</code>.','<code>xchg eax, edx</code> przeniesie wynik do EDX.'],
  solution:[['popeax','Ładujemy wartość do EAX, bo dla niego mamy <code>neg</code>.'],[0xffffffc0,'−0x40 w U2. Bajty c0 ff ff ff, zero nulli.'],['negeax','EAX = 0x40.'],['xchgeaxedx','EDX = 0x40.']],
  summary:'Alternatywa: <code>pop eax</code> = 0x11111151, <code>pop ecx</code> = 0x11111111, <code>sub eax, ecx</code>. Używaj tego, na co masz gadżety.' },
// ===== 3 =====
{ id:'not', grp:'Bad chars', name:'NOT zamiast NEG', sub:'Level 03 · not',
  intro:`<p>Tym razem nie ma <code>neg</code>. Ustaw <code>ECX = 0x00000080</code> bez null bajtów w payloadzie.</p>`,
  bad:[0x00], gadgets:['popecx','popeax','noteax','xchgeaxecx','incecx'],
  goals:[regIs('ecx',0x80,'ECX = 0x00000080')],
  hints:['<code>not</code> odwraca wszystkie bity. Jaka wartość po odwróceniu daje 0x80?','~0x80 = <code>0xffffff7f</code>.'],
  solution:[['popeax','EAX ← zanegowana bitowo wartość.'],[0xffffff7f,'~0x00000080.'],['noteax','EAX = 0x80.'],['xchgeaxecx','ECX = 0x80.']],
  summary:'NOT to „neg − 1”: ~x = −x − 1. Gdy nie masz <code>neg</code>, <code>not</code> robi to samo przy wartości o 1 mniejszej.' },
// ===== 4 =====
{ id:'add', grp:'Bad chars', name:'Suma dwóch rejestrów', sub:'Level 04 · add',
  intro:`<p>Potrzebujesz <code>EAX = 0x00001000</code> (MEM_COMMIT). Masz tylko dodawanie dwóch rejestrów.</p>`,
  bad:B3, gadgets:['popeax','popecx','addeaxecx','popedx','xoreax'],
  goals:[regIs('eax',0x1000,'EAX = 0x00001000')],
  hints:['Rozbij 0x1000 na dwie liczby bez nulli, które sumują się (modulo 2³²) do 0x1000.','Np. EAX = <code>0x01010101</code>, ECX = 0x1000 − 0x01010101 = <code>0xfeff0eff</code>.'],
  solution:[['popeax','Pierwszy składnik.'],[0x01010101,'Bez nulli.'],['popecx','Drugi składnik.'],[0xfeff0eff,'0x1000 − 0x01010101 (mod 2³²).'],['addeaxecx','EAX = 0x00001000 (przeniesienie „wypada” poza 32 bity).']],
  summary:'Dodawanie z przepełnieniem to uniwersalny koder. Ten sam pomysł działa z <code>sub</code>, jeśli masz tylko odejmowanie.' },
// ===== 5 =====
{ id:'xor', grp:'Bad chars', name:'Zero i jedynka', sub:'Level 05 · xor / inc',
  intro:`<p>Ustaw <code>EDX = 1</code> i <code>EBX = 0</code>. Obie wartości to praktycznie same nulle.</p>`,
  bad:B3, gadgets:['xoredx','incedx','xoreax','xchgeaxebx','popebx','popedx'],
  goals:[regIs('edx',1), regIs('ebx',0)],
  hints:['<code>xor r, r</code> zeruje rejestr bez żadnej stałej w payloadzie.','Po wyzerowaniu EDX zrób <code>inc edx</code>. Dla EBX wyzeruj EAX i zamień.'],
  solution:[['xoredx','EDX = 0.'],['incedx','EDX = 1.'],['xoreax','EAX = 0.'],['xchgeaxebx','EBX = 0.']],
  summary:'Małe stałe (0, 1, 2…) najtaniej robi się przez xor + inc. Przydaje się np. dla dwSize = 1 w VirtualAlloc.' },
// ===== 6 =====
{ id:'l3', grp:'Junk', name:'Śmieci na stosie', sub:'Level 06 · junk i retn',
  intro:`<p>Gadżety z efektami ubocznymi. Ustaw <code>EBX = 0x201</code> (dwSize) i <code>ECX = 0x1006a020</code>. Każdy dodatkowy <code>pop</code>, <code>add esp</code> czy <code>retn N</code> wymaga junku w odpowiednim miejscu.</p>`,
  bad:B3, gadgets:['popeaxebp','negeax','xchgeaxebx4','popecxadd4','movebxeaxj','decebx'],
  goals:[regIs('ebx',0x201), regIs('ecx',0x1006a020)],
  hints:['0x201 zawiera null. Użyj <code>neg</code>: −0x201 = <code>0xfffffdff</code>.','<code>pop eax ; pop ebp</code> zdejmuje dwie wartości. Druga to junk.','<code>retn 0x4</code> najpierw zdejmuje adres następnego gadżetu, a <em>potem</em> przesuwa ESP o 4. Junk idzie <b>za</b> następnym adresem.','<code>pop ecx ; add esp, 0x4</code>: wartość ECX, potem 4 bajty junku.'],
  solution:[['popeaxebp','Ładuje EAX i (niechcący) EBP.'],[0xfffffdff,'EAX = −0x201.'],[0x41414141,'Junk dla <code>pop ebp</code>.'],['negeax','EAX = 0x201.'],['xchgeaxebx4','EBX = 0x201. Kończy się <code>retn 0x4</code>.'],['popecxadd4','Ten adres zdejmuje <code>retn 0x4</code>…'],[0x41414141,'…a ten junk przeskakuje „+4”.'],[0x1006a020,'<code>pop ecx</code>.'],[0x41414141,'Junk dla <code>add esp, 0x4</code>.']],
  summary:'Najczęstszy błąd: junk od <code>retn N</code> wstawiony bezpośrednio po gadżecie z retn. <code>ret</code> zdejmuje EIP <i>przed</i> dodaniem N.' },
// ===== 7 =====
{ id:'retn8', grp:'Junk', name:'retn 0x8 i trzy popy', sub:'Level 07 · liczenie DWORD-ów',
  intro:`<p>Ustaw cztery rejestry dwoma gadżetami. Jeden kończy się <code>retn 0x8</code>, drugi zdejmuje trzy wartości.</p>`,
  bad:B3, gadgets:['popecx8','pop3','popesi','incecx'],
  goals:[regIs('ecx',0x1006a030), regIs('esi',0x11111111), regIs('edi',0x22222222), regIs('ebp',0x33333333)],
  hints:['<code>retn 0x8</code> = 2 DWORD-y junku <b>za</b> adresem następnego gadżetu.','Kolejność: adres <code>pop ecx ; retn 0x8</code>, ECX, adres <code>pop esi ; pop edi ; pop ebp</code>, junk, junk, ESI, EDI, EBP.'],
  solution:[['popecx8','Najpierw ECX.'],[0x1006a030,'ECX.'],['pop3','Zdejmowany przez <code>retn 0x8</code>…'],[0x41414141,'…junk 1/2…'],[0x41414141,'…junk 2/2 (ESP += 8).'],[0x11111111,'ESI.'],[0x22222222,'EDI.'],[0x33333333,'EBP.']],
  summary:'Licz DWORD-y: <code>retn N</code> → N/4 junków za następnym adresem; każdy pop → jeden DWORD bezpośrednio za adresem gadżetu.' },
// ===== 8 =====
{ id:'clobber', grp:'Junk', name:'Kolejność ma znaczenie', sub:'Level 08 · efekty uboczne',
  intro:`<p>Ustaw <code>EBX = 0x201</code>, <code>EDX = 0x40</code> i <code>ECX = 0x1006a010</code>. Gadżety psują inne rejestry, więc kolejność kroków decyduje o wyniku.</p>`,
  bad:B3, gadgets:['popeax','negeax','xchgeaxebx','xchgedx_popecx','movedxeax_popebx'],
  goals:[regIs('ebx',0x201), regIs('edx',0x40), regIs('ecx',0x1006a010)],
  hints:['Nie ma <code>pop ecx ; ret</code>. ECX ustawisz tylko przez <code>xchg eax, edx ; pop ecx</code>.','<code>mov edx, eax ; pop ebx</code> nadpisze EBX, więc albo go unikaj, albo ustaw EBX po nim.','Najpierw EBX (przez EAX), potem EDX i ECX jednym gadżetem.'],
  solution:[['popeax','EBX ← 0x201 przez EAX.'],[0xfffffdff,'−0x201.'],['negeax','EAX = 0x201.'],['xchgeaxebx','EBX = 0x201.'],['popeax','EDX ← 0x40.'],[0xffffffc0,'−0x40.'],['negeax','EAX = 0x40.'],['xchgedx_popecx','EDX = 0x40, a przy okazji pop ecx…'],[0x1006a010,'…ECX = 0x1006a010.']],
  summary:'Przed łańcuchem rozpisz, który gadżet psuje który rejestr. Rejestry z „brudnymi” gadżetami ustawiaj wcześniej albo wykorzystaj ich efekt uboczny (jak tu <code>pop ecx</code>).' },
// ===== 9 =====
{ id:'badaddr', grp:'Bad chars', name:'Zły adres gadżetu', sub:'Level 09 · bad chars w adresach',
  intro:`<p>Bad chars dotyczą <b>całego</b> payloadu, także adresów gadżetów. Ustaw <code>EAX = 0x41424344</code> i <code>EBX = 0x1006a040</code>. Dwa „oczywiste” gadżety mają w adresie zły bajt.</p>`,
  bad:B3, gadgets:['popeax_bad','popebx_bad','popeaxebp','popedx_ebx','xoreax'],
  goals:[regIs('eax',0x41424344), regIs('ebx',0x1006a040)],
  hints:['Spójrz na bajty adresów: <code>0x1000d41e</code> zawiera 00, a <code>0x10010a3d</code> zawiera 0a.','Użyj gadżetów z dodatkowymi popami i dołóż junk.'],
  solution:[['popeaxebp','Alternatywa dla <code>pop eax</code> o złym adresie.'],[0x41424344,'EAX.'],[0x41414141,'Junk dla EBP.'],['popedx_ebx','Alternatywa dla <code>pop ebx</code>.'],[0x41414141,'Junk dla EDX.'],[0x1006a040,'EBX.']],
  summary:'Na egzaminie filtruj output rp++ pod kątem bad chars w adresach (np. <code>grep -v</code> po bajtach) zanim zaczniesz budować łańcuch.' },
// ===== 10 =====
{ id:'badff', grp:'Bad chars', name:'Rozszerzone bad chars', sub:'Level 10 · bez \\xff',
  intro:`<p>Filtr aplikacji wycina też <code>\\xff</code>, więc trik z <code>neg</code> (0xffffffc0) odpada. Ustaw <code>EDX = 0x40</code> i <code>EBX = 0x201</code>.</p>`,
  bad:[0x00,0x0a,0x0d,0xff], gadgets:['popeax','popecx','subeaxecx','negeax','xchgeaxedx','xchgeaxebx'],
  goals:[regIs('edx',0x40), regIs('ebx',0x201)],
  hints:['Odejmowanie dwóch „bezpiecznych” liczb: 0x11111151 − 0x11111111 = 0x40.','Dla 0x201: 0x11111312 − 0x11111111.'],
  solution:[['popeax','Odjemna.'],[0x11111151,'0x40 + 0x11111111.'],['popecx','Odjemnik.'],[0x11111111,'Bez złych bajtów.'],['subeaxecx','EAX = 0x40.'],['xchgeaxedx','EDX = 0x40.'],['popeax','Odjemna dla 0x201.'],[0x11111312,'0x201 + 0x11111111.'],['popecx','Odjemnik.'],[0x11111111,''],['subeaxecx','EAX = 0x201.'],['xchgeaxebx','EBX = 0x201.']],
  summary:'Przy szerokiej liście bad chars dobierz stałą offsetu (tu 0x11111111) tak, by obie liczby były czyste. W Pythonie: <code>hex((val + off) & 0xffffffff)</code>.' },
// ===== 11 =====
{ id:'l4', grp:'Pamięć', name:'IAT i ASLR', sub:'Level 11 · dereferencja',
  intro:()=>`<p><code>kernel32.dll</code> ma ASLR, więc adres <code>VirtualProtect</code> zmienia się przy każdym Run. <code>libsync.dll</code> importuje tę funkcję, a jego IAT ma stały adres: <code>IAT[VirtualProtect] @ ${h(IAT_VP)}</code>.</p><p>Cel: <code>ESI = &amp;VirtualProtect</code>.</p>`,
  bad:B3, gadgets:['popeax','popesi','deref4','pushpopesi','movecxeax','xoreax'],
  goals:[{ label:'ESI = adres VirtualProtect (z IAT)', test:s => s.regs.esi === s.vp }],
  hints:['Hardkodowany adres nie zadziała: ASLR losuje go przy każdym Run.','Gadżet czyta <code>[eax+0x4]</code>, więc wpisz do EAX adres IAT <b>minus 4</b>.','<code>push eax ; pop esi</code> = <code>mov esi, eax</code>.'],
  solution:[['popeax','Ładujemy wskaźnik.'],[IAT_VP-4,'IAT − 4, bo gadżet czyta [eax+0x4].'],['deref4','EAX = aktualny adres VirtualProtect.'],['pushpopesi','ESI = EAX.']],
  summary:'Adresy WinAPI bierz z IAT modułu bez ASLR (<code>!dh libsync -f</code>, potem <code>dps libsync+&lt;IAT RVA&gt;</code>).' },
// ===== 12 =====
{ id:'derefecx', grp:'Pamięć', name:'Dereferencja przez ECX', sub:'Level 12 · VirtualAlloc z IAT',
  intro:()=>`<p>Tym razem potrzebujesz <code>VirtualAlloc</code>: <code>IAT[VirtualAlloc] @ ${h(IAT_VA)}</code>. Cel: <code>EDI = &amp;VirtualAlloc</code>.</p>`,
  bad:B3, gadgets:['popecx','movmeaxecx','xchgeaxedi','popedi','deref4'],
  goals:[{ label:'EDI = adres VirtualAlloc (z IAT)', test:s => s.regs.edi === s.va }],
  hints:['<code>mov eax, dword [ecx]</code> czyta spod ECX.','Pamiętaj, że <code>deref4</code> czyta [eax+4]. Tu wygodniej użyć ECX.'],
  solution:[['popecx','Wskaźnik do ECX.'],[IAT_VA,'IAT[VirtualAlloc].'],['movmeaxecx','EAX = adres VirtualAlloc.'],['xchgeaxedi','EDI = EAX.']],
  summary:'Na egzaminie dereferencja bywa przez różne rejestry. Szukaj w rp++ wzorców <code>mov e?x, dword [e?x]</code>.' },
// ===== 13 =====
{ id:'l5', grp:'Pamięć', name:'Write-what-where', sub:'Level 13 · zapis do pamięci',
  intro:`<p>Technika „skeleton”: szablon wywołania leży w pamięci, a placeholdery łata się łańcuchem. Wpisz <code>0x00000040</code> pod <code>0x1006a020</code>.</p>`,
  bad:B3, gadgets:['popecx','popeax','negeax','wwwecx','incecx','popedx','wwwedx4'],
  goals:[memIs(0x1006a020,0x40)],
  hints:['<code>mov dword [ecx], eax</code>: ECX = adres, EAX = wartość.','0x40 zakoduj przez <code>neg</code>.'],
  solution:[['popecx','Adres docelowy.'],[0x1006a020,'Bajty 20 a0 06 10.'],['popeax','Wartość…'],[0xffffffc0,'…jako −0x40.'],['negeax','EAX = 0x40.'],['wwwecx','[ECX] = EAX.']],
  summary:'Alternatywa: <code>pop edx</code> = 0x1006a01c i <code>mov dword [edx+0x4], eax</code>.' },
// ===== 14 =====
{ id:'skel2', grp:'Pamięć', name:'Dwa pola szablonu', sub:'Level 14 · seria zapisów',
  intro:`<p>Załataj dwa sąsiednie pola szablonu: <code>dwSize = 0x201</code> pod <code>0x1006a018</code> i <code>flNewProtect = 0x40</code> pod <code>0x1006a01c</code>.</p>`,
  bad:B3, gadgets:['popecx','popeax','negeax','wwwecx','addecx4','incecx'],
  goals:[memIs(0x1006a018,0x201), memIs(0x1006a01c,0x40)],
  hints:['Ustaw ECX raz i przesuwaj go o 4 między zapisami.','<code>add ecx, 0x4</code> albo 4× <code>inc ecx</code>.'],
  solution:[['popecx','Pierwsze pole.'],[0x1006a018,''],['popeax',''],[0xfffffdff,'−0x201.'],['negeax',''],['wwwecx','dwSize zapisany.'],['addecx4','ECX → następne pole.'],['popeax',''],[0xffffffc0,'−0x40.'],['negeax',''],['wwwecx','flNewProtect zapisany.']],
  summary:'Typowa sekwencja skeletona: <i>ustaw wartość → zapisz → przesuń wskaźnik</i>, powtórzona dla każdego pola.' },
// ===== 15 =====
{ id:'esp', grp:'Stos', name:'Gdzie jest ESP?', sub:'Level 15 · adres względny',
  intro:`<p>Adres stosu jest losowy przy każdym Run, więc nie da się go wpisać na sztywno. Shellcode leży <b>0x40 bajtów za początkiem łańcucha</b>. Cel: <code>EAX = adres shellcode'u</code>.</p>`,
  bad:B3, randStack:true, gadgets:['pushesppopeax','addeax20','subeax4','popeax','deceax'],
  goals:[{ label:'EAX = początek łańcucha + 0x40', test:s => s.regs.eax === u(s.base + 0x40) }],
  hints:['<code>push esp ; pop eax</code> kopiuje ESP do EAX. Jaka jest wartość ESP, gdy gadżet się wykonuje?','Jeśli to pierwszy gadżet, ESP = początek łańcucha + 4 (pierwszy wpis już zdjęty przez ret).','+0x20 +0x20 −0x4 = +0x3c.'],
  solution:[['pushesppopeax','EAX = ESP = start + 4.'],['addeax20','start + 0x24.'],['addeax20','start + 0x44.'],['subeax4','start + 0x40.']],
  summary:'Na egzaminie adres stosu wyliczasz zawsze względem ESP zapisanego w rejestrze. W WinDbg sprawdź offset: <code>? &lt;cel&gt; - &lt;zapisany ESP&gt;</code>.' },
// ===== 16 =====
{ id:'espfar', grp:'Stos', name:'Daleki offset', sub:'Level 16 · neg na offsecie',
  intro:`<p>Shellcode leży za długim paddingiem: <b>start łańcucha + 0x214</b>. Offset 0x210 zawiera nulle, a <code>add eax, imm</code> brak. Stos jest losowy.</p>`,
  bad:B3, randStack:true, gadgets:['pushesppopeax','popecx','subeaxecx','addeaxecx','negeax'],
  goals:[{ label:'EAX = początek łańcucha + 0x214', test:s => s.regs.eax === u(s.base + 0x214) }],
  hints:['Odejmij liczbę ujemną: eax − (−0x210) = eax + 0x210.','−0x210 = <code>0xfffffdf0</code>.'],
  solution:[['pushesppopeax','EAX = start + 4.'],['popecx','ECX ← −0x210.'],[0xfffffdf0,'Bez nulli.'],['subeaxecx','EAX = start + 4 + 0x210 = start + 0x214.']],
  summary:'<code>sub reg, −offset</code> to standardowy sposób na duże dodatnie offsety bez null bajtów.' },
// ===== 17 =====
{ id:'skip', grp:'Stos', name:'Przeskocz śmieci', sub:'Level 17 · add esp',
  intro:`<p>Po przepełnieniu aplikacja nadpisuje 16 bajtów za pierwszym wpisem łańcucha wartością <code>0xbaadf00d</code>. Pierwszym gadżetem musisz przeskoczyć ten fragment. Cel: <code>EAX = 0x41414141</code>.</p>`,
  bad:B3, clobber:[1,2,3,4], gadgets:['addesp10','popeax','retnop','popeaxebp'],
  goals:[regIs('eax',0x41414141)],
  hints:['<code>add esp, 0x10</code> przeskakuje 4 DWORD-y.','Wpisy 1–4 zostaną nadpisane, więc wstaw tam cokolwiek (junk).'],
  solution:[['addesp10','ESP += 0x10, czyli przeskakuje nadpisane wpisy.'],[0x41414141,'Nadpisane.'],[0x41414141,'Nadpisane.'],[0x41414141,'Nadpisane.'],[0x41414141,'Nadpisane.'],['popeax','Tu ląduje ret po skoku.'],[0x41414141,'EAX.']],
  summary:'Gdy aplikacja psuje część bufora, użyj <code>add esp, N</code> (albo <code>pop</code>-ów) jako „trampoliny” nad uszkodzonym fragmentem.' },
// ===== 18 =====
{ id:'pivot', grp:'Stos', name:'Stack pivot', sub:'Level 18 · xchg eax, esp',
  intro:`<p>Na stosie masz miejsce tylko na krótki łańcuch. Drugi etap (stage 2) aplikacja skopiowała do <code>.data</code> pod <code>0x1006a110</code>. Przenieś tam ESP: stage 2 sam ustawi <code>EBX = 0x13371337</code>.</p>`,
  bad:B3, stage2:true, gadgets:['popeax','xchgeaxesp','popebx','xchgeaxebx'],
  goals:[regIs('ebx',0x13371337), { label:'ESP w .data (pivot wykonany)', test:s => s.regs.esp >= u(DATA + s.D) && s.regs.esp < u(DATA + DATA_SZ + s.D) }],
  hints:['<code>xchg eax, esp</code> ustawia ESP = EAX. Kolejny <code>ret</code> zdejmie już ze stage 2.','EAX = 0x1006a110 (uwaga: 0x1006a100 ma null bajt).'],
  solution:[['popeax','Adres stage 2.'],[0x1006a110,'Tu leży drugi łańcuch.'],['xchgeaxesp','ESP = 0x1006a110; ret zdejmuje pierwszy gadżet stage 2.']],
  summary:'Pivot ratuje sytuację przy małym buforze. Wersje: <code>xchg eax, esp</code>, <code>mov esp, ebp ; pop ebp</code>, <code>add esp, N</code>.' },
// ===== 19 =====
{ id:'l6', grp:'Boss', name:'Boss: VirtualProtect', sub:'Level 19 · PUSHAD',
  intro:()=>`<p>Pełny DEP bypass. Za łańcuchem leży shellcode (NOP sled). Ustaw rejestry tak, by <code>pushad ; ret</code> zbudował wywołanie:</p><p><code>VirtualProtect(lpAddress=ESP, dwSize=0x201, flNewProtect=0x40, lpflOldProtect=&amp;RW)</code>, z powrotem do <code>jmp esp</code>.</p><p>IAT: <code>${h(IAT_VP)}</code> · zapisywalna .data: <code>0x1006a000–0x1006afff</code>.</p>`,
  bad:B3, shellcode:true,
  gadgets:['popeax','negeax','deref','xchgeaxesi','xchgeaxebx','xchgeaxedx','popecx','popedi','popebp','retnop','jmpesp','pushad','popedx_ebx','xoreax'],
  goals:vpBossGoals('VirtualProtect'),
  hints:['Po <code>pushad</code> stos (od ESP): EDI, ESI, EBP, ESP_oryg, EBX, EDX, ECX, EAX. Potem <code>ret</code> skacze pod EDI.','EDI = ROP NOP (sam <code>ret</code>), ESI = VirtualProtect, EBP = <code>jmp esp</code>, EBX = dwSize, EDX = flNewProtect, ECX = lpflOldProtect.','EAX ustaw na końcu (xchg go nadpisują): 0x90909090.','Kolejność: ESI, EBX, EDX, ECX, EDI, EBP, EAX, pushad.'],
  solution:[['popeax','ESI ← VirtualProtect: wskaźnik IAT.'],[IAT_VP,'IAT[VirtualProtect].'],['deref','EAX = adres VirtualProtect.'],['xchgeaxesi','ESI = VirtualProtect.'],['popeax','EBX ← dwSize.'],[0xfffffdff,'−0x201.'],['negeax',''],['xchgeaxebx','EBX = 0x201.'],['popeax','EDX ← flNewProtect.'],[0xffffffc0,'−0x40.'],['negeax',''],['xchgeaxedx','EDX = 0x40.'],['popecx','ECX ← lpflOldProtect.'],[0x1006a010,'Zapisywalny adres.'],['popedi','EDI ← ROP NOP.'],['retnop','Zdejmie ESI i skoczy do VirtualProtect.'],['popebp','EBP ← adres powrotu.'],['jmpesp','Po powrocie ESP wskazuje na slot EAX.'],['popeax','EAX ← NOP-y (ostatni).'],[0x90909090,'Wykona się jako kod.'],['pushad','Buduje ramkę wywołania i robi ret → EDI.']],
  summary:'PUSHAD ustawia [EDI][ESI][EBP][ESP][EBX][EDX][ECX][EAX]. ret → ROP NOP → VirtualProtect, który jako powrót widzi EBP (jmp esp), a jako argumenty ESP_oryg, EBX, EDX, ECX.' },
// ===== 20 =====
{ id:'valloc', grp:'Boss', name:'Boss: VirtualAlloc', sub:'Level 20 · PUSHAD + VirtualAlloc',
  intro:()=>`<p>Inna funkcja, inne argumenty. Zbuduj przez PUSHAD wywołanie:</p><p><code>VirtualAlloc(lpAddress=ESP, dwSize=0x1, flAllocationType=0x1000, flProtect=0x40)</code>, z powrotem do <code>push esp ; ret</code>.</p><p>IAT[VirtualAlloc]: <code>${h(IAT_VA)}</code>. Nie ma <code>jmp esp</code>.</p>`,
  bad:B3, shellcode:true,
  gadgets:['popeax','negeax','noteax','deref','xchgeaxesi','xchgeaxebx','xchgeaxedx','xchgeaxecx','popedi','popebp','retnop','pushespret','pushad','xoreax','popecx'],
  goals:vpBossGoals('VirtualAlloc'),
  hints:['Układ PUSHAD jest ten sam, zmienia się mapowanie: EBX = dwSize, EDX = flAllocationType, ECX = flProtect.','dwSize = 1: −1 = <code>0xffffffff</code>, potem neg. Ale −0x1000 = 0xfffff000 ma null, więc dla MEM_COMMIT użyj <code>not</code>: ~0x1000 = <code>0xffffefff</code>.','<code>push esp ; ret</code> działa jak <code>jmp esp</code>.','ECX ustaw przez xchg z EAX (0x40 ma nulle), a nie przez <code>pop ecx</code>.'],
  solution:[['popeax','ESI ← VirtualAlloc.'],[IAT_VA,'IAT[VirtualAlloc].'],['deref',''],['xchgeaxesi','ESI = VirtualAlloc.'],['popeax','EBX ← dwSize = 1.'],[0xffffffff,'−1.'],['negeax',''],['xchgeaxebx','EBX = 1.'],['popeax','EDX ← MEM_COMMIT.'],[0xffffefff,'~0x1000 (neg dałby 0xfffff000 z nullem).'],['noteax',''],['xchgeaxedx','EDX = 0x1000.'],['popeax','ECX ← PAGE_EXECUTE_READWRITE.'],[0xffffffc0,'−0x40.'],['negeax',''],['xchgeaxecx','ECX = 0x40.'],['popedi','EDI ← ROP NOP.'],['retnop',''],['popebp','EBP ← powrót.'],['pushespret','push esp ; ret = skok na stos.'],['popeax','EAX ← NOP-y.'],[0x90909090,''],['pushad','Start.']],
  summary:'VirtualAlloc z MEM_COMMIT na już zaalokowanej stronie zmienia jej ochronę, więc dwSize = 1 wystarczy, bo i tak działa na całej stronie.' },
// ===== 21 =====
{ id:'aslr1', grp:'ASLR', name:'Wyciek bazy modułu', sub:'Level 21 · ASLR libsync',
  modAslr:true,
  intro:ctx=>`<p>Tym razem <b>libsync.dll ma ASLR</b>. Bug w logowaniu ujawnił adres powrotu: <code>libsync!ProcessPacket+0x7f = ${h(VULN_RET + ctx.D)}</code> (RVA tej instrukcji to <code>0x9a7c</code>).</p><p>Policz bazę modułu i wpisz ją poniżej. Kliknięcie gadżetu doda wtedy <code>baza + RVA</code>. Cel: <code>ESI = &amp;VirtualProtect</code> (IAT: <code>libsync+0x61234</code>) i <code>EDX = 0x40</code>.</p>`,
  bad:B3, gadgets:['popeax','deref','xchgeaxesi','negeax','xchgeaxedx'],
  goals:[{ label:'ESI = adres VirtualProtect', test:s => s.regs.esi === s.vp }, regIs('edx',0x40)],
  hints:['Baza = wyciek − 0x9a7c.','IAT też się przesuwa: baza + 0x61234.'],
  solution:[['popeax','Wskaźnik IAT…'],[M(0x61234),'…= baza + 0x61234.'],['deref',''],['xchgeaxesi','ESI = VirtualProtect.'],['popeax',''],[0xffffffc0,''],['negeax',''],['xchgeaxedx','EDX = 0x40.']],
  summary:'W exploicie w Pythonie: <code>base = leak - 0x9a7c</code>, a potem każdy gadżet to <code>pack("&lt;L", base + RVA)</code>. Wyciek i ROP to zwykle dwa osobne etapy.' },
// ===== 22 =====
{ id:'aslr2', grp:'Boss', name:'Boss: ASLR + DEP', sub:'Level 22 · pełny exploit',
  modAslr:true, shellcode:true,
  intro:ctx=>`<p>Pełny exploit: libsync z ASLR + DEP. Wyciek: <code>libsync!ProcessPacket+0x7f = ${h(VULN_RET + ctx.D)}</code> (RVA 0x9a7c). Zbuduj VirtualProtect przez PUSHAD jak w Level 19, ale wszystkie adresy modułu liczysz od bazy.</p><p>IAT[VirtualProtect]: <code>libsync+0x61234</code> · RW .data: <code>libsync+0x6a000</code>.</p>`,
  bad:B3,
  gadgets:['popeax','negeax','deref','xchgeaxesi','xchgeaxebx','xchgeaxedx','popecx','popedi','popebp','retnop','jmpesp','pushad'],
  goals:vpBossGoals('VirtualProtect'),
  hints:['Ten sam łańcuch co w Level 19.','Wszystko, co jest w module (gadżety, IAT, .data dla lpflOldProtect), to baza + RVA.'],
  solution:[['popeax',''],[M(0x61234),'IAT = baza + 0x61234.'],['deref',''],['xchgeaxesi','ESI = VirtualProtect.'],['popeax',''],[0xfffffdff,''],['negeax',''],['xchgeaxebx','EBX = 0x201.'],['popeax',''],[0xffffffc0,''],['negeax',''],['xchgeaxedx','EDX = 0x40.'],['popecx',''],[M(0x6a010),'.data = baza + 0x6a010.'],['popedi',''],['retnop','ROP NOP.'],['popebp',''],['jmpesp','Powrót.'],['popeax',''],[0x90909090,''],['pushad','']],
  summary:'Na egzaminie pisz łańcuch od razu jako <code>base + RVA</code>, nawet jeśli moduł nie ma ASLR. Zmiana jednej linijki z bazą przerabia exploit na wersję z wyciekiem.' },
// ===== 23 =====
{ id:'skelboss', grp:'Boss', name:'Boss: Skeleton bez PUSHAD', sub:'Level 23 · metoda z kursu',
  shellcode:true,
  intro:()=>`<p>Brak <code>pushad</code>. Metoda skeleton: na końcu łańcucha umieść 6 placeholderów (szablon wywołania), potem łańcuchem:</p><p>1) policz adres szablonu względem ESP, 2) wpisz kolejno: VirtualProtect (z <code>${h(IAT_VP)}</code>), adres powrotu = shellcode, lpAddress = shellcode, dwSize 0x201, flNewProtect 0x40, lpflOldProtect = <code>0x1006a010</code>, 3) przestaw ESP na szablon.</p><p>Shellcode zaczyna się <b>zaraz za szablonem</b>.</p>`,
  bad:B3,
  gadgets:['pushesppopeax','movecxeax','popedx','subecxedx','popeax','deref','wwwecx','addecx4','moveaxecx','subeaxedx','addeaxedx','negeax','xchgeaxesp'],
  goals:vpBossGoals('VirtualProtect'),
  hints:['Zacznij od <code>push esp ; pop eax</code> i <code>mov ecx, eax</code>. ECX będzie wskaźnikiem do zapisu.','Offset do szablonu zależy od długości łańcucha. Policz go na końcu: szablon = start + 4 × (indeks pierwszego placeholdera).','EDX = −0x14 przyda się dwa razy: <code>sub eax, edx</code> (shellcode = ECX + 0x14) i <code>add eax, edx</code> (powrót z ECX na początek szablonu).','Na końcu: <code>mov eax, ecx</code>, <code>add eax, edx</code>, <code>xchg eax, esp</code>. ret zdejmie VirtualProtect z szablonu.'],
  solution:[
    ['pushesppopeax','EAX = start + 4.'],['movecxeax','ECX = start + 4.'],['popedx','EDX ← −(offset szablonu − 4).'],[0xffffff7c,'−0x84: szablon = start + 0x88 (wpis 34).'],['subecxedx','ECX = szablon.'],
    ['popeax','VirtualProtect z IAT.'],[IAT_VP,''],['deref',''],['wwwecx','[szablon+0x00] = VirtualProtect.'],['addecx4',''],
    ['popedx','EDX ← −0x14.'],[0xffffffec,''],['moveaxecx','EAX = szablon + 4.'],['subeaxedx','EAX = szablon + 0x18 = shellcode.'],['wwwecx','[+0x04] = powrót do shellcode\'u.'],['addecx4',''],['wwwecx','[+0x08] = lpAddress.'],['addecx4',''],
    ['popeax',''],[0xfffffdff,''],['negeax',''],['wwwecx','[+0x0c] = 0x201.'],['addecx4',''],
    ['popeax',''],[0xffffffc0,''],['negeax',''],['wwwecx','[+0x10] = 0x40.'],['addecx4',''],
    ['popeax',''],[0x1006a010,''],['wwwecx','[+0x14] = lpflOldProtect.'],
    ['moveaxecx','EAX = szablon + 0x14.'],['addeaxedx','EAX = szablon.'],['xchgeaxesp','ESP = szablon; ret → VirtualProtect.'],
    [0x41414141,'Placeholder: VirtualProtect.'],[0x42424242,'Placeholder: powrót.'],[0x43434343,'Placeholder: lpAddress.'],[0x44444444,'Placeholder: dwSize.'],[0x45454545,'Placeholder: flNewProtect.'],[0x46464646,'Placeholder: lpflOldProtect.']],
  summary:'To dokładnie metoda z modułu o DEP w EXP-301: szablon + seria write-what-where + pivot. Klucz to policzyć offset szablonu po zbudowaniu reszty łańcucha (długość łańcucha × 4).' },
// ===== 24 =====
{ id:'wpm', grp:'Boss', name:'WriteProcessMemory', sub:'Level 24 · trzecia technika DEP',
  shellcode:true,
  intro:()=>`<p>Trzecia technika z kursu: zamiast zmieniać ochronę stosu, <b>kopiujesz shellcode do sekcji kodu</b>, która już jest wykonywalna. Robi to <code>WriteProcessMemory</code>: na czas zapisu sam zdejmuje ochronę z docelowej strony.</p><p>Szablon (7 DWORD-ów): <code>[WPM][powrót = cave][hProcess = −1][lpBaseAddress = cave][lpBuffer][nSize][lpNumberOfBytesWritten]</code>.</p><p>Code cave w .text: <code>${h(CAVE)}</code> · IAT[WriteProcessMemory]: <code>${h(IAT_WPM)}</code> · zapisywalny DWORD: <code>0x1006a010</code>. Pola bez bad chars (cave, −1, .data) wpisz w szablon od razu. Łańcuchem łatasz tylko: adres WPM, lpBuffer i nSize. Shellcode leży <b>zaraz za szablonem</b>.</p>`,
  bad:B3,
  gadgets:WPM_GADGETS,
  goals:wpmGoals,
  hints:['Szablon to ostatnie 7 wpisów łańcucha. Stałe pola: cave (2×), 0xffffffff, 0x1006a010.','Start jak w Level 23: <code>push esp ; pop eax</code>, <code>mov ecx, eax</code>, potem <code>sub ecx, edx</code> z EDX = −(offset szablonu − 4).','lpBuffer = szablon + 0x1c (za 7 DWORD-ami). Z ECX = szablon + 0x10 to EAX = ECX − (−0x0c).','nSize 0x201 ma null: <code>pop eax</code> 0xfffffdff + <code>neg eax</code>.'],
  solution:wpmSol(IAT_WPM, CAVE, 0x1006a010),
  summary:'WPM vs VirtualProtect: tu nie dotykasz ochrony stosu, tylko kopiujesz kod tam, gdzie wolno go wykonywać. Na egzaminie przydaje się, gdy VirtualProtect/VirtualAlloc nie ma w IAT. Code cave znajdziesz w WinDbg: <code>!dh libsync</code> (koniec .text) i <code>dd</code> na zerach.' },
// ===== 25 =====
{ id:'wpmaslr', grp:'Boss', name:'Boss: WPM + ASLR', sub:'Level 25 · pełny exploit',
  modAslr:true, shellcode:true,
  intro:ctx=>`<p>WriteProcessMemory, ale libsync ma ASLR. Wyciek: <code>libsync!ProcessPacket+0x7f = ${h(VULN_RET + ctx.D)}</code> (RVA 0x9a7c).</p><p>RVA: IAT[WPM] <code>+0x6123c</code> · code cave <code>+0x4c4c0</code> · .data <code>+0x6a010</code>. Także stałe pola szablonu (cave, .data) liczysz od bazy.</p>`,
  bad:B3,
  gadgets:WPM_GADGETS,
  goals:wpmGoals,
  hints:['Ten sam łańcuch co w Level 24.','Wszystkie adresy modułu: baza + RVA. Także cave w szablonie (dwa razy) i lpNumberOfBytesWritten.'],
  solution:wpmSol(M(0x6123c), M(0x4c4c0), M(0x6a010)),
  summary:'Ten sam łańcuch, tylko każdy adres modułu jako <code>base + RVA</code>. Tak buduje się exploity odporne na restart usługi.' },
];

// ---------- stan i zapis ----------
let progress = { level:0, done:[], chains:{}, hints:{}, unlock:false, skin:'matrix', bases:{} };
try { const p = JSON.parse(localStorage.getItem('ropgym.v1') || 'null'); if (p) progress = Object.assign(progress, p); } catch (e) {}
const save = () => { try { localStorage.setItem('ropgym.v1', JSON.stringify(progress)); } catch (e) {} };
let ORDER = LEVELS.map((_, i) => i), MODKEY = 'rop', MODNUM = 6;
const ORDERS = { rop: [0,1,2,3,4,5,6,7,8,9,10,15,16,17,18], dep: [11,12,13,14,19,20,21,22,23,24,25] };
const pos = i => ORDER.indexOf(i);

let cur = 0;
let chain = [], sel = -1, sim = null, tutStep = 0, solArmed = false, chainErr = '';
let D = 0;               // przesunięcie ASLR modułu dla bieżącego levelu
let userBase = '';       // baza wpisana przez gracza (levele ASLR)

const L = () => LEVELS[cur];
const ctx = () => ({ D });
const parseHex = s => { const t = String(s).trim().toLowerCase().replace(/^0x/, ''); if (!/^[0-9a-f]{1,8}$/.test(t)) return null; return parseInt(t, 16) >>> 0; };
const chainVals = () => chain.map(parseHex);
const isUnlocked = i => { const p = pos(i); return progress.unlock || p === 0 || progress.done.includes(LEVELS[i].id) || (p > 0 && progress.done.includes(LEVELS[ORDER[p - 1]].id)); };
const solVal = x => typeof x === 'string' ? u(A(x) + D) : typeof x === 'function' ? x(ctx()) : u(x);
const gadAt = a => GAD.get(u(a - D));
const isMod = a => u(a - D) >= MOD && u(a - D) < MOD + 0x80000;

function pickDelta(l) {
  if (!l.modAslr) return 0;
  const vals = [...l.gadgets.map(k => A(k)), IAT_VP, DATA + 0x10, ...l.solution.map(([x]) => typeof x === 'string' ? A(x) : typeof x === 'function' ? x({ D: 0 }) : null).filter(v => v !== null)];
  for (let tries = 0; tries < 500; tries++) {
    const base = u(((0x50 + Math.floor(Math.random() * 0x2f)) << 24) | ((0x11 + Math.floor(Math.random() * 0xe0)) << 16));
    const d = u(base - MOD);
    if (vals.every(v => bytesOf(u(v + d)).every(b => !l.bad.includes(b)))) return d;
  }
  return 0x41000000;
}
function loadLevel(i) {
  cur = i; progress['lv_' + MODKEY] = i; save();
  const l = L();
  if (l.modAslr) { if (progress.bases[l.id] === undefined) { progress.bases[l.id] = pickDelta(l); save(); } D = progress.bases[l.id]; }
  else D = 0;
  userBase = l.modAslr ? (progress['ub_' + l.id] || '') : '';
  chain = (progress.chains[l.id] || []).slice();
  sel = -1; sim = null; solArmed = false; chainErr = '';
  tutStep = 0;
  $('hintBox').open = false; $('solBox').open = false;
  renderAll();
}
function storeChain() { progress.chains[L().id] = chain.slice(); save(); }

// ---------- symulator ----------
function rnd16() { return Math.floor(Math.random() * 0xffff); }
function randK32(bad) {
  let b; do { b = 0x10 + Math.floor(Math.random() * 0xe0); } while (bad.includes(b));
  return u((0x76 << 24) | (b << 16));
}
function newSim(vals) {
  const l = L();
  const base = l.randStack ? u(0x00120000 + ((0x10 + Math.floor(Math.random() * 0xd0)) << 12) + 0xa00) : DEF_BASE;
  const s = { lvl:l, D, base, mem:new Map(), regs:{}, eip:u(VULN_RET + D), end:base + 4 * vals.length, n:vals.length,
    queue:[{ op:'ret', n:0, txt:'ret' }], curText:'libsync!ProcessPacket+0x7f: ret', steps:0, status:'running', msg:'',
    log:[{ k:'n', t:`${h(VULN_RET + D)}  libsync!ProcessPacket+0x7f  ← nadpisany adres powrotu` }],
    changed:new Set(), exec:new Set(), apiCall:null, shellcodeRan:false };
  s.stkLo = base - 0x800; s.stkHi = base + 0x800;
  for (let a = s.stkLo; a < s.stkHi; a += 4) s.mem.set(a, 0);
  for (let a = DATA + D; a < DATA + DATA_SZ + D; a += 4) s.mem.set(u(a), 0);
  const k32 = randK32([0x00, 0x0a, 0x0d]);
  s.vp = u(k32 + 0x2e90); s.va = u(k32 + 0x5b70);
  s.wpm = u(k32 + 0x7a40);
  s.api = { [s.vp]:'VirtualProtect', [s.va]:'VirtualAlloc', [s.wpm]:'WriteProcessMemory' };
  s.mem.set(u(IAT_VP - 4 + D), u(k32 + 0x1c3b0)); s.mem.set(u(IAT_VP + D), s.vp); s.mem.set(u(IAT_VA + D), s.va); s.mem.set(u(IAT_WPM + D), s.wpm);
  vals.forEach((v, i) => s.mem.set(base + 4 * i, v));
  for (let i = 0; i < 0x80; i++) s.mem.set(s.end + 4 * i, l.shellcode ? (i < 8 ? 0x90909090 : 0xcccccccc) : END);
  if (l.clobber) l.clobber.forEach(i => s.mem.set(base + 4 * i, CLOB));
  if (l.stage2) { const st = u(DATA + 0x110 + D); [A('popebx') + D, 0x13371337, END].forEach((v, i) => s.mem.set(st + 4 * i, u(v))); }
  REGS.forEach(r => s.regs[r] = u((l.init && l.init[r] !== undefined ? l.init[r] : INIT[r]) ?? 0));
  s.regs.esp = base;
  return s;
}
function parseIns(txt) {
  return txt.split(';').map(x => x.trim()).filter(Boolean).map(t => {
    let m;
    if (t === 'ret') return { op:'ret', n:0, txt:t };
    if ((m = t.match(/^retn (0x[0-9a-f]+|\d+)$/))) return { op:'ret', n:parseInt(m[1]), txt:t };
    if ((m = t.match(/^pop (\w+)$/))) return { op:'pop', r:m[1], txt:t };
    if ((m = t.match(/^push (\w+)$/))) return { op:'push', r:m[1], txt:t };
    if (t === 'pushad') return { op:'pushad', txt:t };
    if (t === 'jmp esp') return { op:'jmpesp', txt:t };
    if ((m = t.match(/^mov (\w+), dword \[(\w+)(?:([+-])(0x[0-9a-f]+))?\]$/))) return { op:'load', r:m[1], b:m[2], d:m[3] ? (m[3] === '-' ? -1 : 1) * parseInt(m[4]) : 0, txt:t };
    if ((m = t.match(/^mov dword \[(\w+)(?:([+-])(0x[0-9a-f]+))?\], (\w+)$/))) return { op:'store', b:m[1], d:m[2] ? (m[2] === '-' ? -1 : 1) * parseInt(m[3]) : 0, r:m[4], txt:t };
    if ((m = t.match(/^mov (\w+), (\w+)$/))) return { op:'mov', a:m[1], b:m[2], txt:t };
    if ((m = t.match(/^xchg (\w+), (\w+)$/))) return { op:'xchg', a:m[1], b:m[2], txt:t };
    if ((m = t.match(/^(neg|inc|dec|not) (\w+)$/))) return { op:m[1], r:m[2], txt:t };
    if ((m = t.match(/^(add|sub|xor|and|or) (\w+), (\w+)$/))) return { op:m[1], a:m[2], b:m[3], txt:t };
    return { op:'bad', txt:t };
  });
}
const inStack = (s, a) => a >= s.stkLo && a < s.stkHi;
const inData = (s, a) => a >= u(DATA + s.D) && a < u(DATA + DATA_SZ + s.D);
const writable = (s, a) => inStack(s, a) || inData(s, a);
function halt(s, st, msg) { s.status = st; s.msg = msg; s.log.push({ k: st === 'crash' ? 'c' : st === 'win' ? 'w' : 'n', t: msg }); }
function rd(s, a) {
  a = u(a);
  if (a % 4) { halt(s, 'crash', `Niewyrównany odczyt ${h(a)} (symulator obsługuje tylko wyrównane DWORD-y).`); return null; }
  if (!s.mem.has(a)) { halt(s, 'crash', `Access violation: odczyt z ${h(a)}. Ten adres nie jest zmapowany.`); return null; }
  return s.mem.get(a);
}
function wr(s, a, v) {
  a = u(a);
  if (a % 4) { halt(s, 'crash', `Niewyrównany zapis ${h(a)}.`); return false; }
  if (!writable(s, a)) { halt(s, 'crash', `Access violation: zapis do ${h(a)}. Ta strona nie jest zapisywalna.`); return false; }
  s.mem.set(a, u(v)); return true;
}
function setR(s, r, v) { s.regs[r] = u(v); s.changed.add(r); }
function val(s, x) { return REGS.includes(x) ? s.regs[x] : parseInt(x); }
function push(s, v) { const a = u(s.regs.esp - 4); if (!wr(s, a, v)) return false; setR(s, 'esp', a); return true; }
function pop(s) { const v = rd(s, s.regs.esp); if (v === null) return null; setR(s, 'esp', s.regs.esp + 4); return v; }

function fetch(s) {
  const e = s.eip;
  const g = gadAt(e);
  if (g !== undefined) { s.queue = parseIns(g); s.curText = g; s.log.push({ k:'f', t:`${h(e)}  ${g}` }); return; }
  if (s.api[e]) { callAPI(s, s.api[e]); return; }
  if (s.cave && s.cave.has(e)) {
    const v = s.cave.get(e);
    if (v === 0x90909090 || v === 0xcccccccc) { s.shellcodeRan = true; halt(s, s.lvl.shellcode ? 'win' : 'done', `EIP = ${h(e)} w code cave (.text, RX). Wykonuję skopiowany shellcode. Shell!`); }
    else halt(s, 'crash', `EIP = ${h(e)} w code cave, ale leżą tam skopiowane bajty ${h(v)}, a nie shellcode. lpBuffer wskazywał w złe miejsce.`);
    return;
  }
  if (inStack(s, e)) {
    if (s.exec.has(e & ~0xfff)) {
      s.shellcodeRan = true;
      const v = s.mem.get(e & ~3);
      halt(s, s.lvl.shellcode ? 'win' : 'done', `EIP = ${h(e)} na stosie, strona wykonywalna. Wykonuję ${v === 0x90909090 ? 'NOP sled → shellcode' : h(v)}. Shell!`);
    } else halt(s, 'crash', `DEP! Access violation (execute) pod ${h(e)}: stos nie jest wykonywalny.`);
    return;
  }
  if (e === END && !s.lvl.shellcode) { halt(s, 'done', 'Łańcuch wykonany do końca.'); return; }
  if (e === 0x41414141 || e === END) { halt(s, 'crash', `Access violation: EIP = ${h(e)}. ret trafił w junk/padding, więc przesunięcie stosu się nie zgadza.`); return; }
  if (e === CLOB) { halt(s, 'crash', `Access violation: EIP = ${h(e)}. ret trafił w bajty nadpisane przez aplikację.`); return; }
  if (s.lvl.modAslr && GAD.has(e)) { halt(s, 'crash', `Access violation: EIP = ${h(e)}. To adres z preferowanej bazy 0x10000000, ale moduł jest pod ${h(MOD + s.D)} (ASLR).`); return; }
  halt(s, 'crash', `Access violation: EIP = ${h(e)}. Pod tym adresem nie ma znanego kodu/gadżetu.`);
}
function callAPI(s, name) {
  const ret = pop(s); if (ret === null) return;
  const a1 = pop(s), a2 = pop(s), a3 = pop(s), a4 = pop(s), a5 = name === 'WriteProcessMemory' ? pop(s) : 0;
  if (s.status !== 'running') return;
  let err = null, prot, lp = a1, size = a2;
  if (name === 'WriteProcessMemory') {
    s.log.push({ k:'n', t:`${h(s.eip)}  KERNEL32!WriteProcessMemory(hProcess=${h(a1)}, lpBaseAddress=${h(a2)}, lpBuffer=${h(a3)}, nSize=${hs(a4)}, lpNumberOfBytesWritten=${h(a5)}) → ret ${h(ret)}` });
    const off = u(a2 - s.D);
    if (a1 !== 0xffffffff) err = 'hProcess musi być −1 (0xffffffff = bieżący proces)';
    else if (!(off >= MOD + 0x1000 && off < DATA)) err = 'lpBaseAddress nie leży w sekcji kodu libsync (code cave)';
    else if (!s.mem.has(u(a3) & ~3)) err = 'lpBuffer wskazuje na niezmapowaną pamięć';
    else if (a4 === 0 || a4 > 0x1000) err = 'nSize poza zakresem 1..0x1000';
    else if (a5 !== 0 && (!writable(s, a5) || a5 % 4)) err = 'lpNumberOfBytesWritten nie jest zapisywalnym DWORD-em';
    if (err) { setR(s, 'eax', 0); s.apiCall = { ok:false, name }; s.log.push({ k:'c', t:`  WriteProcessMemory zwraca 0 (błąd: ${err})` }); }
    else {
      s.cave = s.cave || new Map();
      for (let i = 0; i < a4; i += 4) s.cave.set(u(a2 + i), s.mem.get(u((a3 & ~3) + i)) ?? 0);
      s.caveSc = s.cave.get(u(a2)) === 0x90909090;
      if (a5) wr(s, a5, a4);
      setR(s, 'eax', 1); s.apiCall = { ok:true, name, lp:a2, size:a4 };
      s.log.push({ k:'i', t:`  → skopiowano ${hs(a4)} B do ${h(a2)}${s.caveSc ? ' (NOP-y + shellcode)' : ' (to nie wygląda na shellcode)'}` });
    }
    s.eip = ret; s.changed.add('eip'); return;
  }
  if (name === 'VirtualProtect') {
    prot = a3;
    s.log.push({ k:'n', t:`${h(s.eip)}  KERNEL32!VirtualProtect(lpAddress=${h(a1)}, dwSize=${hs(a2)}, flNewProtect=${hs(a3)}, lpflOldProtect=${h(a4)}) → ret ${h(ret)}` });
    if (!s.mem.has(u(a1) & ~3)) err = 'lpAddress wskazuje na niezmapowaną pamięć';
    else if (a2 === 0 || a2 > 0x100000) err = 'dwSize poza sensownym zakresem';
    else if (!writable(s, a4) || a4 % 4) err = 'lpflOldProtect nie wskazuje na zapisywalny DWORD';
    if (!err) wr(s, a4, 0x04);
  } else {
    prot = a4;
    s.log.push({ k:'n', t:`${h(s.eip)}  KERNEL32!VirtualAlloc(lpAddress=${h(a1)}, dwSize=${hs(a2)}, flAllocationType=${hs(a3)}, flProtect=${hs(a4)}) → ret ${h(ret)}` });
    if (!s.mem.has(u(a1) & ~3)) err = 'lpAddress wskazuje na niezmapowaną pamięć';
    else if (a2 === 0 || a2 > 0x100000) err = 'dwSize poza sensownym zakresem';
    else if (!(a3 & 0x1000)) err = 'flAllocationType bez MEM_COMMIT (0x1000)';
  }
  if (err) { setR(s, 'eax', 0); s.apiCall = { ok:false, name, prot }; s.log.push({ k:'c', t:`  ${name} zwraca 0 (błąd: ${err})` }); }
  else {
    const ex = (prot & 0xf0) !== 0;
    if (ex) for (let p = u(lp) & ~0xfff; p < u(lp) + size; p += 0x1000) s.exec.add(p);
    setR(s, 'eax', name === 'VirtualAlloc' ? u(lp) & ~0xfff : 1); s.apiCall = { ok:true, name, prot, lp, size };
    s.log.push({ k:'i', t:`  → sukces, ${ex ? 'strona ' + h(u(lp) & ~0xfff) + ' jest teraz RWX' : 'ochrona bez EXECUTE, nic to nie daje'}` });
  }
  s.eip = ret; s.changed.add('eip');
}
function execIns(s, ins) {
  switch (ins.op) {
    case 'ret': { const v = pop(s); if (v === null) return; if (ins.n) setR(s, 'esp', s.regs.esp + ins.n); s.eip = v; s.changed.add('eip'); s.queue = []; break; }
    case 'pop': { const v = pop(s); if (v === null) return; setR(s, ins.r, v); break; }
    case 'push': push(s, s.regs[ins.r]); break;
    case 'pushad': { const t = s.regs.esp; for (const r of ['eax','ecx','edx','ebx']) if (!push(s, s.regs[r])) return; if (!push(s, t)) return; for (const r of ['ebp','esi','edi']) if (!push(s, s.regs[r])) return; break; }
    case 'jmpesp': s.eip = s.regs.esp; s.changed.add('eip'); s.queue = []; break;
    case 'load': { const v = rd(s, s.regs[ins.b] + ins.d); if (v === null) return; setR(s, ins.r, v); break; }
    case 'store': wr(s, s.regs[ins.b] + ins.d, s.regs[ins.r]); break;
    case 'mov': setR(s, ins.a, s.regs[ins.b]); break;
    case 'xchg': { const t = s.regs[ins.a]; setR(s, ins.a, s.regs[ins.b]); setR(s, ins.b, t); break; }
    case 'neg': setR(s, ins.r, -s.regs[ins.r]); break;
    case 'not': setR(s, ins.r, ~s.regs[ins.r]); break;
    case 'inc': setR(s, ins.r, s.regs[ins.r] + 1); break;
    case 'dec': setR(s, ins.r, s.regs[ins.r] - 1); break;
    case 'add': setR(s, ins.a, s.regs[ins.a] + val(s, ins.b)); break;
    case 'sub': setR(s, ins.a, s.regs[ins.a] - val(s, ins.b)); break;
    case 'xor': setR(s, ins.a, s.regs[ins.a] ^ val(s, ins.b)); break;
    case 'and': setR(s, ins.a, s.regs[ins.a] & val(s, ins.b)); break;
    case 'or':  setR(s, ins.a, s.regs[ins.a] | val(s, ins.b)); break;
    default: halt(s, 'crash', `Nieobsługiwana instrukcja: ${ins.txt}`); return;
  }
  if (s.status === 'running') s.log.push({ k:'i', t:`   ${ins.txt}` });
}
function step(s) {
  if (s.status !== 'running') return;
  s.changed = new Set();
  if (++s.steps > 3000) { halt(s, 'crash', 'Przekroczono 3000 kroków. Czy łańcuch się zapętla?'); return; }
  if (!s.queue.length) { fetch(s); if (s.status !== 'running' || !s.queue.length) return; }
  execIns(s, s.queue.shift());
}
function finish(s) {
  if (s.status === 'done' || s.status === 'win') {
    const all = s.lvl.goals.every(g => g.test(s));
    if (all) { s.status = 'win'; if (!progress.done.includes(s.lvl.id)) { progress.done.push(s.lvl.id); save(); } if (window.L3 && L3.touchDay) { L3.touchDay(); L3.save(); if (L3.onProgress) L3.onProgress(); } }
    else { s.status = 'done'; s.msg += ' Nie wszystkie cele są spełnione.'; }
  }
}

// ---------- walidacja ----------
function validate() {
  const vals = chainVals(), l = L(), errs = [];
  if (!vals.length) errs.push('Łańcuch jest pusty.');
  vals.forEach((v, i) => {
    if (v === null) errs.push(`Wiersz ${i}: „${esc(chain[i])}” to nie jest poprawny DWORD hex.`);
    else { const bad = bytesOf(v).filter(b => l.bad.includes(b)); if (bad.length) errs.push(`Wiersz ${i}: ${h(v)} zawiera bad char ${[...new Set(bad)].map(b => '\\x' + b.toString(16).padStart(2, '0')).join(', ')}. Payload zostałby ucięty lub uszkodzony.`); }
  });
  return { vals, errs };
}
function ensureSim() {
  if (sim && sim.status === 'running') return true;
  const { vals, errs } = validate();
  if (errs.length) { chainErr = errs.join('<br>'); sim = null; renderAll(); return false; }
  chainErr = ''; sim = newSim(vals); return true;
}
function run() { if (!ensureSim()) return; while (sim.status === 'running') step(sim); finish(sim); renderAll(); }
function stepOnce() { if (!ensureSim()) return; step(sim); if (sim.status !== 'running') finish(sim); renderAll(); }
function reset() { sim = null; chainErr = ''; renderAll(); }

// ---------- render ----------
function annotate(v, s) {
  if (v === null || v === undefined) return '';
  const g = gadAt(v);
  if (g !== undefined) return `<span class="gd">${esc(g)}</span>`;
  if (s && s.api[v]) return `<span class="gd">KERNEL32!${s.api[v]}</span>`;
  if (v === u(IAT_VP + D)) return '<span class="dt">&amp;IAT[VirtualProtect]</span>';
  if (v === u(IAT_VA + D)) return '<span class="dt">&amp;IAT[VirtualAlloc]</span>';
  if (v === 0x41414141 || v === END) return '<span class="dt">junk</span>';
  if (v === CLOB) return '<span style="color:var(--bad)">nadpisane przez aplikację</span>';
  if (v === 0x90909090) return '<span class="dt">NOP ×4</span>';
  if (v >= u(DATA + D) && v < u(DATA + DATA_SZ + D)) return '<span class="dt">.data (RW)</span>';
  if (s && inStack(s, v)) return '<span class="dt">stos</span>';
  if (L().modAslr && GAD.has(v)) return '<span style="color:var(--bad)">adres bez ASLR, przelicz od bazy</span>';
  const n = u(-v);
  if (v > 0x80000000 && n < 0x100000) return `<span class="hint">dane · neg → ${hs(n)}</span>`;
  return '<span class="dt">dane</span>';
}
function renderLevels() {
  let lastGrp = '';
  $('levels').innerHTML = ORDER.map((i, p) => { const l = LEVELS[i];
    const done = progress.done.includes(l.id), un = isUnlocked(i);
    return `<button class="lv ${i === cur ? 'cur' : ''} ${done ? 'done' : ''} ${un ? '' : 'locked'}" data-i="${i}" title="${esc(l.name)}${un ? '' : ' (ukończ poprzedni level)'}"><span class="sq"></span><span class="n">${String(p + 1).padStart(2, '0')}</span></button>`;
  }).join('');
  $('lvSelect').innerHTML = ORDER.map((i, p) => { const l = LEVELS[i]; return `<option value="${i}" ${i === cur ? 'selected' : ''} ${isUnlocked(i) ? '' : 'disabled'}>${String(p + 1).padStart(2, '0')} · ${esc(l.name)}${progress.done.includes(l.id) ? ' ✔' : ''}</option>`; }).join('');
  const st_ = stats(MODKEY); $('progTxt').innerHTML = `${segbar(st_)} <span>${st_.done}/${st_.total}</span>`;
  $('gymT').innerHTML = `<span class="cn">[${String(MODNUM).padStart(2, '0')}]</span> ${esc(MODTITLE)}`;
}
function renderMission() {
  const l = L();
  $('lvTag').textContent = `${l.grp} · ${String(pos(cur) + 1).padStart(2, '0')}/${ORDER.length}`;
  const goals = l.goals.map(g => { const ok = sim ? g.test(sim) : false; const st = sim && sim.status !== 'running' ? (ok ? 'ok' : 'no') : ok ? 'ok' : ''; return `<li class="${st}"><span class="m"></span><span>${g.label.replace(/(0x[0-9a-f]+)/g, '<code>$1</code>')}</span></li>`; }).join('');
  const bc = l.bad.length ? l.bad.map(b => `<span class="bc">\\x${b.toString(16).padStart(2, '0')}</span>`).join('') : '<span class="bc none">brak</span>';
  const intro = typeof l.intro === 'function' ? l.intro(ctx()) : l.intro;
  let leak = '';
  if (l.modAslr) {
    const ub = parseHex(userBase); const ok = ub !== null && ub === u(MOD + D);
    leak = `<div class="leak"><span class="lbl">Baza libsync =</span><input id="baseIn" value="${esc(userBase)}" placeholder="0x????0000" spellcheck="false" aria-label="Baza libsync"><span class="okb ${userBase ? (ok ? 'y' : 'n') : ''}">${userBase ? (ok ? '■ poprawna' : '■ zła baza') : 'wpisz, by klikać gadżety'}</span></div>`;
  }
  $('mission').innerHTML = `<div class="sub">${esc(l.sub.replace(/^Level \d+ · /, MODKEY.toUpperCase() + ' · '))}</div><h1>${esc(l.name)}</h1>${intro}${leak}<ul class="goals">${goals}</ul><div class="badchars">Bad chars: ${bc}</div>`;
  const shown = progress.hints[l.id] || 0;
  $('hintCount').textContent = `(${shown}/${l.hints.length})`;
  $('hints').innerHTML = l.hints.slice(0, shown).map((t, i) => `<div class="hintc"><b>#${i + 1}</b> ${t}</div>`).join('') +
    (shown < l.hints.length ? `<div><button class="btn sm mag" id="moreHint">Pokaż podpowiedź ${shown + 1}</button></div>` : '<div style="color:var(--muted)">To wszystkie podpowiedzi. Zostaje rozwiązanie poniżej.</div>');
  if (!solArmed) $('sol').innerHTML = `<p class="sum" style="border:0;padding:0">Spróbuj najpierw z podpowiedziami. Rozwiązanie pokazuje cały łańcuch i wyjaśnia każdy wpis.</p><button class="btn sm amb" id="armSol">Pokaż rozwiązanie</button>`;
  else {
    const rows = l.solution.map(([x, why]) => { const v = solVal(x); return `<tr><td>${h(v)}</td><td>${typeof x === 'string' ? esc(G[x][1]) : '<span style="color:var(--muted)">dane</span>'}</td><td class="why">${why}</td></tr>`; }).join('');
    $('sol').innerHTML = `<div class="tw"><table><thead><tr><th>DWORD</th><th>Co to</th><th>Dlaczego</th></tr></thead><tbody>${rows}</tbody></table></div><p class="sum">${l.summary}</p><button class="btn sm amb" id="loadSol">Wczytaj do edytora</button>`;
  }
}
function renderTutorial() {
  const l = L(), box = $('tutorial');
  document.querySelectorAll('.pulse').forEach(e => e.classList.remove('pulse'));
  if (!l.tutorial) { box.innerHTML = ''; return; }
  while (tutStep < l.tutorial.length - 1 && l.tutorial[tutStep].done && l.tutorial[tutStep].done()) tutStep++;
  const st = l.tutorial[tutStep];
  box.innerHTML = `<div class="tut"><div class="tt"><span>// Samouczek</span><span>${tutStep + 1}/${l.tutorial.length}</span></div><p>${st.t}</p><div class="row">${st.next ? `<button class="btn sm amb" id="tutNext">${st.next === true ? 'Dalej →' : esc(st.next)}</button>` : ''}</div></div>`;
  if (st.target) $(st.target).classList.add('pulse');
}
function renderGadgets() {
  const l = L();
  $('gadgets').innerHTML = l.gadgets.map(k => { const [a, t] = G[k]; const lab = l.modAslr ? `libsync+${hs(a - MOD)}` : h(a); return `<button class="g" data-k="${k}"><span class="a">${lab}</span><span class="i">${esc(t).replace(/(retn 0x\w+|add esp, 0x\w+)/g, '<em>$1</em>')}</span><span class="plus">+</span></button>`; }).join('');
}
function rowAnn(i) {
  const v = parseHex(chain[i]), l = L();
  const by = v === null ? '' : `<span class="bytes">${bytesOf(v).map(b => { const x = b.toString(16).padStart(2, '0'); return l.bad.includes(b) ? `<span class="bb">${x}</span>` : x; }).join(' ')}</span>`;
  return (v === null ? '<span style="color:var(--bad)">niepoprawny hex</span>' : annotate(v, sim)) + by;
}
function pyText() {
  const l = L();
  const lines = chain.map(c => { const v = parseHex(c); if (v === null) return `# ??? ${c}`; const g = gadAt(v); if (l.modAslr && isMod(v)) return `rop += pack("<L", base + ${hs(u(v - D - MOD))})  # ${g || 'libsync'}`; return `rop += pack("<L", ${h(v)})  # ${g || 'dane'}`; });
  return `from struct import pack\n\n${l.modAslr ? 'base = leak - 0x9a7c\n' : ''}rop  = b""\n${lines.join('\n')}${l.shellcode ? '\nrop += b"\\x90" * 16 + shellcode' : ''}`;
}
function renderChain() {
  const ex = sim ? Math.floor((sim.regs.esp - sim.base) / 4) - 1 : -2;
  $('chain').innerHTML = chain.length ? chain.map((c, i) => {
    const v = parseHex(c);
    return `<div class="cr ${i === sel ? 'sel' : ''} ${sim && i === ex ? 'exec' : ''}" data-i="${i}">
      <span class="off">+${(i * 4).toString(16).padStart(2, '0')}</span>
      <input id="c${i}" data-i="${i}" value="${esc(c)}" spellcheck="false" aria-label="DWORD ${i}" class="${v === null ? 'err' : gadAt(v) !== undefined ? '' : 'isdata'}">
      <span class="ann" id="a${i}">${rowAnn(i)}</span>
      <span class="ops"><button data-op="up" data-i="${i}" title="W górę">↑</button><button data-op="dn" data-i="${i}" title="W dół">↓</button><button data-op="rm" data-i="${i}" title="Usuń">✕</button></span>
    </div>`; }).join('') : '<div class="empty">Łańcuch jest pusty. Kliknij gadżet po lewej, aby zacząć.</div>';
  $('chainTag').textContent = `${chain.length} DWORD · ${chain.length * 4} B`;
  $('chainMsg').innerHTML = chainErr ? `<div class="msg err">${chainErr}</div>` : sim && sim.status !== 'running' ? `<div class="msg ${sim.status === 'win' ? 'ok' : sim.status === 'crash' ? 'err' : 'info'}">${esc(sim.msg)}</div>` : '';
  $('py').textContent = pyText();
}
function renderCPU() {
  const s = sim, regs = s ? s.regs : Object.assign({}, INIT, L().init || {}, { esp: DEF_BASE });
  const eip = s ? s.eip : u(VULN_RET + D);
  $('regs').innerHTML = REGS.map(r => `<div class="reg ${s && s.changed.has(r) ? 'ch' : ''}"><span class="rn">${r}</span><span class="rv">${h(regs[r])}</span></div>`).join('') +
    `<div class="reg eip ${s && s.changed.has('eip') ? 'ch' : ''}"><span class="rn">eip</span><span class="rv">${h(eip)}</span><span class="rx">${esc(s ? (s.queue.length ? s.curText : gadAt(eip) || (s.api[eip] ? 'KERNEL32!' + s.api[eip] : s.curText)) : 'libsync!ProcessPacket+0x7f: ret')}</span></div>`;
  $('stepTag').textContent = s ? `krok ${s.steps}` : 'krok 0';
  const esp = regs.esp, vals = chainVals(), base = s ? s.base : DEF_BASE;
  let rows = '';
  for (let a = esp - 0x10; a < esp + 0x34; a += 4) {
    let v;
    if (s) v = s.mem.has(u(a)) ? s.mem.get(u(a)) : null;
    else { const i = (a - base) / 4; v = i >= 0 && i < vals.length ? vals[i] : i >= vals.length ? (L().shellcode ? 0x90909090 : END) : 0; if (L().clobber && L().clobber.includes(i)) v = CLOB; }
    const ann = v === null ? '<span class="dt">????????</span>' : annotate(v, s);
    const ci = (a - base) / 4;
    const lab = ci >= 0 && ci < (s ? s.n : vals.length) ? `<span style="opacity:.6">[${ci}]</span> ` : '';
    rows += `<div class="sr ${a === esp ? 'esp' : ''} ${s && s.exec.has(u(a) & ~0xfff) ? 'x' : ''}"><span class="p">${a === esp ? '▶' : ''}</span><span class="ad">${h(a)}</span><span class="vv">${v === null ? '????????' : h(v)}</span><span class="an">${lab}${ann}</span></div>`;
  }
  $('stack').innerHTML = rows;
  const log = s ? s.log : [{ k:'n', t:'Gotowy. Run (F5) wykonuje cały łańcuch, Step (F10) jedną instrukcję.' }];
  $('log').innerHTML = log.map((e, i) => `<div class="lg ${e.k}"><span class="s">${String(i).padStart(3, '0')}</span>${esc(e.t)}</div>`).join('');
  $('log').scrollTop = $('log').scrollHeight;
  const st = $('status');
  const map = { running:'wykonuje…', done:'koniec', win:'pwned', crash:'crash' };
  st.className = 'status ' + (s ? s.status : ''); st.textContent = s ? map[s.status] : 'gotowy';
}
function renderWin() {
  const b = $('winBanner');
  if (sim && sim.status === 'win') {
    const p = pos(cur), nxt = p + 1 < ORDER.length;
    b.hidden = false;
    b.innerHTML = `<div class="win-banner"><span class="wt">LEVEL ${String(p + 1).padStart(2, '0')} · PWNED</span><span>${nxt ? 'Cele spełnione. Zajrzyj do rozwiązania z wyjaśnieniem, może jest inna droga.' : 'Moduł ukończony. Spróbuj napisać boss-łańcuchy z pamięci, bez podpowiedzi.'}</span>${nxt ? `<button class="btn pri" id="nextLv">Level ${String(p + 2).padStart(2, '0')} →</button>` : '<a class="btn pri" href="#home">Mapa modułów →</a>'}</div>`;
  } else b.hidden = true;
}
function renderAll() { if (window.L3) L3.refreshChrome(); renderLevels(); renderMission(); renderGadgets(); renderChain(); renderCPU(); renderWin(); renderTutorial(); }

// ---------- zdarzenia ----------
function chainChanged(full = true) { storeChain(); sim = null; chainErr = ''; if (full) renderAll(); else { renderCPU(); renderMission(); renderTutorial(); renderWin(); } }
function insertVal(v) { const at = sel >= 0 ? sel + 1 : chain.length; chain.splice(at, 0, v); sel = sel >= 0 ? at : -1; chainChanged(); return at; }

$('levels').addEventListener('click', e => { const b = e.target.closest('.lv'); if (!b) return; const i = +b.dataset.i; if (!isUnlocked(i)) return; loadLevel(i); });
$('lvSelect').addEventListener('change', e => { const i = +e.target.value; if (isUnlocked(i)) loadLevel(i); });
$('gadgets').addEventListener('click', e => {
  const g = e.target.closest('.g'); if (!g) return; const a = A(g.dataset.k);
  if (L().modAslr) {
    const ub = parseHex(userBase);
    if (ub === null) { chainErr = 'Najpierw policz i wpisz bazę libsync (pole w misji). Klik doda wtedy baza + RVA.'; renderChain(); return; }
    insertVal(h(ub + (a - MOD)));
  } else insertVal(h(a));
});
$('mission').addEventListener('input', e => {
  if (e.target.id !== 'baseIn') return;
  userBase = e.target.value; progress['ub_' + L().id] = userBase; save();
  const ub = parseHex(userBase), ok = ub !== null && ub === u(MOD + D), sp = e.target.nextElementSibling;
  sp.className = 'okb ' + (userBase ? (ok ? 'y' : 'n') : ''); sp.textContent = userBase ? (ok ? '■ poprawna' : '■ zła baza') : 'wpisz, by klikać gadżety';
});
$('addVal').addEventListener('click', () => { const at = insertVal(''); const inp = $('c' + at); if (inp) inp.focus(); });
$('addJunk').addEventListener('click', () => insertVal('0x41414141'));
$('clearChain').addEventListener('click', () => { chain = []; sel = -1; chainChanged(); });
$('chain').addEventListener('input', e => {
  const t = e.target; if (t.tagName !== 'INPUT') return; const i = +t.dataset.i;
  chain[i] = t.value; const v = parseHex(t.value);
  t.className = v === null ? 'err' : gadAt(v) !== undefined ? '' : 'isdata';
  $('a' + i).innerHTML = rowAnn(i);
  chainChanged(false);
  $('chainMsg').innerHTML = ''; $('chainTag').textContent = `${chain.length} DWORD · ${chain.length * 4} B`; $('py').textContent = pyText();
});
$('chain').addEventListener('change', e => { if (e.target.tagName === 'INPUT') { const v = parseHex(e.target.value); if (v !== null) { chain[+e.target.dataset.i] = h(v); storeChain(); renderChain(); } } });
$('chain').addEventListener('focusin', e => { const r = e.target.closest('.cr'); if (r) { sel = +r.dataset.i; document.querySelectorAll('.cr').forEach(x => x.classList.toggle('sel', +x.dataset.i === sel)); } });
$('chain').addEventListener('click', e => {
  const b = e.target.closest('button[data-op]'); if (!b) return; const i = +b.dataset.i;
  if (b.dataset.op === 'rm') { chain.splice(i, 1); sel = -1; }
  if (b.dataset.op === 'up' && i > 0) { [chain[i - 1], chain[i]] = [chain[i], chain[i - 1]]; sel = i - 1; }
  if (b.dataset.op === 'dn' && i < chain.length - 1) { [chain[i + 1], chain[i]] = [chain[i], chain[i + 1]]; sel = i + 1; }
  chainChanged();
});
$('runBtn').addEventListener('click', run);
$('stepBtn').addEventListener('click', stepOnce);
$('resetBtn').addEventListener('click', reset);
document.addEventListener('keydown', e => {
  if (window.L3 && L3.view !== 'gym') return;
  if (e.key === 'F5') { e.preventDefault(); run(); }
  else if (e.key === 'F10') { e.preventDefault(); stepOnce(); }
});
document.addEventListener('click', e => {
  const id = e.target.id;
  if (id === 'moreHint') { const l = L(); progress.hints[l.id] = Math.min((progress.hints[l.id] || 0) + 1, l.hints.length); save(); renderMission(); $('hintBox').open = true; }
  if (id === 'armSol') { solArmed = true; renderMission(); }
  if (id === 'loadSol') { chain = L().solution.map(([x]) => h(solVal(x))); sel = -1; chainChanged(); }
  if (id === 'nextLv') loadLevel(ORDER[pos(cur) + 1]);
  if (id === 'tutNext') { const st = L().tutorial[tutStep]; if (st.go !== undefined) { if (!progress.done.includes('tut')) { progress.done.push('tut'); save(); } loadLevel(ORDER[st.go]); } else { tutStep++; renderTutorial(); } }
});
$('copyPy').addEventListener('click', () => {
  const fallback = () => { const r = document.createRange(); r.selectNodeContents($('py')); const s = getSelection(); s.removeAllRanges(); s.addRange(r); $('copyMsg').textContent = 'Zaznaczono, naciśnij Ctrl+C.'; };
  try { navigator.clipboard.writeText($('py').textContent).then(() => $('copyMsg').textContent = 'Skopiowano.', fallback); } catch (e) { fallback(); }
});
$('importBtn').addEventListener('click', () => {
  const m = $('importTa').value.match(/0x[0-9a-fA-F]{1,8}/g) || [];
  chain = m.map(x => h(parseInt(x, 16))); sel = -1; chainChanged();
});

function segbar(s) { let h = ''; for (let i = 0; i < Math.max(1, s.total); i++) h += `<i class="${i < s.done ? 'on' : ''}"></i>`; return `<span class="segbar">${h}</span>`; }
function stats(k) { const o = ORDERS[k]; return { done: o.filter(i => progress.done.includes(LEVELS[i].id)).length, total: o.length }; }
let MODTITLE = '';
return {
  stats,
  setUnlock(v) { progress.unlock = v; save(); if (L3.view === 'gym') renderLevels(); },
  load(p) { progress = Object.assign({ level: 0, done: [], chains: {}, hints: {}, unlock: false, bases: {} }, (p && typeof p === 'object') ? p : {}); save(); },
  dump() { return progress; },
  levels(k) { return ORDERS[k].map(i => ({ id: LEVELS[i].id, name: LEVELS[i].name })); },
  doneIds(k) { return ORDERS[k].map(i => LEVELS[i].id).filter(id => progress.done.includes(id)); },
  open(k, m, num) { MODKEY = k; ORDER = ORDERS[k]; MODNUM = num; MODTITLE = m.title; progress.unlock = !!L3.S.unlock; let i = progress['lv_' + k]; if (!ORDER.includes(i)) i = ORDER[0]; loadLevel(i); },
};
})();
