/* L34RN3XPL0IT — odznaki i punktacja (wspólne dla przeglądarki i serwera) */
(function (root, factory) {
  const B = factory();
  if (typeof module === 'object' && module.exports) module.exports = B; else root.L3BADGES = B;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const MODS = { asm: ['Asm wizard', 'Assembler x86'], re: ['Crackme', 'Reverse engineering'], net: ['Packet whisperer', 'RE protokołu'], bof: ['EIP owner', 'Vanilla overflow'], seh: ['SEH hunter', 'SEH + PPR'], egg: ['Egg hunter', 'Egghunter'], rop: ['ROP chef', 'ROP chainy'], gad: ['Gadget miner', 'Szukanie gadżetów'], dep: ['DEP breaker', 'DEP + ROP'], fmt: ['Leak artist', 'Format string'], sc: ['Shellcoder', 'Custom shellcode'], sce: ['Bytesmith', 'Shellcode w emulatorze'], wdb: ['WinDbg ninja', 'WinDbg'] };
  const full = (s, id) => !!(s.mods && s.mods[id] && s.mods[id].total > 0 && s.mods[id].done >= s.mods[id].total);
  const EXAM = ['bof', 'seh', 'egg', 'rop', 'dep', 'gad', 'net', 'sce'];
  const BADGES = [
    { id: 'first', icon: '>_', name: 'Pierwsza krew', desc: 'Zalicz pierwszy level.', test: s => s.levels >= 1 },
    { id: 'l10', icon: '10', name: 'Rozgrzewka', desc: 'Zalicz 10 leveli.', test: s => s.levels >= 10 },
    { id: 'l50', icon: '50', name: 'Półmetek', desc: 'Zalicz 50 leveli.', test: s => s.levels >= 50 },
    { id: 'l100', icon: '99+', name: 'Setka', desc: 'Zalicz 100 leveli.', test: s => s.levels >= 100 },
    { id: 'all', icon: '★', name: 'Komplet', desc: 'Zalicz wszystkie levele w portalu.', test: s => s.total > 0 && s.levels >= s.total },
    ...Object.entries(MODS).map(([id, [name, mod]]) => ({ id: 'm_' + id, icon: id.toUpperCase(), name, desc: `Ukończ moduł ${mod}.`, test: s => full(s, id) })),
    { id: 'clean10', icon: '◆', name: 'Bez podpowiedzi', desc: '10 leveli zaliczonych bez podpowiedzi i bez podglądu rozwiązania.', test: s => s.clean >= 10 },
    { id: 'clean40', icon: '◆◆', name: 'Samodzielny', desc: '40 leveli bez podpowiedzi i rozwiązań.', test: s => s.clean >= 40 },
    { id: 'rnd1', icon: '⚄', name: 'Rzut kością', desc: 'Zalicz pierwszy losowy wariant.', test: s => s.rnd >= 1 },
    { id: 'rnd10', icon: '⚄10', name: 'Hazardzista', desc: '10 losowych wariantów.', test: s => s.rnd >= 10 },
    { id: 'rnd50', icon: '⚄50', name: 'Maszyna losująca', desc: '50 losowych wariantów.', test: s => s.rnd >= 50 },
    { id: 'rndmods', icon: '⚅', name: 'Wszechstronny', desc: 'Losowe warianty w co najmniej 6 różnych modułach.', test: s => s.rndMods >= 6 },
    { id: 'streak3', icon: '3d', name: 'Seria', desc: 'Ćwicz 3 dni z rzędu.', test: s => s.streak >= 3 },
    { id: 'streak7', icon: '7d', name: 'Tydzień w labie', desc: 'Ćwicz 7 dni z rzędu.', test: s => s.streak >= 7 },
    { id: 'exam', icon: '⚑', name: 'OSED ready', desc: 'Ukończ BOF, SEH, EGG, ROP, DEP, GAD, NET i SCE oraz zalicz 20 losowych wariantów.', test: s => EXAM.every(id => full(s, id)) && s.rnd >= 20 },
  ];
  const earned = s => BADGES.filter(b => { try { return !!b.test(s); } catch (e) { return false; } }).map(b => b.id);
  const score = s => (s.levels || 0) * 10 + (s.rnd || 0) * 5 + (s.clean || 0) * 3 + earned(s).length * 25;
  // sanityzacja podsumowania przysłanego przez klienta
  const int = (v, max) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n > 0 ? Math.min(n, max) : 0; };
  const clean = raw => {
    const s = raw && typeof raw === 'object' ? raw : {};
    const mods = {};
    if (s.mods && typeof s.mods === 'object') for (const id of Object.keys(MODS)) { const m = s.mods[id]; if (m && typeof m === 'object') { const total = int(m.total, 100); mods[id] = { done: Math.min(int(m.done, 100), total), total }; } }
    const total = int(s.total, 2000);
    return { levels: Math.min(int(s.levels, 2000), total || 2000), total, mods, rnd: int(s.rnd, 100000), rndMods: int(s.rndMods, 50), clean: int(s.clean, 2000), streak: int(s.streak, 3650), days: int(s.days, 100000) };
  };
  return { BADGES, MODS, earned, score, clean };
});
