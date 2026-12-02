/* L34RN3XPL0IT — asembler x86-32 (podzbiór): instrukcje → bajty, do sprawdzania bad chars w shellcodzie */
(() => {
'use strict';
const { u } = L3;
const R32I = { eax: 0, ecx: 1, edx: 2, ebx: 3, esp: 4, ebp: 5, esi: 6, edi: 7 };
const R8LO = { eax: 0, ecx: 1, edx: 2, ebx: 3 };
const ALU = { add: 0, or: 1, adc: 2, sbb: 3, and: 4, sub: 5, xor: 6, cmp: 7 };
const SHF = { rol: 0, ror: 1, shl: 4, sal: 4, shr: 5, sar: 7 };
const JCC = { jo: 0, jno: 1, jb: 2, jc: 2, jnae: 2, jae: 3, jnb: 3, jnc: 3, je: 4, jz: 4, jne: 5, jnz: 5, jbe: 6, jna: 6, ja: 7, jnbe: 7, js: 8, jns: 9, jp: 10, jnp: 11, jl: 12, jnge: 12, jge: 13, jnl: 13, jle: 14, jng: 14, jg: 15, jnle: 15 };
const s8 = v => { const x = v | 0; return x >= -128 && x <= 127; };
const le = (v, n) => { const o = []; for (let i = 0; i < n; i++) o.push((v >>> (8 * i)) & 255); return o; };
class EncErr extends Error {}
const fail = m => { throw new EncErr(m); };

// numer rejestru w polu reg/rm (dla r8: al=0 cl=1 dl=2 bl=3 ah=4 ch=5 dh=6 bh=7)
function rnum(o) {
  if (o.k === 'r' || o.k === 'r16') return R32I[o.r];
  if (o.k === 'r8') return R8LO[o.r] + (o.hi ? 4 : 0);
  fail('oczekiwano rejestru');
}
function modrm(reg, o) {
  if (o.k === 'r' || o.k === 'r8' || o.k === 'r16') return [0xc0 | reg << 3 | rnum(o)];
  if (o.k !== 'm') fail('oczekiwano rejestru albo [pamięci]');
  const { base, index, scale, disp } = o.e;
  const d = disp | 0;
  if (index === 'esp') fail('ESP nie może być indeksem');
  if (!base && !index) return [0x05 | reg << 3, ...le(u(d), 4)];
  const ss = { 1: 0, 2: 1, 4: 2, 8: 3 }[scale || 1];
  if (!base) return [0x04 | reg << 3, ss << 6 | R32I[index] << 3 | 5, ...le(u(d), 4)];
  const b = R32I[base];
  let mod = d === 0 && b !== 5 ? 0 : s8(d) ? 1 : 2;
  const dispB = mod === 0 ? [] : mod === 1 ? [d & 255] : le(u(d), 4);
  if (index || b === 4) return [mod << 6 | reg << 3 | 4, ss << 6 | (index ? R32I[index] : 4) << 3 | b, ...dispB];
  return [mod << 6 | reg << 3 | b, ...dispB];
}
const isR = o => o && (o.k === 'r' || o.k === 'r8' || o.k === 'r16');
const isRM = o => o && (isR(o) || o.k === 'm');
function sizeOf(a, b) {
  const s = (a && a.k !== 'i' && a.k !== 'l' && a.size) || (b && b.k !== 'i' && b.k !== 'l' && b.size) || 0;
  if (!s) fail('nieznany rozmiar operandu: dopisz dword/word/byte przed [ ]');
  return s;
}
const pre = sz => sz === 2 ? [0x66] : [];
const imm = (v, sz) => le(u(v), sz);

function encOne(I, here, labelAddr) {
  const op = I.op, [a, b, c] = I.args, n = I.args.length;
  const rel = (o, len) => { if (!o || o.k !== 'l') fail('skok/call wymaga etykiety albo rejestru'); const t = labelAddr(o.name); if (t === undefined) fail(`nieznana etykieta ${o.name}`); return t - (here + len); };
  if (ALU[op] !== undefined) {
    if (n !== 2) fail('dwa operandy');
    const sz = sizeOf(a, b), x = ALU[op];
    if (b.k === 'i') {
      if (sz === 1) return (a.k === 'r8' && !a.hi && a.r === 'eax') ? [x * 8 + 4, b.v & 255] : [0x80, ...modrm(x, a), b.v & 255];
      if (s8(b.v)) return [...pre(sz), 0x83, ...modrm(x, a), b.v & 255];
      if (isR(a) && a.r === 'eax') return [...pre(sz), x * 8 + 5, ...imm(b.v, sz)];
      return [...pre(sz), 0x81, ...modrm(x, a), ...imm(b.v, sz)];
    }
    if (isR(b) && isRM(a)) return [...pre(sz), x * 8 + (sz === 1 ? 0 : 1), ...modrm(rnum(b), a)];
    if (isR(a) && b.k === 'm') return [...pre(sz), x * 8 + (sz === 1 ? 2 : 3), ...modrm(rnum(a), b)];
    fail('nieobsługiwana kombinacja operandów');
  }
  switch (op) {
    case 'nop': return [0x90];
    case 'int3': return [0xcc];
    case 'hlt': return [0xf4];
    case 'cdq': return [0x99];
    case 'ret': return a ? [0xc2, ...le(a.v, 2)] : [0xc3];
    case 'mov': {
      const sz = sizeOf(a, b);
      if (b.k === 'i') { if (isR(a)) return sz === 1 ? [0xb0 + rnum(a), b.v & 255] : [...pre(sz), 0xb8 + rnum(a), ...imm(b.v, sz)]; return [...pre(sz), sz === 1 ? 0xc6 : 0xc7, ...modrm(0, a), ...imm(b.v, sz)]; }
      if (isR(b) && isRM(a)) return [...pre(sz), sz === 1 ? 0x88 : 0x89, ...modrm(rnum(b), a)];
      if (isR(a) && b.k === 'm') return [...pre(sz), sz === 1 ? 0x8a : 0x8b, ...modrm(rnum(a), b)];
      fail('nieobsługiwany mov');
    }
    case 'movzx': case 'movsx': { const s2 = b.size || 1; if (!isR(a)) fail('cel movzx to rejestr'); return [...pre(a.size), 0x0f, (op === 'movzx' ? 0xb6 : 0xbe) + (s2 === 2 ? 1 : 0), ...modrm(rnum(a), b)]; }
    case 'lea': if (!isR(a) || b.k !== 'm') fail('lea r32, [adres]'); return [0x8d, ...modrm(rnum(a), b)];
    case 'test': {
      const sz = sizeOf(a, b);
      if (b.k === 'i') { if (isR(a) && a.r === 'eax' && !a.hi) return sz === 1 ? [0xa8, b.v & 255] : [...pre(sz), 0xa9, ...imm(b.v, sz)]; return [...pre(sz), sz === 1 ? 0xf6 : 0xf7, ...modrm(0, a), ...imm(b.v, sz)]; }
      return [...pre(sz), sz === 1 ? 0x84 : 0x85, ...modrm(rnum(b), a)];
    }
    case 'inc': case 'dec': { const sz = sizeOf(a); if (a.k === 'r' || a.k === 'r16') return [...pre(sz), (op === 'inc' ? 0x40 : 0x48) + rnum(a)]; return [...pre(sz), sz === 1 ? 0xfe : 0xff, ...modrm(op === 'inc' ? 0 : 1, a)]; }
    case 'neg': case 'not': case 'mul': { const sz = sizeOf(a); return [...pre(sz), sz === 1 ? 0xf6 : 0xf7, ...modrm({ not: 2, neg: 3, mul: 4 }[op], a)]; }
    case 'imul': {
      if (n === 1) return [0xf7, ...modrm(5, a)];
      if (n === 2) return [0x0f, 0xaf, ...modrm(rnum(a), b)];
      return s8(c.v) ? [0x6b, ...modrm(rnum(a), b), c.v & 255] : [0x69, ...modrm(rnum(a), b), ...imm(c.v, 4)];
    }
    case 'shl': case 'sal': case 'shr': case 'sar': case 'rol': case 'ror': {
      const sz = sizeOf(a), x = SHF[op];
      if (b.k === 'r8' && b.r === 'ecx' && !b.hi) return [...pre(sz), sz === 1 ? 0xd2 : 0xd3, ...modrm(x, a)];
      if (b.k !== 'i') fail('przesunięcie o stałą albo o CL');
      if ((b.v & 31) === 1) return [...pre(sz), sz === 1 ? 0xd0 : 0xd1, ...modrm(x, a)];
      return [...pre(sz), sz === 1 ? 0xc0 : 0xc1, ...modrm(x, a), b.v & 255];
    }
    case 'bswap': if (a.k !== 'r') fail('bswap r32'); return [0x0f, 0xc8 + rnum(a)];
    case 'push':
      if (a.k === 'i') return s8(a.v) ? [0x6a, a.v & 255] : [0x68, ...imm(a.v, 4)];
      if (a.k === 'r') return [0x50 + rnum(a)];
      if (a.k === 'm') return [0xff, ...modrm(6, a)];
      fail('push r32 / imm / [mem]');
    case 'pop':
      if (a.k === 'r') return [0x58 + rnum(a)];
      if (a.k === 'm') return [0x8f, ...modrm(0, a)];
      fail('pop r32 / [mem]');
    case 'xchg': {
      const sz = sizeOf(a, b);
      if (sz === 4 && a.k === 'r' && b.k === 'r' && (a.r === 'eax' || b.r === 'eax')) return [0x90 + rnum(a.r === 'eax' ? b : a)];
      if (isR(b)) return [...pre(sz), sz === 1 ? 0x86 : 0x87, ...modrm(rnum(b), a)];
      return [...pre(sz), sz === 1 ? 0x86 : 0x87, ...modrm(rnum(a), b)];
    }
    case 'call':
      if (a.k === 'l') return [0xe8, ...le(u(rel(a, 5)), 4)];
      return [0xff, ...modrm(2, a)];
    case 'jmp':
      if (a.k !== 'l') return [0xff, ...modrm(4, a)];
      if (I._long) return [0xe9, ...le(u(rel(a, 5)), 4)];
      { const r = rel(a, 2); if (!s8(r)) { I._long = true; return [0xe9, ...le(u(rel(a, 5)), 4)]; } return [0xeb, r & 255]; }
    case 'loop': { const r = rel(a, 2); if (!s8(r)) fail('loop: cel dalej niż 127 bajtów'); return [0xe2, r & 255]; }
    default:
      if (JCC[op] !== undefined) {
        if (I._long) return [0x0f, 0x80 + JCC[op], ...le(u(rel(a, 6)), 4)];
        const r = rel(a, 2); if (!s8(r)) { I._long = true; return [0x0f, 0x80 + JCC[op], ...le(u(rel(a, 6)), 4)]; }
        return [0x70 + JCC[op], r & 255];
      }
      fail(`nie umiem zakodować „${op}”`);
  }
}
// P = wynik L3.parseProgram. Zwraca { lines:[{I, bytes, off}], bytes, errs }
L3.assemble = P => {
  P.ins.forEach(I => { delete I._long; });
  let prev = null, res = null;
  for (let pass = 0; pass < 12; pass++) {
    const offs = [], out = [], errs = []; let at = 0;
    P.ins.forEach(I => {
      offs.push(at);
      const labelAddr = name => { const i = P.labels[name]; if (i === undefined) return undefined; return prev ? prev[i] : at; };
      let b;
      try { b = encOne(I, at, labelAddr); }
      catch (e) { if (!(e instanceof EncErr)) throw e; errs.push(`Linia ${I.ln}: ${e.message}`); b = []; }
      out.push({ I, bytes: b, off: at }); at += b.length;
    });
    offs.push(at);
    res = { lines: out, bytes: out.flatMap(x => x.bytes), errs };
    if (prev && prev.join() === offs.join()) return res;
    prev = offs;
  }
  return res;
};
// tabelka „objdump” z podświetleniem bad chars
L3.asmDump = (A, bad) => {
  const hb = L3.hb, esc = L3.esc;
  return `<div class="odump">${A.lines.map(x => `<div class="odl"><span class="oo">${x.off.toString(16).padStart(4, '0')}</span><span class="ob">${x.bytes.map(v => `<i class="${bad.includes(v) ? 'badb' : ''}">${hb(v)}</i>`).join(' ')}</span><span class="oi">${esc(x.I.src)}</span></div>`).join('')}</div>`;
};
})();
