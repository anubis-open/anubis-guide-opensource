/* Local-only private key check + public address derivation (secp256k1 + keccak256). Runs entirely in the page; nothing is sent anywhere. */
(function (root) {
  "use strict";
  // ---- keccak256 (original Keccak padding 0x01, as used by Ethereum) ----
  const RC = [1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,0x80000001n,0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,0x80008009n,0x8000000an,0x8000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x80000001n,0x8000000080008008n];
  const ROT = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14];
  const M64 = (1n << 64n) - 1n;
  const rotl = (x, n) => n === 0 ? x : (((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64);
  function keccakF(s) {
    for (let r = 0; r < 24; r++) {
      const C = [];
      for (let x = 0; x < 5; x++) C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
      for (let x = 0; x < 5; x++) { const d = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1); for (let y = 0; y < 25; y += 5) s[x + y] ^= d; }
      const B = new Array(25);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) { const i = x + 5 * y; const nx = y, ny = (2 * x + 3 * y) % 5; B[nx + 5 * ny] = rotl(s[i], ROT[i]); }
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) s[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y] & M64) & B[(x + 2) % 5 + 5 * y]);
      s[0] ^= RC[r];
    }
  }
  function keccak256(bytes) {
    const rate = 136;
    const p = Array.from(bytes);
    p.push(0x01);
    while (p.length % rate !== 0) p.push(0);
    p[p.length - 1] ^= 0x80;
    const s = new Array(25).fill(0n);
    for (let off = 0; off < p.length; off += rate) {
      for (let i = 0; i < rate / 8; i++) { let v = 0n; for (let b = 7; b >= 0; b--) v = (v << 8n) | BigInt(p[off + i * 8 + b]); s[i] ^= v; }
      keccakF(s);
    }
    const out = [];
    for (let i = 0; i < 4; i++) { let v = s[i]; for (let b = 0; b < 8; b++) { out.push(Number(v & 0xffn)); v >>= 8n; } }
    return out;
  }
  // ---- secp256k1 ----
  const P = (1n << 256n) - (1n << 32n) - 977n;
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
  const mod = (a, m) => ((a % m) + m) % m;
  function inv(a, m) { let [r0, r1] = [mod(a, m), m], [s0, s1] = [1n, 0n]; while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return mod(s0, m); }
  function padd(p1, p2) {
    if (!p1) return p2; if (!p2) return p1;
    let l;
    if (p1[0] === p2[0]) { if (mod(p1[1] + p2[1], P) === 0n) return null; l = mod(3n * p1[0] * p1[0] * inv(2n * p1[1], P), P); }
    else l = mod((p2[1] - p1[1]) * inv(p2[0] - p1[0], P), P);
    const x = mod(l * l - p1[0] - p2[0], P); return [x, mod(l * (p1[0] - x) - p1[1], P)];
  }
  function pmul(k, pt) { let r = null, a = pt; while (k > 0n) { if (k & 1n) r = padd(r, a); a = padd(a, a); k >>= 1n; } return r; }
  const hex = (n, len) => n.toString(16).padStart(len, "0");
  function deriveAddress(pk) {
    let s = String(pk || "").trim();
    if (/^0x/i.test(s)) s = s.slice(2);
    if (!/^[0-9a-fA-F]{64}$/.test(s)) return { ok: false, error: "format" };
    const k = BigInt("0x" + s);
    if (k <= 0n || k >= N) return { ok: false, error: "format" };
    const q = pmul(k, G);
    const pub = [];
    for (const c of q) { const h = hex(c, 64); for (let i = 0; i < 64; i += 2) pub.push(parseInt(h.slice(i, i + 2), 16)); }
    const hsh = keccak256(pub);
    return { ok: true, address: "0x" + hsh.slice(12).map(b => b.toString(16).padStart(2, "0")).join("") };
  }
  root.AnubisKeyDerive = { deriveAddress, keccak256 };
})(typeof window !== "undefined" ? window : globalThis);
if (typeof module !== "undefined") module.exports = globalThis.AnubisKeyDerive;
