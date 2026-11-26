/**
 * crypto.js — 密碼學工具（純 JavaScript，不依賴任何套件）
 *
 * 內容：位元組工具 → SHA-256 → secp256k1 橢圓曲線 → ECDSA 簽章 → 地址
 *
 * 為什麼自己寫 SHA-256，而不用瀏覽器內建的 crypto.subtle？
 *   因為 crypto.subtle 是「非同步」的，挖礦要算幾萬次雜湊，
 *   每次都 await 會非常慢。自己寫一份同步版，挖礦迴圈才會快。
 *
 * 警告：自製密碼學僅供學習，請勿用於真實資產！
 */

// ───────────────────── 1. 位元組工具 ─────────────────────
const encoder = new TextEncoder();

/** 字串 → UTF-8 位元組 */
export const utf8 = (str) => encoder.encode(str);

/** 位元組 → 十六進位字串 */
export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** 十六進位字串 → 位元組 */
export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// ───────────────────── 2. SHA-256（同步版）─────────────────────
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/** SHA-256：輸入位元組，輸出 32 位元組 */
export function sha256(data) {
  const len = data.length;

  // 補位：資料 + 0x80 + 一堆 0 + 8 bytes 的位元長度，總長要是 64 的倍數
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(len / 0x20000000)); // 長度(bit)的高 32 位
  view.setUint32(padded.length - 4, (len << 3) >>> 0); // 長度(bit)的低 32 位

  const h = Uint32Array.from(H0);
  const w = new Uint32Array(64);

  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1; // Uint32Array 自動對 2^32 取餘數
    }

    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e;
      e = (d + t1) >>> 0;
      d = c; c = b; b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, h[i]);
  return out;
}

/** 比特幣習慣把 SHA-256 連做兩次 */
export const sha256d = (data) => sha256(sha256(data));

// ───────────────────── 3. secp256k1 橢圓曲線 ─────────────────────
// 曲線方程式：y² = x³ + 7 （在質數 P 的有限體上）
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n; // 曲線的階
const G = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
]; // 基點

const mod = (a, m = P) => {
  const r = a % m;
  return r >= 0n ? r : r + m;
};

/** 模反元素（擴展歐幾里得演算法）：找 x 使得 a·x ≡ 1 (mod m) */
function inv(a, m) {
  let lm = 1n, hm = 0n;
  let low = mod(a, m), high = m;
  while (low > 1n) {
    const r = high / low;
    const nm = hm - lm * r;
    const nw = high - low * r;
    hm = lm; high = low;
    lm = nm; low = nw;
  }
  return mod(lm, m);
}

function modPow(base, exp, m) {
  let result = 1n;
  base %= m;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return result;
}

/** 橢圓曲線上的點加法（null 代表無窮遠點，相當於 0） */
function pointAdd(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  const [x1, y1] = a;
  const [x2, y2] = b;
  if (x1 === x2 && mod(y1 + y2) === 0n) return null;
  const m =
    x1 === x2 && y1 === y2
      ? mod(3n * x1 * x1 * inv(2n * y1, P)) // 同一點：切線斜率
      : mod((y2 - y1) * inv(x2 - x1, P)); // 兩點：割線斜率
  const x3 = mod(m * m - x1 - x2);
  return [x3, mod(m * (x1 - x3) - y1)];
}

/** 純量乘法 k·pt（倍增法）：私鑰 → 公鑰的核心，反向（由公鑰求 k）在計算上不可行 */
function pointMul(k, pt = G) {
  let result = null;
  let addend = pt;
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

const hex64 = (n) => n.toString(16).padStart(64, "0");

// ───────────────────── 4. 金鑰 ─────────────────────
/** 產生私鑰：1 ~ N-1 之間的隨機大整數（BigInt） */
export function generatePrivateKey() {
  for (;;) {
    const bytes = new Uint8Array(32);
    globalThis.crypto.getRandomValues(bytes);
    const k = BigInt("0x" + bytesToHex(bytes));
    if (k > 0n && k < N) return k;
  }
}

/** 私鑰 → 壓縮格式公鑰（33 bytes，hex 字串） */
export function getPublicKey(priv) {
  const [x, y] = pointMul(priv);
  return (y % 2n === 0n ? "02" : "03") + hex64(x);
}

/** 壓縮公鑰 → 曲線上的點 (x, y) */
function decompress(pubHex) {
  const x = BigInt("0x" + pubHex.slice(2));
  let y = modPow(mod(x * x * x + 7n), (P + 1n) / 4n, P);
  if ((y % 2n === 0n) !== (pubHex.slice(0, 2) === "02")) y = P - y;
  return [x, y];
}

// ───────────────────── 5. ECDSA 數位簽章 ─────────────────────
const hashToInt = (msg) => BigInt("0x" + bytesToHex(sha256(msg)));

/**
 * 簽章：用私鑰對訊息簽名，回傳 { r, s }（hex 字串，方便存成 JSON）
 * 重要：每次簽章都必須用「全新的隨機 k」，k 重複使用會讓私鑰外洩！
 */
export function sign(priv, msg) {
  const z = hashToInt(msg);
  for (;;) {
    const k = generatePrivateKey();
    const r = pointMul(k)[0] % N;
    if (r === 0n) continue;
    let s = mod(inv(k, N) * (z + r * priv), N);
    if (s === 0n) continue;
    if (s > N / 2n) s = N - s; // low-s 正規化（比特幣的規則）
    return { r: hex64(r), s: hex64(s) };
  }
}

/** 驗證：只需要公鑰、訊息、簽章，不需要私鑰 */
export function verify(pubHex, msg, sig) {
  try {
    const r = BigInt("0x" + sig.r);
    const s = BigInt("0x" + sig.s);
    if (r < 1n || r >= N || s < 1n || s >= N) return false;
    const z = hashToInt(msg);
    const w = inv(s, N);
    const pt = pointAdd(pointMul(mod(z * w, N)), pointMul(mod(r * w, N), decompress(pubHex)));
    return pt !== null && pt[0] % N === r;
  } catch {
    return false; // 任何格式錯誤都視為驗證失敗
  }
}

// ───────────────────── 6. 地址 ─────────────────────
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Base58Check：資料 + 4 bytes 校驗碼，再轉成易讀的 Base58 字串 */
export function base58check(payload) {
  const checksum = sha256d(payload).slice(0, 4);
  const data = new Uint8Array(payload.length + 4);
  data.set(payload);
  data.set(checksum, payload.length);

  let num = BigInt("0x" + bytesToHex(data));
  let out = "";
  while (num > 0n) {
    out = B58[Number(num % 58n)] + out;
    num /= 58n;
  }
  let zeros = 0;
  while (zeros < data.length && data[zeros] === 0) zeros++;
  return "1".repeat(zeros) + out;
}

/**
 * 真正的比特幣用 SHA-256 → RIPEMD-160。
 * 為了不再多寫一個演算法，這裡改成「SHA-256 兩次後取前 20 bytes」。
 * 概念相同（單向壓縮公鑰），只是地址不會和真實比特幣相同。
 */
const hash160 = (bytes) => sha256(sha256(bytes)).slice(0, 20);

/** 公鑰 → 地址（以 1 開頭的字串） */
export function addressFromPub(pubHex) {
  const payload = new Uint8Array(21);
  payload[0] = 0x00; // 版本位元組（主網）
  payload.set(hash160(hexToBytes(pubHex)), 1);
  return base58check(payload);
}
