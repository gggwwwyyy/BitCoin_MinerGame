/**
 * block.js — 區塊、Merkle Root、工作量證明（PoW）
 *
 * 難度（difficulty）的定義：區塊雜湊的「前導 0 位元數」至少要有幾個。
 *   難度 +1 → 平均要試的次數 ×2。
 *   用位元而不是 16 進位字元，是因為這樣難度可以細緻調整（每次只差 2 倍，而不是 16 倍）。
 */
import { utf8, bytesToHex, hexToBytes, sha256d } from "./crypto.js";
import { Transaction } from "./transaction.js";

/** Merkle Root：把所有交易編號兩兩合併雜湊，最後剩一個值，代表「整批交易的指紋」 */
export function merkleRoot(txids) {
  if (txids.length === 0) return "0".repeat(64);
  let layer = txids.map(hexToBytes);
  while (layer.length > 1) {
    if (layer.length % 2 === 1) layer.push(layer[layer.length - 1]); // 奇數個就複製最後一個
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      const joined = new Uint8Array(64);
      joined.set(layer[i]);
      joined.set(layer[i + 1], 32);
      next.push(sha256d(joined));
    }
    layer = next;
  }
  return bytesToHex(layer[0]);
}

/** 十六進位字串的前導 0 位元數 */
export function leadingZeroBits(hex) {
  let bits = 0;
  for (const ch of hex) {
    const nibble = parseInt(ch, 16);
    if (nibble === 0) {
      bits += 4;
    } else {
      bits += Math.clz32(nibble) - 28; // 一個 nibble 是 4 位元，clz32 是以 32 位元計算
      break;
    }
  }
  return bits;
}

export class Block {
  constructor(index, prevHash, txs, difficulty, timestamp = Date.now()) {
    this.index = index;
    this.prevHash = prevHash; // 前一個區塊的雜湊 → 這就是「鏈」
    this.txs = txs;
    this.difficulty = difficulty;
    this.timestamp = timestamp;
    this.nonce = 0; // 礦工唯一能調整的欄位
    this.merkle = merkleRoot(txs.map((t) => t.txid()));
  }

  /** 區塊頭：雜湊只算這串字，交易內容是透過 merkle 間接被保護的 */
  header() {
    return `${this.index}|${this.prevHash}|${this.merkle}|${this.timestamp}|${this.difficulty}|${this.nonce}`;
  }

  hash() {
    return bytesToHex(sha256d(utf8(this.header())));
  }

  /** 雜湊是否達標 */
  meetsDifficulty(hash = this.hash()) {
    return leadingZeroBits(hash) >= this.difficulty;
  }

  /**
   * 挖礦：不斷換 nonce 重新計算雜湊，直到達標。
   * 最多嘗試 maxTries 次；成功回傳 true，失敗回傳 false（之後可以從目前的 nonce 接著挖）。
   */
  mine(maxTries = Infinity) {
    for (let i = 0; i < maxTries; i++) {
      if (this.meetsDifficulty()) return true;
      this.nonce++;
    }
    return false;
  }

  toJSON() {
    return {
      index: this.index,
      prevHash: this.prevHash,
      difficulty: this.difficulty,
      timestamp: this.timestamp,
      nonce: this.nonce,
      merkle: this.merkle,
      txs: this.txs.map((t) => t.toJSON()),
    };
  }

  static fromJSON(d) {
    const b = new Block(d.index, d.prevHash, d.txs.map(Transaction.fromJSON), d.difficulty, d.timestamp);
    b.nonce = d.nonce;
    b.merkle = d.merkle; // 保留存檔時的值，這樣竄改才偵測得到
    return b;
  }
}
