/**
 * transaction.js — 交易與錢包
 *
 * 金額一律使用「整數最小單位」（類似聰 satoshi），避免浮點數誤差。
 * 1 BTC = 100,000,000 最小單位（見 blockchain.js 的 COIN）。
 */
import {
  utf8,
  bytesToHex,
  sha256d,
  sign,
  verify,
  generatePrivateKey,
  getPublicKey,
  addressFromPub,
} from "./crypto.js";

export class Transaction {
  /**
   * @param {string|null} senderPub  付款人公鑰；null 代表 coinbase（挖礦獎勵，憑空產生）
   * @param {string} toAddress       收款地址
   * @param {number} amount          金額（正整數）
   * @param {number} nonce           付款人的第幾筆交易，用來防止「重放攻擊」
   * @param {{r:string,s:string}|null} signature
   */
  constructor(senderPub, toAddress, amount, nonce, signature = null) {
    this.senderPub = senderPub;
    this.toAddress = toAddress;
    this.amount = amount;
    this.nonce = nonce;
    this.signature = signature;
  }

  /** 被簽章的內容（不含簽章本身） */
  payload() {
    return utf8(JSON.stringify([this.senderPub, this.toAddress, this.amount, this.nonce]));
  }

  /** 付款人地址（coinbase 回傳 null） */
  get sender() {
    return this.senderPub ? addressFromPub(this.senderPub) : null;
  }

  isCoinbase() {
    return this.senderPub === null;
  }

  /** 交易編號：內容 + 簽章的雜湊，任何一點改動都會改變它 */
  txid() {
    return bytesToHex(
      sha256d(utf8(JSON.stringify([this.senderPub, this.toAddress, this.amount, this.nonce, this.signature])))
    );
  }

  isValidSignature() {
    if (this.isCoinbase()) return true; // coinbase 沒有付款人，不需要簽章
    return this.signature !== null && verify(this.senderPub, this.payload(), this.signature);
  }

  /** 建立 coinbase 交易；nonce 填區塊高度，確保每個區塊的 coinbase 編號都不同 */
  static coinbase(toAddress, amount, height) {
    return new Transaction(null, toAddress, amount, height, null);
  }

  toJSON() {
    return {
      senderPub: this.senderPub,
      toAddress: this.toAddress,
      amount: this.amount,
      nonce: this.nonce,
      signature: this.signature,
    };
  }

  static fromJSON(d) {
    return new Transaction(d.senderPub, d.toAddress, d.amount, d.nonce, d.signature);
  }
}

/** 錢包 = 私鑰 + 由它推出的公鑰與地址 */
export class Wallet {
  /** @param {bigint} [priv] 不給就隨機產生新私鑰 */
  constructor(priv = generatePrivateKey()) {
    this.priv = priv;
    this.pub = getPublicKey(priv);
    this.address = addressFromPub(this.pub);
  }

  /** 建立並簽署一筆轉帳（此時還沒上鏈，只是一張簽好名的支票） */
  send(toAddress, amount, nonce) {
    const tx = new Transaction(this.pub, toAddress, amount, nonce);
    tx.signature = sign(this.priv, tx.payload());
    return tx;
  }

  /** 匯出 / 匯入私鑰（hex），存檔用 */
  get privHex() {
    return this.priv.toString(16).padStart(64, "0");
  }

  static fromPrivHex(hex) {
    return new Wallet(BigInt("0x" + hex));
  }
}
