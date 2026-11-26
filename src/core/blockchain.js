/**
 * blockchain.js — 區塊鏈：帳本、待確認交易池（mempool）、驗證規則
 *
 * 設計重點：
 *   - 餘額不是存起來的，而是「從創世區塊開始重播所有交易」算出來的。
 *   - 難度與獎勵由外部傳入的函式決定（getDifficulty / getReward），
 *     這樣遊戲層可以加入「難度調整」與「減半」，核心層完全不用改。
 *   - 驗證函式回傳 { ok, error }，不直接印出訊息，讓介面自己決定怎麼顯示。
 */
import { Transaction } from "./transaction.js";
import { Block, merkleRoot } from "./block.js";

/** 1 個幣 = 100,000,000 最小單位 */
export const COIN = 100_000_000;

const ZERO_HASH = "0".repeat(64);

export class Blockchain {
  /**
   * @param {object} options
   * @param {(chain: Block[]) => number} options.getDifficulty  下一個區塊的難度（傳入目前的鏈）
   * @param {(height: number) => number} options.getReward      該高度的挖礦獎勵
   * @param {{address:string, amount:number}[]} options.genesisAllocations  創世區塊的初始分配
   */
  constructor({ getDifficulty = () => 12, getReward = () => 50 * COIN, genesisAllocations = [] } = {}) {
    this.getDifficulty = getDifficulty;
    this.getReward = getReward;
    this.mempool = [];

    const txs = genesisAllocations.map((a, i) => Transaction.coinbase(a.address, a.amount, i));
    // 創世區塊：難度 0、時間戳 0，所以不用挖，而且每次建立結果都一樣
    this.chain = [new Block(0, ZERO_HASH, txs, 0, 0)];
  }

  get tip() {
    return this.chain[this.chain.length - 1];
  }

  get height() {
    return this.chain.length - 1;
  }

  // ───────── 帳本狀態 ─────────
  static applyTx(tx, balances, nonces) {
    if (tx.sender) {
      balances.set(tx.sender, (balances.get(tx.sender) ?? 0) - tx.amount);
      nonces.set(tx.sender, (nonces.get(tx.sender) ?? 0) + 1);
    }
    balances.set(tx.toAddress, (balances.get(tx.toAddress) ?? 0) + tx.amount);
  }

  /** 重播整條鏈（再加上額外的交易）算出每個地址的餘額與 nonce */
  state(extraTxs = []) {
    const balances = new Map();
    const nonces = new Map();
    for (const block of this.chain) for (const tx of block.txs) Blockchain.applyTx(tx, balances, nonces);
    for (const tx of extraTxs) Blockchain.applyTx(tx, balances, nonces);
    return { balances, nonces };
  }

  /** 已上鏈的確認餘額 */
  balance(address) {
    return this.state().balances.get(address) ?? 0;
  }

  /** 下一筆交易該用的 nonce（把 mempool 內尚未上鏈的也算進去） */
  nextNonce(address) {
    return this.state(this.mempool).nonces.get(address) ?? 0;
  }

  // ───────── 交易驗證 ─────────
  /** 檢查一般交易；沒問題回傳 null，有問題回傳錯誤訊息 */
  static checkTx(tx, balances, nonces) {
    if (tx.isCoinbase()) return "一般交易不可以是 coinbase";
    if (!tx.isValidSignature()) return "簽章無效";
    if (!Number.isInteger(tx.amount) || tx.amount <= 0) return "金額必須是正整數";
    const sender = tx.sender;
    if ((balances.get(sender) ?? 0) < tx.amount) return "餘額不足";
    if (tx.nonce !== (nonces.get(sender) ?? 0)) return "nonce 錯誤（可能是重放攻擊）";
    return null;
  }

  /** 把交易放進 mempool，等礦工打包 */
  addTransaction(tx) {
    const { balances, nonces } = this.state(this.mempool);
    const error = Blockchain.checkTx(tx, balances, nonces);
    if (error) return { ok: false, error };
    this.mempool.push(tx);
    return { ok: true };
  }

  // ───────── 區塊驗證 ─────────
  /** 檢查一個區塊；沒問題回傳 null（並更新 balances / nonces），有問題回傳錯誤訊息 */
  _checkBlock(block, chainSoFar, balances, nonces) {
    const prev = chainSoFar[chainSoFar.length - 1];
    if (block.index !== chainSoFar.length) return "區塊編號錯誤";
    if (block.prevHash !== prev.hash()) return "與前一區塊的雜湊連結斷裂";
    if (block.difficulty !== this.getDifficulty(chainSoFar)) return "難度與規定不符";
    if (!block.meetsDifficulty()) return "工作量證明不成立";
    if (block.merkle !== merkleRoot(block.txs.map((t) => t.txid()))) return "Merkle Root 與交易內容不符";

    const [coinbase, ...rest] = block.txs;
    if (!coinbase || !coinbase.isCoinbase()) return "第一筆交易必須是 coinbase";
    if (coinbase.amount !== this.getReward(block.index)) return "coinbase 金額不符合當前獎勵";
    if (coinbase.nonce !== block.index) return "coinbase 高度標記錯誤";
    Blockchain.applyTx(coinbase, balances, nonces);

    for (const tx of rest) {
      const error = Blockchain.checkTx(tx, balances, nonces);
      if (error) return error;
      Blockchain.applyTx(tx, balances, nonces);
    }
    return null;
  }

  /** 收下一個別人（或自己）挖好的區塊 */
  addBlock(block) {
    const { balances, nonces } = this.state();
    const error = this._checkBlock(block, this.chain, balances, nonces);
    if (error) return { ok: false, error };
    this.chain.push(block);

    // 清理 mempool：已上鏈的拿掉，剩下的重新檢查（可能因為餘額變動而失效）
    const included = new Set(block.txs.map((t) => t.txid()));
    const fresh = this.state();
    const kept = [];
    for (const tx of this.mempool) {
      if (included.has(tx.txid())) continue;
      if (Blockchain.checkTx(tx, fresh.balances, fresh.nonces) === null) {
        Blockchain.applyTx(tx, fresh.balances, fresh.nonces);
        kept.push(tx);
      }
    }
    this.mempool = kept;
    return { ok: true };
  }

  // ───────── 挖礦 ─────────
  /** 建立「候選區塊」：coinbase + mempool 所有交易，尚未挖礦 */
  createBlock(minerAddress) {
    const index = this.chain.length;
    const coinbase = Transaction.coinbase(minerAddress, this.getReward(index), index);
    return new Block(index, this.tip.hash(), [coinbase, ...this.mempool], this.getDifficulty(this.chain));
  }

  /** 方便函式：建立 → 挖礦 → 上鏈（遊戲裡會改由 Web Worker 執行挖礦那一步） */
  mineBlock(minerAddress, maxTries = Infinity) {
    const block = this.createBlock(minerAddress);
    if (!block.mine(maxTries)) return { ok: false, error: "超過嘗試上限，沒有挖到" };
    return { ...this.addBlock(block), block };
  }

  // ───────── 整條鏈驗證 ─────────
  /** 從創世區塊開始重新檢查每一個區塊 */
  isValid() {
    const [genesis, ...rest] = this.chain;
    const balances = new Map();
    const nonces = new Map();

    if (genesis.index !== 0 || genesis.prevHash !== ZERO_HASH) return { ok: false, error: "創世區塊格式錯誤" };
    if (genesis.merkle !== merkleRoot(genesis.txs.map((t) => t.txid()))) {
      return { ok: false, error: "區塊 #0：Merkle Root 與交易內容不符" };
    }
    for (const tx of genesis.txs) {
      if (!tx.isCoinbase()) return { ok: false, error: "區塊 #0：創世區塊只能有 coinbase" };
      Blockchain.applyTx(tx, balances, nonces);
    }

    for (let i = 0; i < rest.length; i++) {
      const error = this._checkBlock(rest[i], this.chain.slice(0, i + 1), balances, nonces);
      if (error) return { ok: false, error: `區塊 #${i + 1}：${error}` };
    }
    return { ok: true };
  }

  // ───────── 存檔 / 讀檔 ─────────
  toJSON() {
    return {
      chain: this.chain.map((b) => b.toJSON()),
      mempool: this.mempool.map((t) => t.toJSON()),
    };
  }

  /** 讀檔後請自行呼叫 isValid() 確認內容沒被動過 */
  static fromJSON(data, options = {}) {
    const bc = new Blockchain(options);
    bc.chain = data.chain.map(Block.fromJSON);
    bc.mempool = data.mempool.map(Transaction.fromJSON);
    return bc;
  }
}
