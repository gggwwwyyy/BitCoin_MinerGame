/**
 * core 層測試：在終端機執行  node --test
 * （需要 Node.js 20 以上；不需要安裝任何套件）
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  utf8,
  bytesToHex,
  sha256,
  generatePrivateKey,
  getPublicKey,
  sign,
  verify,
  addressFromPub,
} from "../src/core/crypto.js";
import { Transaction, Wallet } from "../src/core/transaction.js";
import { Block, merkleRoot, leadingZeroBits } from "../src/core/block.js";
import { Blockchain, COIN } from "../src/core/blockchain.js";

// ───────── 密碼學 ─────────
test("SHA-256：已知測試向量", () => {
  assert.equal(bytesToHex(sha256(utf8("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(bytesToHex(sha256(utf8(""))), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("SHA-256：各種長度都與 Node 內建結果一致（含補位邊界）", () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
    const data = new Uint8Array(len).map((_, i) => (i * 7 + 3) & 0xff);
    const expected = createHash("sha256").update(data).digest("hex");
    assert.equal(bytesToHex(sha256(data)), expected, `長度 ${len}`);
  }
});

test("secp256k1：私鑰 1 的公鑰就是基點 G", () => {
  assert.equal(
    getPublicKey(1n),
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  );
});

test("ECDSA：正確簽章通過、訊息被改失敗、換公鑰失敗", () => {
  const priv = generatePrivateKey();
  const pub = getPublicKey(priv);
  const other = getPublicKey(generatePrivateKey());
  const msg = utf8("hello bitcoin");
  const sig = sign(priv, msg);

  assert.equal(verify(pub, msg, sig), true);
  assert.equal(verify(pub, utf8("hello bitcoin!"), sig), false);
  assert.equal(verify(other, msg, sig), false);
  assert.equal(verify(pub, msg, { r: "00", s: "00" }), false);
});

test("地址：以 1 開頭，同一公鑰永遠得到同一地址", () => {
  const pub = getPublicKey(generatePrivateKey());
  const a1 = addressFromPub(pub);
  assert.ok(a1.startsWith("1"));
  assert.equal(addressFromPub(pub), a1);
});

// ───────── 交易 ─────────
test("交易：簽章有效；改金額後簽章失效", () => {
  const alice = new Wallet();
  const bob = new Wallet();
  const tx = alice.send(bob.address, 5, 0);
  assert.equal(tx.isValidSignature(), true);
  tx.amount = 500;
  assert.equal(tx.isValidSignature(), false);
});

// ───────── 區塊 ─────────
test("Merkle Root：改任何一筆交易編號，根就會變", () => {
  const ids = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)];
  const root = merkleRoot(ids);
  assert.notEqual(merkleRoot(["aa".repeat(32), "bb".repeat(32), "dd".repeat(32)]), root);
  assert.equal(merkleRoot(ids), root);
});

test("前導 0 位元數計算", () => {
  assert.equal(leadingZeroBits("ff00"), 0);
  assert.equal(leadingZeroBits("0f00"), 4);
  assert.equal(leadingZeroBits("0100"), 7);
  assert.equal(leadingZeroBits("0000f"), 16);
});

test("挖礦：找到的 nonce 真的讓雜湊達標", () => {
  const miner = new Wallet();
  const block = new Block(1, "0".repeat(64), [Transaction.coinbase(miner.address, 1, 1)], 10);
  assert.equal(block.mine(), true);
  assert.ok(leadingZeroBits(block.hash()) >= 10);
});

// ───────── 區塊鏈 ─────────
const makeChain = (allocations = []) =>
  new Blockchain({ getDifficulty: () => 8, getReward: () => 50 * COIN, genesisAllocations: allocations });

test("區塊鏈：完整流程（創世分配 → 轉帳 → 挖礦 → 餘額）", () => {
  const alice = new Wallet();
  const bob = new Wallet();
  const miner = new Wallet();
  const bc = makeChain([{ address: alice.address, amount: 100 * COIN }]);

  assert.equal(bc.balance(alice.address), 100 * COIN);

  assert.deepEqual(bc.addTransaction(alice.send(bob.address, 10 * COIN, bc.nextNonce(alice.address))), { ok: true });
  assert.equal(bc.balance(bob.address), 0, "還在 mempool，尚未確認");

  assert.equal(bc.mineBlock(miner.address).ok, true);
  assert.equal(bc.balance(alice.address), 90 * COIN);
  assert.equal(bc.balance(bob.address), 10 * COIN);
  assert.equal(bc.balance(miner.address), 50 * COIN);
  assert.equal(bc.mempool.length, 0);
  assert.deepEqual(bc.isValid(), { ok: true });
});

test("區塊鏈：拒絕餘額不足、偽造簽章、重放、非正數金額", () => {
  const alice = new Wallet();
  const bob = new Wallet();
  const bc = makeChain([{ address: alice.address, amount: 10 * COIN }]);

  // 餘額不足
  assert.match(bc.addTransaction(alice.send(bob.address, 999 * COIN, 0)).error, /餘額不足/);

  // 偽造簽章：用別人的私鑰簽，卻冒用 Alice 的公鑰
  const forged = new Transaction(alice.pub, bob.address, COIN, 0);
  forged.signature = sign(generatePrivateKey(), forged.payload());
  assert.match(bc.addTransaction(forged).error, /簽章無效/);

  // 非正數金額
  assert.match(bc.addTransaction(alice.send(bob.address, -5, 0)).error, /正整數/);

  // 重放：同一筆交易送兩次
  const tx = alice.send(bob.address, COIN, 0);
  assert.equal(bc.addTransaction(tx).ok, true);
  assert.match(bc.addTransaction(tx).error, /nonce/);
});

test("區塊鏈：同一人連續送出多筆交易（nonce 遞增）", () => {
  const alice = new Wallet();
  const bob = new Wallet();
  const miner = new Wallet();
  const bc = makeChain([{ address: alice.address, amount: 10 * COIN }]);

  assert.equal(bc.addTransaction(alice.send(bob.address, 3 * COIN, bc.nextNonce(alice.address))).ok, true);
  assert.equal(bc.addTransaction(alice.send(bob.address, 4 * COIN, bc.nextNonce(alice.address))).ok, true);
  // 第三筆會超過餘額
  assert.match(bc.addTransaction(alice.send(bob.address, 4 * COIN, bc.nextNonce(alice.address))).error, /餘額不足/);

  bc.mineBlock(miner.address);
  assert.equal(bc.balance(bob.address), 7 * COIN);
});

test("區塊鏈：竄改已上鏈的交易金額會被偵測", () => {
  const alice = new Wallet();
  const bob = new Wallet();
  const miner = new Wallet();
  const bc = makeChain([{ address: alice.address, amount: 100 * COIN }]);
  bc.addTransaction(alice.send(bob.address, 10 * COIN, 0));
  bc.mineBlock(miner.address);
  assert.equal(bc.isValid().ok, true);

  bc.chain[1].txs[1].amount = 100 * COIN;
  const result = bc.isValid();
  assert.equal(result.ok, false);
  assert.match(result.error, /Merkle Root/);
});

test("區塊鏈：拒絕多領獎勵的區塊", () => {
  const miner = new Wallet();
  const bc = makeChain();
  const block = bc.createBlock(miner.address);
  block.txs[0].amount += 1; // 偷偷多拿 1 個最小單位
  block.merkle = merkleRoot(block.txs.map((t) => t.txid())); // 連 Merkle Root 都重算，裝作沒事
  block.mine();
  assert.match(bc.addBlock(block).error, /coinbase 金額/);
});

test("區塊鏈：拒絕連結錯誤與未達難度的區塊", () => {
  const miner = new Wallet();
  const bc = makeChain();

  const wrongParent = bc.createBlock(miner.address);
  wrongParent.prevHash = "1".repeat(64);
  wrongParent.mine();
  assert.match(bc.addBlock(wrongParent).error, /連結斷裂/);

  const lazy = bc.createBlock(miner.address); // 沒挖就送出
  while (lazy.meetsDifficulty()) lazy.nonce++; // 確保 nonce 一定不達標
  assert.match(bc.addBlock(lazy).error, /工作量證明/);
});

test("區塊鏈：難度與獎勵由外部函式決定（減半 / 難度調整的基礎）", () => {
  const miner = new Wallet();
  const bc = new Blockchain({
    getDifficulty: (chain) => (chain.length >= 3 ? 10 : 6), // 第 3 個區塊起難度提高
    getReward: (height) => (height >= 2 ? 25 * COIN : 50 * COIN), // 第 2 個區塊起獎勵減半
  });
  for (let i = 0; i < 3; i++) assert.equal(bc.mineBlock(miner.address).ok, true);

  assert.equal(bc.chain[1].difficulty, 6);
  assert.equal(bc.chain[3].difficulty, 10);
  assert.equal(bc.balance(miner.address), (50 + 25 + 25) * COIN);
  assert.equal(bc.isValid().ok, true);
});

test("區塊鏈：存檔與讀檔後仍然有效，且竄改存檔會被發現", () => {
  const alice = new Wallet();
  const bob = new Wallet();
  const miner = new Wallet();
  const options = { getDifficulty: () => 8, getReward: () => 50 * COIN };
  const bc = new Blockchain({ ...options, genesisAllocations: [{ address: alice.address, amount: 100 * COIN }] });
  bc.addTransaction(alice.send(bob.address, 10 * COIN, 0));
  bc.mineBlock(miner.address);

  const saved = JSON.parse(JSON.stringify(bc));
  assert.equal(Blockchain.fromJSON(saved, options).isValid().ok, true);

  saved.chain[1].txs[1].amount = 99 * COIN;
  assert.equal(Blockchain.fromJSON(saved, options).isValid().ok, false);
});
