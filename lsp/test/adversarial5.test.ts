/**
 * Fifth adversarial round against the LSP: the round-4 code (claim-cell transactions given up only
 * via spentElsewhere, the resumable spender search, forgetAbandoned, the payer-key reserved share),
 * here also behind ccc's real getTransaction, whose cache answers for transactions the node no
 * longer knows. Each "refuses: ..." test shows an attack (or failure) that is turned away, with a
 * control for the honest path. They were written as "VULN: ..." tests that asserted the bad outcome,
 * then fixed (transactionFromNode, the spender search never counting or saving below where it
 * stopped, maxPayerKeyCellsPerLock).
 *
 *   npx tsx --test test/adversarial5.test.ts
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ccc } from "../src/ccc.js";
import { CKB, decodeClaimArgs } from "../src/claim.js";
import type { FiberRpc, Hex, InvoiceStatus } from "../src/fiber.js";
import { AsyncReceiveLsp, type LspConfig } from "../src/lsp.js";

const HOUR = 3_600_000n;
const SECP = "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8";
const lock = (byte: string) => ccc.Script.from({ codeHash: SECP, hashType: "type", args: "0x" + byte.repeat(20) });
const hash = (n: number) => ("0x" + n.toString(16).padStart(64, "0")) as Hex;
const sha256 = (s: string) => ("0x" + createHash("sha256").update(s).digest("hex")) as Hex;
const COIN = ccc.Script.from({ codeHash: "0x" + "c0".repeat(32), hashType: "type", args: "0x" + "c1".repeat(32) });
const EMB = 100_000_000n;
const LSP_LOCK = lock("22");
const key = (op: { txHash: string; index: number | bigint }) => `${op.txHash}:${Number(op.index)}`;
const opHex = (op: ccc.OutPointLike) => {
  const o = ccc.OutPoint.from(op);
  return ccc.hexFrom(ccc.bytesConcat(o.txHash, ccc.numLeToBytes(o.index, 4)));
};

/** A node that holds every invoice it is paid; `peerOf` says which channel peer each TLC came through. */
function fakeNode() {
  const status = new Map<Hex, InvoiceStatus>();
  const peerOf = new Map<Hex, string>();
  const fiber = {
    nodeInfo: async () => ({ pubkey: "02" + "11".repeat(32), version: "test", commit_hash: "", addresses: [] }),
    newHoldInvoice: async (p: { paymentHash: Hex }) => (status.set(p.paymentHash, "Open"), { invoice_address: `invoice-${p.paymentHash}` }),
    invoiceStatus: async (h: Hex) => status.get(h) ?? "Open",
    incomingTlc: async (h: Hex) => ({ channelId: "0x01" as Hex, peer: peerOf.get(h) ?? "02" + "aa".repeat(32), expiryMs: BigInt(Date.now()) + 24n * HOUR }),
    cancelInvoice: async (h: Hex) => void status.set(h, "Cancelled"),
  } as unknown as FiberRpc;
  return { fiber, status, pay: (h: Hex, peer?: string) => (peer && peerOf.set(h, peer), void status.set(h, "Received")) };
}

/** As in adversarial3: a chain behind an up-to-date backend X and a lagging backend Y. */
function chain() {
  const cells = new Map<string, ccc.Cell>();
  const unseenByY = new Set<string>();
  const sent: ccc.Transaction[] = [];
  const blockOf = new Map<string, bigint>();
  const state = { backend: "X" as "X" | "Y", tip: 1000n };
  let n = 0;
  const knows = (k: string) => state.backend === "X" || !unseenByY.has(k);
  const known = () => sent.filter((t) => knows(t.hash()));
  const client = {
    getCell: async (op: ccc.OutPointLike) => cells.get(key(ccc.OutPoint.from(op))),
    getCellLive: async (op: ccc.OutPointLike) => {
      const k = key(ccc.OutPoint.from(op));
      const c = cells.get(k);
      return c && knows(k) && !known().some((t) => t.inputs.some((i) => key(i.previousOutput) === k)) ? c : undefined;
    },
    getTransaction: async (h: string) => {
      const tx = sent.find((t) => t.hash() === h);
      if (!tx || !knows(h)) return undefined;
      const block = blockOf.get(h);
      return block === undefined ? { transaction: tx, status: "pending" } : { transaction: tx, status: "committed", blockNumber: block };
    },
    sendTransaction: async (tx: ccc.TransactionLike) => {
      const t = ccc.Transaction.from(tx);
      const unseen = t.inputs.find((i) => unseenByY.has(key(i.previousOutput)));
      // A real node names the out point it cannot resolve.
      if (state.backend === "Y" && unseen) throw new Error(`Client request error TransactionFailedToResolve: Resolve failed Unknown(OutPoint(${opHex(unseen.previousOutput)}))`);
      if (!sent.some((x) => x.hash() === t.hash())) sent.push(t);
      return t.hash();
    },
    async *findTransactions(k: { script: ccc.ScriptLike }) {
      const lockHash = ccc.Script.from(k.script).hash();
      for (const t of known()) {
        const block = blockOf.get(t.hash());
        if (block === undefined) continue;
        for (const [i, input] of t.inputs.entries()) {
          if (cells.get(key(input.previousOutput))?.cellOutput.lock.hash() === lockHash) {
            yield { txHash: t.hash(), blockNumber: block, txIndex: 0n, isInput: true, cellIndex: BigInt(i) };
          }
        }
      }
    },
    getTipHeader: async () => ({ number: state.tip }),
    getFeeRate: async () => 1000n,
    getKnownScript: async () => ({ codeHash: "0x" + "da".repeat(32), hashType: "type", args: "0x", cellDeps: [] }),
    cache: new ccc.ClientCacheMemory(),
  };
  const give = (capacity: bigint, type?: ccc.Script, amount = 0n, seenByY = true) => {
    const c = ccc.Cell.from({ outPoint: { txHash: hash(0xf000 + n++), index: 0 }, cellOutput: { capacity, lock: LSP_LOCK, type }, outputData: type ? ccc.numLeToBytes(amount, 16) : "0x" });
    cells.set(key(c.outPoint), c);
    if (!seenByY) unseenByY.add(key(c.outPoint));
    return c;
  };
  const commit = (h: string) => void blockOf.set(h, state.tip);
  // The LSP's wallet as its indexer shows it, less what ccc's cache calls unusable (as ccc's Signer.findCells does).
  const signer = {
    client,
    getRecommendedAddressObj: async () => ({ script: LSP_LOCK }),
    async *findCells(filter: { script?: ccc.ScriptLike }) {
      const type = filter.script ? ccc.Script.from(filter.script).hash() : undefined;
      for (const c of cells.values()) {
        if ((c.cellOutput.type?.hash() ?? undefined) !== type) continue;
        if (await client.cache.isUnusable(c.outPoint)) continue;
        if (await client.getCellLive(c.outPoint)) yield c;
      }
    },
    prepareTransaction: async (tx: ccc.Transaction) => tx,
    signTransaction: async (tx: ccc.Transaction) => tx,
  } as unknown as ccc.Signer;
  return { client: client as unknown as ccc.Client & { cache: ccc.ClientCacheMemory }, raw: client, signer, give, sent, state, unseenByY, commit, cells };
}

async function later<T>(ms: number, fn: () => Promise<T> | T): Promise<T> {
  const realNow = Date.now;
  Date.now = () => realNow() + ms;
  try {
    return await fn();
  } finally {
    Date.now = realNow;
  }
}

async function lspWith(c: ReturnType<typeof chain>, overrides: Partial<LspConfig> = {}, seed?: object) {
  const statePath = join(mkdtempSync(join(tmpdir(), "fcc-adv5-")), "state.json");
  if (seed) writeFileSync(statePath, JSON.stringify(seed));
  const node = fakeNode();
  const lsp = new AsyncReceiveLsp({
    fiber: node.fiber,
    client: c.client,
    signer: c.signer,
    deployment: { txHash: hash(1), index: 0, codeHash: hash(2) },
    statePath,
    currency: "Fibt",
    feePathA: { base: 0n, ppm: 1000n },
    feePathB: { base: 1n * CKB, ppm: 1000n },
    dFinalMs: 24n * HOUR,
    dMinMs: 160n * 60_000n,
    dRandMs: 4n * HOUR,
    dFwdMs: 4n * HOUR,
    deltaSettleMs: 4n * HOUR,
    tWakeMs: 20_000n,
    wMinMs: 6n * HOUR,
    deltaMarginMs: 1n * HOUR,
    invoiceExpirySeconds: 3600n,
    // As operator/lsp.ts configures it.
    udts: [{ name: "EMB", script: COIN, cellDeps: [], unitsPerCkb: 100_000_000n }],
    maxExposure: 50_000n * CKB,
    maxExposurePerReceiver: 2_000n * CKB,
    maxExposurePerPeer: 25_000n * CKB,
    wake: async () => {},
    log: process.env.DEBUG_LSP ? (m) => console.log(m) : undefined,
    ...overrides,
  });
  await lsp.init();
  return { lsp, node, statePath };
}

/** Distinct claim-cell transactions built for one payment hash. */
const claimCellsFor = (sent: ccc.Transaction[], paymentHash: Hex) =>
  [...new Map(sent.map((t) => [t.hash(), t])).values()].filter((t) => t.outputs.some((o) => o.lock.codeHash === hash(2) && decodeClaimArgs(o.lock.args).paymentHash === paymentHash));


/**
 * ccc's own getTransaction and sendTransaction (@ckb-ccc/core 1.24, client.ts:1020-1071) in front of the
 * fake node. The node answers `transaction: null` for a transaction it does not hold (dropped from its
 * pool, never seen, rejected), which ccc's transformer turns into undefined; ccc then answers from its
 * cache, where sendTransaction recorded the transaction as "sent" and every getTransaction its last
 * status. operator/lsp.ts builds the LSP's client as ccc.ClientPublicTestnet, whose cache is a
 * ClientCacheMemory (an LRU of 256 transactions; reading an entry keeps it fresh). Like every ccc
 * client it also has getTransactionNoCache, the node's own answer, which the LSP now reads.
 */
function behindCcc(c: ReturnType<typeof chain>) {
  const getTransactionNoCache = c.raw.getTransaction;
  (c.raw as Record<string, unknown>).getTransactionNoCache = getTransactionNoCache;
  const sendTransactionNoCache = c.raw.sendTransaction;
  c.raw.getTransaction = ((h: string) =>
    ccc.Client.prototype.getTransaction.call({ getTransactionNoCache, cache: c.raw.cache } as unknown as ccc.Client, h)) as typeof c.raw.getTransaction;
  // ccc's sendTransaction: send, then cache.markTransactions(tx) (its fee-rate check is left out here).
  c.raw.sendTransaction = async (tx: ccc.TransactionLike) => {
    const h = await sendTransactionNoCache(tx);
    await c.raw.cache.markTransactions(tx);
    return h;
  };
  return { getTransactionNoCache };
}

/** A path-B payment whose claim-cell transaction T1 the node took; then an input of T1 is spent by X (committed, buried) and T1 leaves the node's pool (unless `drop` is false: T1 stays in the pool). */
async function droppedAfterAcceptance(useCcc: boolean, drop = true) {
  const c = chain();
  for (let i = 0; i < 4; i++) c.give(1000n * CKB);
  const ccx = useCcc ? behindCcc(c) : undefined;
  let sends = 0;
  const send = c.raw.sendTransaction;
  c.raw.sendTransaction = async (tx: ccc.TransactionLike) => (sends++, send(tx));
  const { lsp, node } = await lspWith(c);
  const { receiverId } = lsp.register({ lock: lock("13"), hashAlgorithm: "ckb_hash", hashes: [hash(0xa1)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
  node.pay(paymentHash);
  await lsp.tick(); // OPEN → HELD
  await lsp.tick(); // HELD → T1, taken by the node
  await lsp.tick(); // T1 pending in the pool
  const p = lsp.getPayment(paymentHash);
  assert.equal(p.state, "CELL_PENDING");
  const t1 = ccc.Transaction.fromBytes(p.cell!.signedTx!);
  // Another wallet with the LSP's key (or a stale cell) spends one of T1's inputs; X commits and is buried; the node drops T1.
  if (drop) {
    const x = ccc.Transaction.from({ inputs: [{ previousOutput: t1.inputs[0].previousOutput }], outputs: [{ lock: LSP_LOCK, capacity: 990n * CKB }], outputsData: ["0x"] });
    c.sent.splice(c.sent.findIndex((t) => t.hash() === t1.hash()), 1);
    c.sent.push(x);
    c.commit(x.hash());
  }
  c.state.tip += 10n;
  const sendsBefore = sends;
  for (let i = 0; i < 3; i++) await lsp.tick();
  await later(61_000, () => lsp.tick());
  await later(62_000, () => lsp.tick());
  await later(63_000, () => lsp.tick());
  return { p, t1, sendsAfterDrop: () => sends - sendsBefore, ccx, c, paymentHash, lsp };
}

test("refuses: behind ccc's real getTransaction, a claim-cell transaction the node took and later dropped (an input spent elsewhere, pool eviction, a node restart) being read 'pending' from ccc's cache for good (never sent again, spentElsewhere never run, the payment CELL_PENDING with its exposure and incoming TLC held until a restart); control: it is given up and built again, as against a cache-less node, while a transaction still in the pool is waited on", async () => {
  const plainNode = await droppedAfterAcceptance(false);
  assert.equal(plainNode.p.state, "CELL_PENDING");
  assert.notEqual(plainNode.p.cell!.txHash, plainNode.t1.hash(), "cache-less: T1 given up, a new claim cell built");

  const v = await droppedAfterAcceptance(true);
  assert.equal(await v.ccx!.getTransactionNoCache(v.t1.hash()), undefined, "the node has no T1");
  assert.ok(["sent", "pending"].includes((await v.c.client.getTransaction(v.t1.hash()))?.status ?? "none"), "ccc's getTransaction still answers from its cache");
  assert.equal(v.p.state, "CELL_PENDING");
  assert.notEqual(v.p.cell!.txHash, v.t1.hash(), "T1 given up (the node's own answer is read), a new claim cell built");
  assert.equal(claimCellsFor(v.c.sent, v.paymentHash).filter((t) => t.hash() !== v.t1.hash()).length, 1, "one new claim cell");

  // Control: T1 still in the node's pool, behind ccc: waited on, never rebuilt, and it confirms.
  const k = await droppedAfterAcceptance(true, false);
  assert.equal(k.p.state, "CELL_PENDING");
  assert.equal(k.p.cell!.txHash, k.t1.hash(), "still waiting on T1");
  assert.equal(k.p.cell!.conflict, undefined);
  assert.equal(claimCellsFor(k.c.sent, k.paymentHash).length, 1, "no second claim cell");
  k.c.commit(k.t1.hash());
  await k.lsp.tick();
  assert.equal(k.p.state, "CELL_LIVE");
});

test("refuses: behind ccc's real getTransaction, a refund that leaves the node's pool being read 'sent' from ccc's cache, so that the payment stays REFUNDING for good (never sent again), with the expired claim cell live and the incoming TLC held; control: it goes back to CELL_LIVE and the refund is sent again, as against a cache-less node, while a refund still in the pool is not sent again", async () => {
  const run = async (useCcc: boolean, drop = true) => {
    const c = chain();
    for (let i = 0; i < 4; i++) c.give(1000n * CKB);
    if (useCcc) behindCcc(c);
    let refundSends = 0;
    const send = c.raw.sendTransaction;
    c.raw.sendTransaction = async (tx: ccc.TransactionLike) => {
      if (ccc.Transaction.from(tx).inputs.some((i) => c.sent.some((t) => t.hash() === i.previousOutput.txHash && t.outputs[Number(i.previousOutput.index)]?.lock.codeHash === hash(2)))) refundSends++;
      return send(tx);
    };
    const { lsp, node } = await lspWith(c, { testClaimExpirySeconds: 60n });
    const { receiverId } = lsp.register({ lock: lock("13"), hashAlgorithm: "ckb_hash", hashes: [hash(0xa2)] });
    const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
    node.pay(paymentHash);
    await lsp.tick();
    await lsp.tick();
    const p = lsp.getPayment(paymentHash);
    const t1 = ccc.Transaction.fromBytes(p.cell!.signedTx!);
    c.commit(t1.hash());
    const claimCell = ccc.Cell.from({ outPoint: { txHash: t1.hash(), index: 0 }, cellOutput: t1.outputs[0], outputData: t1.outputsData[0] });
    c.cells.set(key(claimCell.outPoint), claimCell);
    await lsp.tick();
    assert.equal(p.state, "CELL_LIVE");
    await later(120_000, () => lsp.tick()); // expired: the refund is sent
    assert.equal(p.state, "REFUNDING");
    assert.equal(refundSends, 1);
    // The refund leaves the pool (eviction, a restart of the node that held it).
    if (drop) c.sent.splice(c.sent.findIndex((t) => t.hash() === p.refundTxHash), 1);
    for (let i = 0; i < 4; i++) await later(180_000 + i * 60_000, () => lsp.tick());
    return { p, refundSends };
  };
  const plainNode = await run(false);
  assert.ok(plainNode.refundSends >= 2, "cache-less: the refund is sent again");
  const v = await run(true);
  assert.ok(v.refundSends >= 2, "behind ccc: the refund is sent again");
  assert.equal(v.p.state, "REFUNDING", "on the refund sent again");
  // Control: the refund stays in the pool: it is not sent again.
  const k = await run(true, false);
  assert.equal(k.p.state, "REFUNDING");
  assert.equal(k.refundSends, 1, "a refund in the pool is not sent again");
});

/** A claim-cell transaction T1 refused for a stale input S that X spent at block 1750; `noise` indexer entries of the LSP's lock in blocks 1601–1700. */
async function hiddenSpend(noise: number) {
  const c = chain();
  const s = c.give(1000n * CKB);
  c.give(1000n * CKB);
  c.give(1000n * CKB);
  const x = ccc.Transaction.from({ inputs: [{ previousOutput: s.outPoint }], outputs: [{ lock: LSP_LOCK, capacity: 999n * CKB }], outputsData: ["0x"] });
  c.sent.push(x);
  c.state.tip = 1750n;
  c.commit(x.hash());
  c.state.tip = 4200n;
  const entries = [
    ...Array.from({ length: noise }, (_, i) => ({ txHash: hash(0x900000 + i), blockNumber: 1601n + BigInt(Math.floor((i * 100) / noise)), txIndex: 0n, isInput: false, cellIndex: 0n })),
    { txHash: x.hash(), blockNumber: 1750n, txIndex: 0n, isInput: true, cellIndex: 0n },
  ];
  let read = 0;
  (c.raw as Record<string, unknown>).findTransactions = async function* (k: { filter?: { blockRange?: [bigint, bigint] } }, order: "asc" | "desc" = "asc") {
    const [from, to] = k.filter?.blockRange ?? [0n, 1n << 64n];
    const list = entries.filter((e) => e.blockNumber >= from && e.blockNumber < to);
    for (const e of order === "asc" ? list : list.reverse()) {
      read++;
      yield e;
    }
  };
  const send = c.raw.sendTransaction;
  c.raw.sendTransaction = async (tx: ccc.TransactionLike) => {
    if (ccc.Transaction.from(tx).inputs.some((i) => key(i.previousOutput) === key(s.outPoint))) throw new Error(`TransactionFailedToResolve: Resolve failed Dead(OutPoint(${opHex(s.outPoint)}))`);
    return send(tx);
  };
  const signer = c.signer as unknown as { findCells: (f: { script?: ccc.ScriptLike }) => AsyncGenerator<ccc.Cell> };
  const find = signer.findCells.bind(c.signer);
  signer.findCells = async function* (f: { script?: ccc.ScriptLike }) {
    if (!f.script && !(await c.client.cache.isUnusable(s.outPoint))) yield s;
    yield* find(f);
  };
  const { lsp, node } = await lspWith(c);
  const { receiverId } = lsp.register({ lock: lock("13"), hashAlgorithm: "ckb_hash", hashes: [hash(0xa3)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
  node.pay(paymentHash);
  await lsp.tick();
  await lsp.tick();
  const p = lsp.getPayment(paymentHash);
  const t1 = p.cell!.txHash;
  const stops: string[] = [];
  for (let i = 0; i < 8; i++) {
    await later(61_000 * i, () => lsp.tick());
    stops.push(p.cell?.searchedTo?.[key(s.outPoint)] ?? "-");
  }
  return { p, t1, stops, read };
}

test("refuses: the resumable spender search being held in place by a stretch of the LSP's lock with more than 1000 indexer entries within 100 blocks (its reorg margin: re-read entries counted toward the page, the same or a lower block saved), so that a spend after it is never found and the payment never rebuilt. Anyone can add entries (cells sent to the LSP's public refund lock); a busy LSP makes them itself; control: 900 entries in the stretch, found on the first tick", async () => {
  const control = await hiddenSpend(900);
  assert.notEqual(control.p.cell?.txHash ?? "rebuilt", control.t1, "control: given up and rebuilt");

  const v = await hiddenSpend(2000);
  assert.notEqual(v.p.cell?.txHash ?? "rebuilt", v.t1, `the spend past the stretch is found, T1 given up and rebuilt: ${v.stops}`);
  // Where the search stopped never went back.
  const blocks = v.stops.filter((b) => b !== "-").map(BigInt);
  assert.ok(blocks.every((b, i) => i === 0 || b >= blocks[i - 1]), `searchedTo never moves back: ${v.stops}`);
  assert.ok(blocks.some((b) => b >= 1700n) || v.p.cell?.txHash !== v.t1, `the search got past block 1700: ${v.stops}`);
});

/** A bounty farmer's path-B bounties under `locks` locks of its own (left unclaimed), then an honest player's bounty from the same payer, through the same peer. */
async function farmer(locks: number, overrides: Partial<LspConfig> = {}) {
  const PAYER_KEY = "operator-payer-key";
  const c = chain();
  for (let i = 0; i < 40; i++) c.give(1000n * CKB);
  for (let i = 0; i < 40; i++) c.give(500n * CKB, COIN, 5_000n * EMB);
  const { lsp, node } = await lspWith(c, { payerKeyHashes: [sha256(PAYER_KEY)], maxExposure: 3_000n * CKB, ...overrides });
  const OPERATOR_PEER = "03" + "0e".repeat(32);
  let n = 0;
  let farmerCells = 0;
  let stoppedBy = "";
  for (;;) {
    // One of the farmer's wallets earns a 300-EMB bounty (one fight passed); the operator asks with its payer key.
    const r = lsp.register({ lock: lock("6" + (n % locks)), hashAlgorithm: "ckb_hash", hashes: [hash(0x3000 + n)], authHash: sha256(`farmer-${n}`) });
    const inv = await lsp.requestInvoice({ receiverId: r.receiverId, amount: 300n * EMB, udt: COIN, token: PAYER_KEY });
    n++;
    node.pay(inv.paymentHash, OPERATOR_PEER);
    await lsp.tick();
    await lsp.tick();
    const fp = lsp.getPayment(inv.paymentHash);
    if (fp.state !== "CELL_PENDING") {
      stoppedBy = fp.note ?? "";
      break;
    }
    farmerCells++;
  }
  // An honest player's bounty, same payer key, same peer (the operator's channel).
  const player = lsp.register({ lock: lock("3c"), hashAlgorithm: "ckb_hash", hashes: [hash(0x71)], authHash: sha256("player") });
  const bounty = await lsp.requestInvoice({ receiverId: player.receiverId, amount: 1000n * EMB, udt: COIN, token: PAYER_KEY });
  node.pay(bounty.paymentHash, OPERATOR_PEER);
  await lsp.tick();
  await lsp.tick();
  return { lsp, node, farmerCells, stoppedBy, p: lsp.getPayment(bounty.paymentHash), bounty };
}

test("refuses (griefing): a bounty farmer's own path-B bounties (receivers of its own under one lock, left unclaimed for their ~20 h windows) filling the payer-key share, so that another player's bounty from the same payer waits and is returned when its claim window can no longer open; control: without the per-lock cap (maxPayerKeyCellsPerLock, default 5) the farmer fills it and the bounty is returned. Scaled down: maxExposure 3,000 CKB. A farmer with many locks (each needing its own paid runs) is limited by the operator's per-player caps instead, see operator/adversarial5.test.ts", async () => {
  const v = await farmer(1);
  assert.equal(v.farmerCells, 5, "the farmer's lock stops at 5 payer-key cells");
  assert.match(v.stoppedBy, /this receiver's lock has as many claim cells open for payer-key payments as allowed/);
  assert.equal(v.p.state, "CELL_PENDING", "the honest player's bounty gets its claim cell");

  // Two locks: five each, and still room for the player.
  const two = await farmer(2, { maxExposure: 5_000n * CKB });
  assert.equal(two.farmerCells, 10);
  assert.equal(two.p.state, "CELL_PENDING");

  // Control: no per-lock cap. The farmer's one lock fills the share and the player's bounty is returned.
  const k = await farmer(1, { maxPayerKeyCellsPerLock: 1000 });
  assert.ok(k.farmerCells >= 8, `the farmer holds ${k.farmerCells} cells`);
  assert.ok(k.lsp.exposure() > 2_500n * CKB, `${k.lsp.exposure() / CKB} CKB out for the farmer`);
  assert.equal(k.p.state, "HELD");
  assert.match(k.p.note ?? "", /waiting: claim cells are at the LSP's total limit/);
  await later(14 * 3_600_000, () => k.lsp.tick());
  assert.equal(k.p.state, "FAILED");
  assert.equal(k.node.status.get(k.bounty.paymentHash), "Cancelled", "the TLC goes back: the operator's payment fails");
});

test("refuses: a seller's own-token sales (anyone can register and get a receiver token) taking the payer-key reserved share: they stop at the total less the reserve, and a bounty still gets its claim cell", async () => {
  const PAYER_KEY = "operator-payer-key";
  const c = chain();
  for (let i = 0; i < 40; i++) c.give(1000n * CKB);
  for (let i = 0; i < 40; i++) c.give(500n * CKB, COIN, 5_000n * EMB);
  const { lsp, node } = await lspWith(c, { payerKeyHashes: [sha256(PAYER_KEY)], maxExposure: 3_000n * CKB });
  let n = 0;
  for (;;) {
    const token = `seller-${n}`;
    const r = lsp.register({ lock: lock("7" + (n % 10)), hashAlgorithm: "ckb_hash", hashes: [hash(0x4000 + n)], authHash: sha256(token) });
    const inv = await lsp.requestInvoice({ receiverId: r.receiverId, amount: 300n * EMB, udt: COIN, token });
    n++;
    node.pay(inv.paymentHash, "03" + "5e".repeat(32));
    await lsp.tick();
    await lsp.tick();
    const p = lsp.getPayment(inv.paymentHash);
    if (p.state !== "CELL_PENDING") {
      assert.match(p.note ?? "", /without a payer key/);
      break;
    }
  }
  assert.ok(lsp.exposure() <= 1_500n * CKB);
  const player = lsp.register({ lock: lock("3c"), hashAlgorithm: "ckb_hash", hashes: [hash(0x71)], authHash: sha256("player") });
  const bounty = await lsp.requestInvoice({ receiverId: player.receiverId, amount: 1000n * EMB, udt: COIN, token: PAYER_KEY });
  node.pay(bounty.paymentHash, "03" + "5e".repeat(32));
  await lsp.tick();
  await lsp.tick();
  assert.equal(lsp.getPayment(bounty.paymentHash).state, "CELL_PENDING");
});
