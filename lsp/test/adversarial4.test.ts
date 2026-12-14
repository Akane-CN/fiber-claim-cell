/**
 * Fourth adversarial round against the LSP: the code written in rounds 2–3 (the claim-cell
 * transaction dropped when it is refused on its first send, the exposure limits shared with
 * anonymous payers).
 * Each "refuses: ..." test shows an attack (or failure) that is turned away, with a control for the
 * honest path. They were written as "VULN: ..." tests that asserted the bad outcome, then fixed.
 *
 *   npx tsx --test test/adversarial4.test.ts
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
  const statePath = join(mkdtempSync(join(tmpdir(), "fcc-adv4-")), "state.json");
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

// ================================================================ the first-send drop path

test("refuses: a claim-cell transaction the primary RPC took, answered 'Unknown(OutPoint)' by a fallback RPC, being dropped and a second claim cell built (one preimage would open both); control: it is sent again, confirms, and is the one cell counted", async () => {
  const PAYER_KEY = "operator-payer-key";
  const c = chain();
  // The LSP's wallet: A, the change of its last transaction, which the fallback backend Y has not seen yet; and older cells.
  const a = c.give(1000n * CKB, undefined, 0n, false);
  for (let i = 0; i < 4; i++) c.give(1000n * CKB);
  const u1 = c.give(500n * CKB, COIN, 5_000n * EMB, false);
  for (let i = 0; i < 2; i++) c.give(500n * CKB, COIN, 5_000n * EMB);
  // A client with fallbacks (ccc's ClientPublicTestnet has them unless built with `fallbacks: []`): a
  // transport error on the first sends the same send_transaction to the next. Here: X takes T1, its
  // answer is lost, and Y, a different node a block behind, answers that it cannot resolve A.
  let first = true;
  const send = c.raw.sendTransaction;
  c.raw.sendTransaction = async (tx: ccc.TransactionLike) => {
    if (!first) return send(tx);
    first = false;
    c.state.backend = "X";
    await send(tx); // X has it in its pool and relays it
    c.state.backend = "Y";
    try {
      return await send(tx); // Y's answer is the one the LSP gets
    } finally {
      c.state.backend = "X";
    }
  };
  const { lsp, node } = await lspWith(c, { payerKeyHashes: [sha256(PAYER_KEY)] });
  const player = lock("3c");
  const { receiverId } = lsp.register({ lock: player, hashAlgorithm: "ckb_hash", hashes: [hash(0x71)], authHash: sha256("player") });
  // A bounty, asked for with the operator's payer key: path B in EMB.
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 1000n * EMB, udt: COIN, token: PAYER_KEY });
  node.pay(paymentHash);
  await lsp.tick(); // OPEN → HELD
  await lsp.tick(); // HELD → T1, "refused" by Y
  const p = lsp.getPayment(paymentHash);
  assert.equal(p.state, "CELL_PENDING", "a refusal drops nothing");
  const t1 = claimCellsFor(c.sent, paymentHash)[0];
  assert.equal(p.cell!.txHash, t1.hash());
  assert.ok(t1.inputs.some((i) => key(i.previousOutput) === key(a.outPoint)) || t1.inputs.some((i) => key(i.previousOutput) === key(u1.outPoint)));
  for (const cell of [a, u1]) assert.equal(await c.client.cache.isUnusable(cell.outPoint), false, "nothing is marked unusable on Y's answer");
  for (let i = 0; i < 3; i++) await lsp.tick();
  await later(120_000, () => lsp.tick());
  assert.equal(p.cell!.txHash, t1.hash());
  assert.equal(claimCellsFor(c.sent, paymentHash).length, 1, "no second claim cell");
  // Control: T1 confirms; it is the payment's cell, and it is counted.
  c.commit(t1.hash());
  await lsp.tick();
  assert.equal(p.state, "CELL_LIVE");
  assert.ok(BigInt(p.cell!.capacity) > 0n);
  assert.equal(lsp.exposure(), BigInt(p.cell!.capacity));
});

test("refuses: one 'Unknown(OutPoint)' from a lagging backend marking a live cell of the LSP's unusable in ccc's cache (stranding fresh change cells until a restart); control: the transaction is sent again and taken once the backend catches up", async () => {
  const c = chain();
  // The LSP's freshest cells (change of its last transactions) are not yet seen by the backend that takes sends.
  const fresh = [c.give(1000n * CKB, undefined, 0n, false), c.give(1000n * CKB, undefined, 0n, false), c.give(1000n * CKB, undefined, 0n, false)];
  const old = c.give(1000n * CKB);
  const { lsp, node } = await lspWith(c);
  const { receiverId } = lsp.register({ lock: lock("13"), hashAlgorithm: "ckb_hash", hashes: [hash(0x80)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
  node.pay(paymentHash);
  await lsp.tick(); // OPEN → HELD
  // Indexer queries answered by X (up to date), sends by Y (behind): a load balancer, or a client's fallback after a timeout.
  const send = c.raw.sendTransaction;
  c.raw.sendTransaction = async (tx: ccc.TransactionLike) => {
    c.state.backend = "Y";
    try {
      return await send(tx);
    } finally {
      c.state.backend = "X";
    }
  };
  for (let i = 0; i < 4; i++) await lsp.tick();
  const p = lsp.getPayment(paymentHash);
  assert.equal(p.state, "CELL_PENDING");
  const t1 = ccc.Transaction.fromBytes(p.cell!.signedTx!);
  for (const f of [...fresh, old]) assert.equal(await c.client.cache.isUnusable(f.outPoint), false, "no cell is marked unusable on Y's answers");
  assert.equal(c.sent.length, 0, "Y took nothing yet");
  // Y catches up: the same transaction is sent again and taken; the cells T1 does not spend are still the LSP's.
  c.unseenByY.clear();
  await lsp.tick();
  assert.deepEqual(claimCellsFor(c.sent, paymentHash).map((t) => t.hash()), [t1.hash()]);
  const wallet: string[] = [];
  for await (const cell of c.signer.findCells({ script: undefined } as never)) wallet.push(key(cell.outPoint));
  const spent = new Set(t1.inputs.map((i) => key(i.previousOutput)));
  assert.ok(spent.size > 0);
  assert.deepEqual(wallet.sort(), [...fresh, old].map((f) => key(f.outPoint)).filter((k) => !spent.has(k)).sort(), "every cell T1 does not spend is still usable");
  assert.equal(p.state, "CELL_PENDING");
});

test("refuses: an error that names no input (a cell dep, a refusal without an out point, a timeout) dropping a claim-cell transaction that may be in a pool", async () => {
  for (const message of ["Client request error TransactionFailedToResolve: Resolve failed Unknown(OutPoint)", "request timeout", "PoolIsFull"]) {
    const c = chain();
    c.give(1000n * CKB);
    c.give(1000n * CKB);
    let first = true;
    const send = c.raw.sendTransaction;
    c.raw.sendTransaction = async (tx: ccc.TransactionLike) => {
      if (first) {
        first = false;
        await send(tx);
        throw new Error(message);
      }
      return send(tx);
    };
    const { lsp, node } = await lspWith(c);
    const { receiverId } = lsp.register({ lock: lock("14"), hashAlgorithm: "ckb_hash", hashes: [hash(0x90)] });
    const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
    node.pay(paymentHash);
    await lsp.tick();
    await lsp.tick();
    await lsp.tick();
    await later(120_000, () => lsp.tick());
    assert.equal(lsp.getPayment(paymentHash).state, "CELL_PENDING", message);
    assert.equal(claimCellsFor(c.sent, paymentHash).length, 1, `one claim cell (${message})`);
  }
});

// ================================================================ exposure limits shared with anonymous payers

test("refuses: anonymous CKB payments (or payments asked for with receivers' own tokens, which anyone can get) through the same channels filling the exposure the operator's bounties need; control: each kind stops at its own limit, and the bounty gets its claim cell through the attacker's own peer", async () => {
  const PAYER_KEY = "operator-payer-key";
  const c = chain();
  for (let i = 0; i < 70; i++) c.give(1000n * CKB);
  for (let i = 0; i < 2; i++) c.give(500n * CKB, COIN, 5_000n * EMB);
  const { lsp, node } = await lspWith(c, { payerKeyHashes: [sha256(PAYER_KEY)] });
  const PEERS = ["03" + "a1".repeat(32), "03" + "a2".repeat(32)];
  // Receivers cost nothing. Large payments until a limit stops them, then smaller ones to fill what is left.
  let n = 0;
  const notes: string[] = [];
  const flood = async (withToken: boolean) => {
    for (const peer of PEERS) {
      for (const amount of [1_900n, 400n, 150n]) {
        for (;;) {
          const token = `attacker-${n}`;
          const r = lsp.register({ lock: lock("5" + (n % 10)), hashAlgorithm: "ckb_hash", hashes: [hash(0x1000 + n)], ...(withToken ? { authHash: sha256(token) } : {}) });
          const inv = await lsp.requestInvoice({ receiverId: r.receiverId, amount: amount * CKB, ...(withToken ? { token } : {}) });
          n++;
          node.pay(inv.paymentHash, peer);
          await lsp.tick();
          await lsp.tick();
          const p = lsp.getPayment(inv.paymentHash);
          if (p.state !== "CELL_PENDING") {
            notes.push(p.note ?? "");
            break;
          }
        }
      }
    }
  };
  // Anonymous: no key, no token. They stop at their own share, 10% of the total.
  await flood(false);
  assert.ok(lsp.anonymousExposure() <= 5_000n * CKB && lsp.anonymousExposure() > 4_000n * CKB, `anonymous payments hold ${lsp.anonymousExposure() / CKB} CKB`);
  assert.match(notes.at(-1)!, /limit for anonymous payments/);
  // With receivers' own tokens: they stop at the total less what is kept for payer keys (half).
  await flood(true);
  assert.ok(lsp.exposure() <= 25_000n * CKB && lsp.exposure() > 24_000n * CKB, `payments without a payer key hold ${lsp.exposure() / CKB} CKB`);
  assert.match(notes.at(-1)!, /limit for payments without a payer key/);
  // A player's bounty, with the payer key, through the very peer the attacker used.
  const player = lsp.register({ lock: lock("3c"), hashAlgorithm: "ckb_hash", hashes: [hash(0x71)], authHash: sha256("player") });
  const bounty = await lsp.requestInvoice({ receiverId: player.receiverId, amount: 1000n * EMB, udt: COIN, token: PAYER_KEY });
  node.pay(bounty.paymentHash, PEERS[0]);
  await lsp.tick();
  await lsp.tick();
  const p = lsp.getPayment(bounty.paymentHash);
  assert.equal(p.state, "CELL_PENDING", p.note);
  assert.equal(node.status.get(bounty.paymentHash), "Received", "held, not returned");
  // Control: one more anonymous payment still waits; the attacker's cells did not grow.
  const before = lsp.exposure();
  const r = lsp.register({ lock: lock("59"), hashAlgorithm: "ckb_hash", hashes: [hash(0x2000)] });
  const inv = await lsp.requestInvoice({ receiverId: r.receiverId, amount: 150n * CKB });
  node.pay(inv.paymentHash, PEERS[1]);
  await lsp.tick();
  await lsp.tick();
  assert.equal(lsp.getPayment(inv.paymentHash).state, "HELD");
  assert.equal(lsp.exposure(), before);
});

// ================================================================ the spender search

test("refuses: a spend of a claim-cell input hidden behind over 1000 newer indexer entries of the LSP's lock keeping the payment pending, and its exposure held, for good; control: the search reads on from where it stopped, finds it, and the payment is built again", async () => {
  const c = chain();
  // S: a cell another wallet with the LSP's key spent long ago (X, block 1600); the LSP's view still offers it.
  const s = c.give(1000n * CKB);
  c.give(1000n * CKB);
  c.give(1000n * CKB);
  const x = ccc.Transaction.from({ inputs: [{ previousOutput: s.outPoint }], outputs: [{ lock: LSP_LOCK, capacity: 999n * CKB }], outputsData: ["0x"] });
  c.sent.push(x);
  c.state.tip = 1600n;
  c.commit(x.hash());
  c.state.tip = 4200n;
  // The LSP's lock is busy: 1500 indexer entries before X and 2500 after it.
  const noise = [...Array.from({ length: 1500 }, (_, i) => BigInt(1 + i)), ...Array.from({ length: 2500 }, (_, i) => BigInt(1601 + i))];
  const entries = [...noise.map((b, i) => ({ txHash: hash(0x900000 + i), blockNumber: b, txIndex: 0n, isInput: false, cellIndex: 0n })), { txHash: x.hash(), blockNumber: 1600n, txIndex: 0n, isInput: true, cellIndex: 0n }].sort((a, b) => Number(a.blockNumber - b.blockNumber));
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
  const { receiverId } = lsp.register({ lock: lock("13"), hashAlgorithm: "ckb_hash", hashes: [hash(0x95)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
  node.pay(paymentHash);
  await lsp.tick(); // OPEN → HELD
  await lsp.tick(); // HELD → T1 with S, refused: pending
  const p = lsp.getPayment(paymentHash);
  const t1 = p.cell!.txHash;
  assert.equal(p.state, "CELL_PENDING");
  // Each tick reads at most a page per input, and goes on from there.
  read = 0;
  await lsp.tick();
  assert.ok(read <= 1001 * ccc.Transaction.fromBytes(p.cell!.signedTx!).inputs.length, `read ${read}`);
  assert.equal(p.cell?.txHash, t1);
  assert.ok(Object.values(p.cell!.searchedTo ?? {}).some((b) => BigInt(b) > 1000n), "where the search stopped is kept");
  await lsp.tick();
  assert.equal(p.cell?.conflict?.txHash, x.hash(), "X found on the next page");
  await later(61_000, () => lsp.tick());
  assert.equal(p.state, "HELD");
  assert.equal(await c.client.cache.isUnusable(s.outPoint), true, "S, spent by a buried transaction, is forgotten");
  await lsp.tick();
  assert.equal(p.state, "CELL_PENDING");
  assert.notEqual(p.cell!.txHash, t1);
  assert.ok(!ccc.Transaction.fromBytes(p.cell!.signedTx!).inputs.some((i) => key(i.previousOutput) === key(s.outPoint)));
});
