/**
 * Third adversarial round against the LSP: the claim-cell state machine against a chain RPC that
 * lags, idle pruning, and what path B costs the LSP in CKB.
 * Each "refuses: ..." test shows an attack (or failure) that is turned away, with a control for the
 * honest path. They were written as "VULN: ..." tests that asserted the bad outcome, then fixed.
 *
 *   npx tsx --test test/adversarial3.test.ts
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ccc } from "../src/ccc.js";
import { CKB, decodeClaimArgs, udtCellCapacity } from "../src/claim.js";
import type { FiberRpc, Hex, InvoiceStatus } from "../src/fiber.js";
import { AsyncReceiveLsp, type LspConfig } from "../src/lsp.js";

const HOUR = 3_600_000n;
const DAY = 86_400_000;
const SECP = "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8";
const lock = (byte: string) => ccc.Script.from({ codeHash: SECP, hashType: "type", args: "0x" + byte.repeat(20) });
const hash = (n: number) => ("0x" + n.toString(16).padStart(64, "0")) as Hex;
const sha256 = (s: string) => ("0x" + createHash("sha256").update(s).digest("hex")) as Hex;
const COIN = ccc.Script.from({ codeHash: "0x" + "c0".repeat(32), hashType: "type", args: "0x" + "c1".repeat(32) });
const EMB = 100_000_000n;
const LSP_LOCK = lock("22");
const key = (op: { txHash: string; index: number | bigint }) => `${op.txHash}:${Number(op.index)}`;

/** A node that holds every invoice it is paid. */
function fakeNode() {
  const status = new Map<Hex, InvoiceStatus>();
  const fiber = {
    nodeInfo: async () => ({ pubkey: "02" + "11".repeat(32), version: "test", commit_hash: "", addresses: [] }),
    newHoldInvoice: async (p: { paymentHash: Hex }) => (status.set(p.paymentHash, "Open"), { invoice_address: `invoice-${p.paymentHash}` }),
    invoiceStatus: async (h: Hex) => status.get(h) ?? "Open",
    incomingTlc: async () => ({ channelId: "0x01" as Hex, peer: "02" + "aa".repeat(32), expiryMs: BigInt(Date.now()) + 24n * HOUR }),
    cancelInvoice: async (h: Hex) => void status.set(h, "Cancelled"),
  } as unknown as FiberRpc;
  return { fiber, pay: (h: Hex) => void status.set(h, "Received") };
}

/**
 * A chain behind two RPC backends: "X" is up to date, "Y" is a few blocks behind (a public
 * endpoint behind a load balancer, or a node catching up). `backend` says which one answers.
 * Transactions are pending until `commit` puts them in a block; only committed ones are indexed.
 */
function chain() {
  const cells = new Map<string, ccc.Cell>();
  /** Cells and transactions backend Y has not seen yet. */
  const unseenByY = new Set<string>();
  const sent: ccc.Transaction[] = [];
  const blockOf = new Map<string, bigint>();
  const state = { backend: "X" as "X" | "Y", tip: 1000n, failSendOnUnknownInput: true };
  let n = 0;
  const knows = (k: string) => state.backend === "X" || !unseenByY.has(k);
  const known = () => sent.filter((t) => knows(t.hash()));
  const client = {
    getCell: async (op: ccc.OutPointLike) => cells.get(key(ccc.OutPoint.from(op))),
    getCellLive: async (op: ccc.OutPointLike) => {
      const k = key(ccc.OutPoint.from(op));
      const c = cells.get(k);
      // get_live_cell answers "unknown" for a cell the node has not seen: ccc returns undefined, as for "dead".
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
      // A node that has not seen an input cannot resolve the transaction.
      if (state.backend === "Y" && state.failSendOnUnknownInput && t.inputs.some((i) => unseenByY.has(key(i.previousOutput)))) {
        throw new Error("TransactionFailedToResolve: Resolve failed Unknown(OutPoint)");
      }
      if (!sent.some((x) => x.hash() === t.hash())) sent.push(t);
      if (state.backend === "Y") unseenByY.delete(t.hash());
      return t.hash();
    },
    /** The indexer: committed transactions only, as the answering backend knows them. */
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
  };
  const give = (capacity: bigint, type?: ccc.Script, amount = 0n, seenByY = true) => {
    const c = ccc.Cell.from({ outPoint: { txHash: hash(0xf000 + n++), index: 0 }, cellOutput: { capacity, lock: LSP_LOCK, type }, outputData: type ? ccc.numLeToBytes(amount, 16) : "0x" });
    cells.set(key(c.outPoint), c);
    if (!seenByY) unseenByY.add(key(c.outPoint));
    return c;
  };
  /** A transaction is mined at the tip. */
  const commit = (h: string) => void blockOf.set(h, state.tip);
  /** Some other transaction (another process with the LSP's key, a manual sweep) spends `input`, and is mined. */
  const spendElsewhere = (input: ccc.OutPointLike) => {
    const t = ccc.Transaction.from({ inputs: [{ previousOutput: input }], outputs: [{ lock: LSP_LOCK, capacity: 999n * CKB }], outputsData: ["0x"] });
    sent.push(t);
    commit(t.hash());
    return t.hash();
  };
  /** The LSP's wallet, as the backend answering now indexes it. */
  const signer = {
    client,
    getRecommendedAddressObj: async () => ({ script: LSP_LOCK }),
    async *findCells(filter: { script?: ccc.ScriptLike }) {
      const type = filter.script ? ccc.Script.from(filter.script).hash() : undefined;
      for (const c of cells.values()) {
        if ((c.cellOutput.type?.hash() ?? undefined) !== type) continue;
        if (await client.getCellLive(c.outPoint)) yield c;
      }
    },
    prepareTransaction: async (tx: ccc.Transaction) => tx,
    signTransaction: async (tx: ccc.Transaction) => tx,
  } as unknown as ccc.Signer;
  return { client: client as unknown as ccc.Client, signer, give, sent, state, unseenByY, commit, spendElsewhere };
}

/** Runs `fn` with the clock moved `ms` ahead. */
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
  const statePath = join(mkdtempSync(join(tmpdir(), "fcc-adv3-")), "state.json");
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

test("refuses: an RPC backend that is a few blocks behind making the LSP open a second claim cell for one payment (undefined is not 'spent'); control: an input really spent elsewhere, committed and buried, seen twice", async () => {
  const c = chain();
  // The LSP's wallet: A is the change of its previous transaction (backend Y has not seen that block yet), B is older.
  const a = c.give(1000n * CKB, undefined, 0n, false);
  c.give(1000n * CKB);
  const { lsp, node } = await lspWith(c);
  const { receiverId } = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(0x51)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
  node.pay(paymentHash);
  await lsp.tick(); // OPEN → HELD
  await lsp.tick(); // HELD → claim cell T1, sent through backend X
  const p = lsp.getPayment(paymentHash);
  assert.equal(p.state, "CELL_PENDING");
  const t1 = p.cell!.txHash;
  assert.ok(ccc.Transaction.fromBytes(p.cell!.signedTx!).inputs.some((i) => key(i.previousOutput) === key(a.outPoint)), "T1 spends A");
  c.unseenByY.add(t1); // relayed to X; Y has not got it in its pool yet

  // Y answers: it does not know T1, and calls T1's input "unknown" (undefined, like a dead cell).
  // That is no proof of anything: the LSP keeps T1, tries to send it again (Y cannot resolve it yet), and waits.
  c.state.backend = "Y";
  for (const ms of [0, 30_000, 61_000, 3_600_000]) {
    await later(ms, () => lsp.tick());
    assert.equal(p.state, "CELL_PENDING", `still waiting for T1 after ${ms} ms`);
    assert.equal(p.cell?.txHash, t1);
  }
  assert.equal(claimCellsFor(c.sent, paymentHash).length, 1, "no second claim cell");
  // Y catches up with A: T1 is sent again, now Y has it in its pool too.
  c.unseenByY.delete(key(a.outPoint));
  await lsp.tick();
  assert.equal(p.state, "CELL_PENDING");
  assert.equal((await c.client.getTransaction(t1))?.status, "pending");
  c.commit(t1);
  await lsp.tick();
  assert.equal(p.state, "CELL_LIVE");
  assert.equal(claimCellsFor(c.sent, paymentHash).length, 1, "one claim cell for the one payment");

  // Control: T1' can really never confirm — its input was spent by another transaction, committed
  // and 6 blocks deep. Given up only on the second sighting at least a minute after the first.
  const c2 = chain();
  const a2 = c2.give(1000n * CKB);
  c2.give(1000n * CKB);
  const second = await lspWith(c2);
  const r2 = second.lsp.register({ lock: lock("12"), hashAlgorithm: "ckb_hash", hashes: [hash(0x52)] });
  const pay2 = await second.lsp.requestInvoice({ receiverId: r2.receiverId, amount: 300n * CKB });
  second.node.pay(pay2.paymentHash);
  await second.lsp.tick();
  await second.lsp.tick();
  const q = second.lsp.getPayment(pay2.paymentHash);
  const t1b = q.cell!.txHash;
  const spentA = ccc.Transaction.fromBytes(q.cell!.signedTx!).inputs.some((i) => key(i.previousOutput) === key(a2.outPoint));
  assert.ok(spentA);
  c2.sent.splice(c2.sent.findIndex((t) => t.hash() === t1b), 1); // dropped from the pool
  const other = c2.spendElsewhere(a2.outPoint);
  // Committed but only 1 confirmation: wait (and do not resend a transaction that cannot go in).
  await second.lsp.tick();
  assert.equal(q.state, "CELL_PENDING");
  assert.equal(second.lsp.getPayment(pay2.paymentHash).cell?.conflict, undefined, "1 confirmation: not even a first sighting");
  c2.state.tip += 5n; // 6 confirmations
  await second.lsp.tick();
  assert.equal(q.state, "CELL_PENDING", "first sighting: not given up yet");
  assert.equal(second.lsp.getPayment(pay2.paymentHash).cell?.conflict?.txHash, other);
  await later(30_000, () => second.lsp.tick());
  assert.equal(q.state, "CELL_PENDING", "30 s later: still not");
  await later(61_000, () => second.lsp.tick());
  assert.equal(q.state, "HELD");
  assert.match(q.note ?? "", new RegExp(`can no longer confirm: an input was spent in ${other}`));
  await later(62_000, () => second.lsp.tick());
  assert.equal(q.state, "CELL_PENDING", "a new claim cell from the inputs that are left");
  assert.notEqual(q.cell!.txHash, t1b);
});

test("refuses: path B selling the LSP's CKB for EMB to anyone with EMB; it is fronted only for invoices a known payer (bounties) or the receiver itself (sales) asked for", async () => {
  const PAYER_KEY = "operator-payer-key";
  const c = chain();
  for (let i = 0; i < 8; i++) (c.give(1000n * CKB), c.give(500n * CKB, COIN, 1_000n * EMB));
  const { lsp, node } = await lspWith(c, { payerKeyHashes: [sha256(PAYER_KEY)] });
  // An EMB holder registers receivers of its own, no node, and asks for invoices anonymously: refused,
  // before a hash is used.
  const own = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(0x100), hash(0x101)], authHash: sha256("own") });
  await assert.rejects(lsp.requestInvoice({ receiverId: own.receiverId, amount: 144n * EMB, udt: COIN }), /known payer's key or the receiver's own token/);
  assert.equal(lsp.listPayments(own.receiverId, "own").free, 2, "no hash used");
  // A receiver with a node: an anonymous EMB invoice can be paid over a channel (path A), never on chain.
  const withNode = lsp.register({ lock: lock("13"), nodePubkey: "02" + "13".repeat(32), hashAlgorithm: "ckb_hash", hashes: [hash(0x110)] });
  const anon = await lsp.requestInvoice({ receiverId: withNode.receiverId, amount: 144n * EMB, udt: COIN });
  node.pay(anon.paymentHash);
  await lsp.tick(); // OPEN → HELD
  await later(30_000, () => lsp.tick()); // past T_wake: no claim cell, path A is still open
  assert.equal(lsp.getPayment(anon.paymentHash).state, "HELD");
  assert.equal(lsp.getPayment(anon.paymentHash).cell, undefined);
  await later(14 * 3_600_000, () => lsp.tick()); // path A has closed: the payment goes back
  assert.equal(lsp.getPayment(anon.paymentHash).state, "FAILED");
  assert.equal(claimCellsFor(c.sent, anon.paymentHash).length, 0);

  // Control: a bounty (the operator's payer key) and a sale (the receiver's own token) are fronted as before.
  const bounty = await lsp.requestInvoice({ receiverId: own.receiverId, amount: 300n * EMB, udt: COIN, token: PAYER_KEY });
  const sale = await lsp.requestInvoice({ receiverId: own.receiverId, amount: 250n * EMB, udt: COIN, token: "own" });
  node.pay(bounty.paymentHash);
  node.pay(sale.paymentHash);
  await lsp.tick();
  await lsp.tick();
  for (const h of [bounty.paymentHash, sale.paymentHash]) {
    const p = lsp.getPayment(h);
    assert.equal(p.state, "CELL_PENDING");
    assert.equal(BigInt(p.cell!.receiverCapacity), udtCellCapacity(lock("11"), COIN));
  }
});

test("refuses: locking out a receiver pruned after 90 idle days; it registers again with its pool from index 0 (its used hashes are skipped) and is paid", async () => {
  const PAYER_KEY = "operator-payer-key";
  const c = chain();
  for (let i = 0; i < 4; i++) (c.give(1000n * CKB), c.give(500n * CKB, COIN, 1_000n * EMB));
  const victim = lock("3c");
  const token = "victim-token";
  const authHash = sha256(token);
  const id = createHash("sha256").update(victim.hash()).update(authHash).digest("hex").slice(0, 32);
  const old = Date.now() - 100 * DAY;
  // The page derives its pool deterministically from the wallet's seed: h0, h1, h2, ...
  const pool = [hash(0xa0), hash(0xa1), hash(0xa2), hash(0xa3)];
  // A second player pruned by an older build (no record of its used hashes but its payment).
  const legacy = lock("3e");
  const legacyAuth = sha256("legacy-token");
  const legacyId = createHash("sha256").update(legacy.hash()).update(legacyAuth).digest("hex").slice(0, 32);
  const seed = {
    receivers: {
      [id]: { id, token: "", authHash, lock: { codeHash: victim.codeHash, hashType: victim.hashType, args: victim.args }, hashAlgorithm: "ckb_hash", hashes: { [pool[0]]: "used", [pool[1]]: "free" }, activeAtMs: old },
    },
    payments: {
      [pool[0]]: { paymentHash: pool[0], receiverId: id, amount: "30000000000", invoice: "i", state: "SETTLED", createdAtMs: old, history: [{ atMs: old, state: "SETTLED" }] },
      [hash(0xc0)]: { paymentHash: hash(0xc0), receiverId: legacyId, amount: "30000000000", invoice: "i", state: "SETTLED", createdAtMs: old, history: [{ atMs: old, state: "SETTLED" }] },
    },
  };
  const { lsp, node } = await lspWith(c, { payerKeyHashes: [sha256(PAYER_KEY)] }, seed);
  await lsp.tick(); // prunes the idle receiver; its used hash is kept as used
  assert.throws(() => lsp.listPayments(id, token), /unknown receiver/);
  // Its used hash stays single use for everybody else.
  assert.throws(() => lsp.register({ lock: lock("66"), hashAlgorithm: "ckb_hash", hashes: [pool[0]] }), /already registered/);
  assert.throws(() => lsp.register({ lock: victim, hashAlgorithm: "ckb_hash", hashes: [pool[0]], authHash: sha256("stranger") }), /already registered/);
  // The player comes back: the page registers (lock, auth hash) with the first batch of its pool.
  const again = lsp.register({ lock: victim, hashAlgorithm: "ckb_hash", hashes: pool, authHash });
  assert.equal(again.receiverId, id);
  const mine = lsp.listPayments(id, token);
  assert.equal(mine.free, 3, "h1..h3 free; h0 is its own used hash");
  assert.equal(mine.payments.length, 1, "its old payment is its own again");
  // The next bounty is paid, on a fresh hash.
  const { paymentHash } = await lsp.requestInvoice({ receiverId: id, amount: 300n * EMB, udt: COIN, token: PAYER_KEY });
  assert.notEqual(paymentHash, pool[0]);
  assert.ok(pool.includes(paymentHash));
  node.pay(paymentHash);
  await lsp.tick();
  await lsp.tick();
  assert.equal(lsp.getPayment(paymentHash).state, "CELL_PENDING", "a claim cell for the returning player");
  // A player pruned before used hashes were kept is let back in as well (its payments say which are its own).
  const back = lsp.register({ lock: legacy, hashAlgorithm: "ckb_hash", hashes: [hash(0xc0), hash(0xc1)], authHash: legacyAuth });
  assert.equal(back.receiverId, legacyId);
  assert.equal(lsp.listPayments(legacyId, "legacy-token").free, 1);
});

test("refuses: a stranger getting a victim's receiver pruned early, or registering the hashes of its settled payments after it is pruned", async () => {
  const c = chain();
  const victim = lock("3d");
  const authHash = sha256("victim-token-2");
  const { lsp } = await lspWith(c);
  const reg = lsp.register({ lock: victim, hashAlgorithm: "ckb_hash", hashes: [hash(0xb0), hash(0xb1)], authHash });
  // A stranger re-registering the same (lock, auth hash) only keeps it alive; another auth hash is another receiver.
  assert.equal(lsp.register({ lock: victim, hashAlgorithm: "ckb_hash", hashes: [hash(0xb9)], authHash }).token, "");
  const other = lsp.register({ lock: victim, hashAlgorithm: "ckb_hash", hashes: [hash(0xba)], authHash: sha256("stranger") });
  assert.notEqual(other.receiverId, reg.receiverId);
  await lsp.tick();
  assert.equal(lsp.listPayments(reg.receiverId, "victim-token-2").free, 2, "kept, with its own hashes only");
  // The hash a payment used stays single-use for everybody.
  await lsp.requestInvoice({ receiverId: reg.receiverId, amount: 300n * EMB, udt: COIN, token: "victim-token-2", paymentHash: hash(0xb1) });
  assert.throws(() => lsp.register({ lock: lock("66"), hashAlgorithm: "ckb_hash", hashes: [hash(0xb1)] }), /already registered/);
});

test("refuses: a stale cell in the LSP's wallet view (spent elsewhere, still 'live' to its client) keeping a payment rebuilding the same refused claim cell forever; control: once the spend is buried the transaction is given up, the stale cell forgotten, and the next build leaves it out and goes through", async () => {
  const c = chain();
  // S was spent by another wallet using the LSP's key (committed); this client's view (its cache) still calls it live.
  const s = c.give(1000n * CKB);
  c.give(1000n * CKB);
  c.give(1000n * CKB);
  const elsewhere = c.spendElsewhere(s.outPoint);
  const opHex = (op: ccc.OutPoint) => ccc.hexFrom(ccc.bytesConcat(op.txHash, ccc.numLeToBytes(op.index, 4)));
  const marked = new Set<string>();
  const client = c.client as unknown as Record<string, unknown>;
  const send = client.sendTransaction as (tx: ccc.TransactionLike) => Promise<string>;
  client.sendTransaction = async (tx: ccc.TransactionLike) => {
    const t = ccc.Transaction.from(tx);
    if (t.inputs.some((i) => key(i.previousOutput) === key(s.outPoint))) {
      throw new Error(`Client request error TransactionFailedToResolve: Resolve failed Dead(OutPoint(${opHex(s.outPoint)}))`);
    }
    return send(tx);
  };
  client.cache = { markUnusable: async (...ops: ccc.OutPointLike[]) => void ops.forEach((op) => marked.add(key(ccc.OutPoint.from(op)))), markUsable: async () => {} };
  // As ccc's cache does: the stale cell is offered (first) until it is marked unusable.
  const signer = c.signer as unknown as { findCells: (f: { script?: ccc.ScriptLike }) => AsyncGenerator<ccc.Cell> };
  const find = signer.findCells.bind(c.signer);
  signer.findCells = async function* (f: { script?: ccc.ScriptLike }) {
    if (!f.script && !marked.has(key(s.outPoint))) yield s;
    for await (const cell of find(f)) if (!marked.has(key(cell.outPoint))) yield cell;
  };

  const { lsp, node } = await lspWith(c);
  const { receiverId } = lsp.register({ lock: lock("13"), hashAlgorithm: "ckb_hash", hashes: [hash(0x53)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 300n * CKB });
  node.pay(paymentHash);
  await lsp.tick(); // OPEN → HELD
  await lsp.tick(); // HELD → a claim cell spending S, refused on its first send
  const p = lsp.getPayment(paymentHash);
  assert.equal(p.state, "CELL_PENDING", "a refusal alone drops nothing: the transaction may be in a pool");
  const t1 = p.cell!.txHash;
  assert.ok(ccc.Transaction.fromBytes(p.cell!.signedTx!).inputs.some((i) => key(i.previousOutput) === key(s.outPoint)));
  assert.equal(marked.size, 0, "nothing is marked unusable on a refusal");
  // The spend of S is not buried yet: kept, and sent again.
  await lsp.tick();
  assert.equal(p.cell?.txHash, t1);
  // Buried, and seen so twice a minute apart: given up, and S is forgotten.
  c.state.tip += 10n;
  await lsp.tick();
  assert.equal(p.cell?.txHash, t1, "one look is not enough");
  await later(61_000, () => lsp.tick());
  assert.equal(p.state, "HELD");
  assert.match(p.note ?? "", new RegExp(elsewhere));
  assert.ok(marked.has(key(s.outPoint)), "the stale cell is forgotten");
  // Control: the next build leaves S out and is accepted.
  await lsp.tick();
  assert.equal(p.state, "CELL_PENDING");
  assert.ok(!ccc.Transaction.fromBytes(p.cell!.signedTx!).inputs.some((i) => key(i.previousOutput) === key(s.outPoint)));
  assert.equal(claimCellsFor(c.sent, paymentHash).length, 1, "one claim cell reached the node");
});
