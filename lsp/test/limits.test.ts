/**
 * The limits on claim cells, tested against a stand-in for the Fiber node.
 * Each case stops at the decision "open a claim cell or wait", so no chain
 * is needed.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ccc } from "../src/ccc.js";
import { CKB } from "../src/claim.js";
import type { FiberRpc, Hex, InvoiceStatus } from "../src/fiber.js";
import { AsyncReceiveLsp, type LspConfig } from "../src/lsp.js";

const HOUR = 3_600_000n;
const lock = (byte: string) =>
  ccc.Script.from({
    codeHash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8",
    hashType: "type",
    args: "0x" + byte.repeat(20),
  });
const hash = (n: number) => ("0x" + n.toString(16).padStart(64, "0")) as Hex;

/** A node that holds every invoice it issued, all arriving through `peer`. */
function fakeNode(peer = "02" + "aa".repeat(32)) {
  const status = new Map<Hex, InvoiceStatus>();
  const cancelled: Hex[] = [];
  const fiber = {
    nodeInfo: async () => ({ pubkey: "02" + "11".repeat(32), version: "test", commit_hash: "", addresses: [] }),
    newHoldInvoice: async (p: { paymentHash: Hex }) => {
      status.set(p.paymentHash, "Received");
      return { invoice_address: `invoice-${p.paymentHash}` };
    },
    invoiceStatus: async (h: Hex) => status.get(h) ?? "Open",
    incomingTlc: async () => ({ channelId: "0x01" as Hex, peer, expiryMs: BigInt(Date.now()) + 24n * HOUR }),
    cancelInvoice: async (h: Hex) => {
      cancelled.push(h);
      status.set(h, "Cancelled");
    },
  } as unknown as FiberRpc;
  return { fiber, cancelled, peer };
}

async function lspWith(overrides: Partial<LspConfig>, seed?: object) {
  const statePath = join(mkdtempSync(join(tmpdir(), "fcc-")), "state.json");
  if (seed) {
    writeFileSync(statePath, JSON.stringify(seed));
  }
  const node = fakeNode();
  const lsp = new AsyncReceiveLsp({
    fiber: node.fiber,
    client: {} as ccc.Client,
    signer: { getRecommendedAddressObj: async () => ({ script: lock("22") }) } as unknown as ccc.Signer,
    deployment: { txHash: hash(1), index: 0, codeHash: hash(2) },
    statePath,
    currency: "Fibt",
    feePathA: { base: 0n, ppm: 1000n },
    feePathB: { base: 1n * CKB, ppm: 1000n },
    dFinalMs: 24n * HOUR,
    dMinMs: 3n * HOUR,
    dRandMs: 4n * HOUR,
    dFwdMs: 4n * HOUR,
    deltaSettleMs: 4n * HOUR,
    tWakeMs: 0n,
    wMinMs: 6n * HOUR,
    deltaMarginMs: 1n * HOUR,
    invoiceExpirySeconds: 3600n,
    wake: async () => {},
    ...overrides,
  });
  await lsp.init();
  return { lsp, node };
}

/** One held payment for a fresh receiver; returns it after two ticks. */
async function hold(lsp: AsyncReceiveLsp, n: number, amount = 300n * CKB) {
  const { receiverId } = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(n)] });
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount });
  await lsp.tick();
  await lsp.tick();
  return lsp.getPayment(paymentHash)!;
}

/** State with one claim cell already live for a payment that came through `peer`. */
const liveCell = (peer: string, receiverId = "other") => ({
  receivers: {
    [receiverId]: { id: receiverId, token: "t", lock: { codeHash: lock("33").codeHash, hashType: "type", args: lock("33").args }, hashAlgorithm: "ckb_hash", hashes: { [hash(900)]: "used" } },
  },
  payments: {
    [hash(900)]: {
      paymentHash: hash(900), receiverId, amount: "30000000000", invoice: "i", state: "CLAIMED", createdAtMs: 1, upstreamPeer: peer, history: [],
      // CLAIMED without a preimage never advances, which keeps the cell counted.
      cell: { txHash: hash(901), index: 0, args: "0x", capacity: (300n * CKB).toString(), receiverCapacity: "0", change: "0", expirySeconds: "0" },
    },
  },
});

test("the node's own figures are used for expiry and upstream peer", async () => {
  const { lsp, node } = await lspWith({ maxExposure: 0n });
  const payment = await hold(lsp, 1);
  assert.equal(payment.upstreamPeer, node.peer);
  assert.ok(payment.eInMs! > Date.now() + Number(23n * HOUR));
});

test("a payment over the per-peer limit waits; one through another peer would not", async () => {
  const peer = fakeNode().peer;
  const same = await lspWith({ maxExposurePerPeer: 500n * CKB }, liveCell(peer));
  const waiting = await hold(same.lsp, 2);
  assert.equal(waiting.state, "HELD");
  assert.match(waiting.note ?? "", /limit for the peer/);
  assert.equal(same.lsp.exposureThroughPeer(peer), 300n * CKB);

  // The same exposure, but through a different peer, does not count.
  const other = await lspWith({ maxExposurePerPeer: 500n * CKB, maxExposure: 0n }, liveCell("03" + "bb".repeat(32)));
  const next = await hold(other.lsp, 3);
  assert.match(next.note ?? "", /total limit/, "it got past the per-peer check and stopped at the next one");
});

test("the number of open cells is limited, in total and per receiver", async () => {
  const total = await lspWith({ maxCells: 1 }, liveCell("x"));
  assert.match((await hold(total.lsp, 4)).note ?? "", /as many claim cells open as it allows/);
  const perReceiver = await lspWith({ maxCellsPerReceiver: 0 });
  assert.match((await hold(perReceiver.lsp, 5)).note ?? "", /this receiver has as many/);
});

test("no claim cell is opened while a health check fails", async () => {
  const { lsp } = await lspWith({
    healthChecks: [async () => {}, async () => { throw new Error("the watchtower is not answering"); }],
  });
  const payment = await hold(lsp, 6);
  assert.equal(payment.state, "HELD");
  assert.equal(payment.cell, undefined);
  assert.match(payment.note ?? "", /not opening claim cells \(the watchtower is not answering\)/);
});

test("a payment too small for a claim cell is returned, not held", async () => {
  const { lsp, node } = await lspWith({ minPathBAmount: 500n * CKB });
  const payment = await hold(lsp, 7);
  assert.equal(payment.state, "FAILED");
  assert.deepEqual(node.cancelled, [payment.paymentHash]);
});

test("a waiting payment is returned once its claim window has closed", async () => {
  const { lsp, node } = await lspWith({ maxExposure: 0n });
  const payment = await hold(lsp, 8);
  assert.equal(payment.state, "HELD");
  payment.eInMs = Date.now() + Number(5n * HOUR); // too late for a 6-hour window plus margins
  await lsp.tick();
  assert.equal(payment.state, "FAILED");
  assert.deepEqual(node.cancelled, [payment.paymentHash]);
});

// --------------------------------------------------------------------- batch

const MINUTE = 60_000n;
const batchPolicy = { maxWaitMs: 2n * HOUR, maxCount: 4, claimWindowMs: 8n * HOUR };

/**
 * A batching receiver with `amounts` held. `maxExposure: 0` stops every case
 * at the decision to open a cell: the note "total limit" on the oldest
 * payment means the batch was due and large enough to go on chain.
 */
async function holdBatch(amounts: bigint[], overrides: Partial<LspConfig> = {}, first = 100) {
  const made = await lspWith({ batch: batchPolicy, maxExposure: 0n, ...overrides });
  const { lsp } = made;
  const { receiverId, token } = lsp.register({
    lock: lock("11"),
    hashAlgorithm: "ckb_hash",
    hashes: amounts.map((_, i) => hash(first + i)),
    batching: true,
  });
  const payments = [];
  const base = Date.now() - 1000;
  for (const amount of amounts) {
    const { paymentHash } = await lsp.requestInvoice({ receiverId, amount });
    await lsp.tick();
    payments.push(lsp.getPayment(paymentHash)!);
    payments.at(-1)!.heldAtMs = base + payments.length; // a fixed order, oldest first
  }
  await lsp.tick();
  return { ...made, receiverId, token, payments };
}
const DUE = /total limit/;

test("held payments of a batching receiver wait until the batch is due", async () => {
  const { lsp, payments, receiverId, token } = await holdBatch([30n * CKB, 30n * CKB, 30n * CKB]);
  assert.deepEqual(payments.map((p) => [p.state, p.note, p.cell]), Array(3).fill(["HELD", undefined, undefined]));
  // The receiver asks for it: three payments of 30 CKB, none of which could
  // be paid on chain alone, are due together.
  assert.deepEqual(lsp.flush(receiverId, token), { held: 3 });
  await lsp.tick();
  assert.match(payments[0].note ?? "", DUE);
  assert.equal(payments[1].note, undefined, "only the oldest payment drives the batch");
});

test("a batch is due at its size limit, its amount, its age, or its deadline", async () => {
  const full = await holdBatch([30n * CKB, 30n * CKB, 30n * CKB, 30n * CKB]);
  assert.match(full.payments[0].note ?? "", DUE, "maxCount reached");

  const rich = await holdBatch([40n * CKB, 40n * CKB], { batch: { ...batchPolicy, flushAmount: 70n * CKB } });
  assert.match(rich.payments[0].note ?? "", DUE, "flushAmount reached");
  const poor = await holdBatch([40n * CKB, 40n * CKB], { batch: { ...batchPolicy, flushAmount: 90n * CKB } });
  assert.equal(poor.payments[0].note, undefined, "flushAmount not reached");

  const old = await holdBatch([40n * CKB, 40n * CKB]);
  old.payments[0].heldAtMs = Date.now() - Number(2n * HOUR + MINUTE);
  await old.lsp.tick();
  assert.match(old.payments[0].note ?? "", DUE, "maxWaitMs passed");

  // Δ_settle 4 h, Δ_margin 1 h, claim window 8 h: flushed once any member's
  // incoming TLC has less than 13 hours left.
  const late = await holdBatch([40n * CKB, 40n * CKB]);
  late.payments[1].eInMs = Date.now() + Number(13n * HOUR - MINUTE);
  await late.lsp.tick();
  assert.match(late.payments[0].note ?? "", DUE, "the earliest member is close to its deadline");
});

test("a batch below the on-chain minimum waits, and each member is returned at its own deadline", async () => {
  const { lsp, node, payments, receiverId, token } = await holdBatch([30n * CKB, 20n * CKB]);
  lsp.flush(receiverId, token);
  await lsp.tick();
  assert.match(payments[0].note ?? "", /below the smallest amount/);
  assert.equal(payments[0].state, "HELD");
  // The first one runs out of time: W_min 6 h + margin 1 h + Δ_settle 4 h.
  payments[0].eInMs = Date.now() + Number(11n * HOUR - MINUTE);
  await lsp.tick();
  assert.equal(payments[0].state, "FAILED");
  assert.equal(payments[1].state, "HELD");
  assert.deepEqual(node.cancelled, [payments[0].paymentHash]);
});

test("a payment being forwarded over a channel is left out of the batch", async () => {
  const { lsp, payments, receiverId, token } = await holdBatch([40n * CKB, 40n * CKB, 40n * CKB]);
  // Path A has taken the oldest payment; the batch is the other two.
  payments[0].state = "FORWARDING";
  lsp.flush(receiverId, token);
  await lsp.tick().catch(() => undefined);
  assert.match(payments[1].note ?? "", DUE);
  assert.equal(payments[0].cell, undefined);
});

test("batching is opt-in, and needs an LSP that offers it", async () => {
  const { lsp } = await lspWith({});
  assert.throws(() => lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(200)], batching: true }), /does not batch/);
  const plain = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(201)] });
  assert.throws(() => lsp.flush(plain.receiverId, plain.token), /does not batch/);
  // Without the opt-in a small payment is returned, as before.
  const { lsp: offering, node } = await lspWith({ batch: batchPolicy });
  const payment = await hold(offering, 202, 30n * CKB);
  assert.equal(payment.state, "FAILED");
  assert.deepEqual(node.cancelled, [payment.paymentHash]);
});

test("a batch cell counts once as a cell, and each payment for its own share", async () => {
  const share = (n: number, amount: bigint, capacityShare: bigint, peer: string) => ({
    paymentHash: hash(n), receiverId: "other", amount: amount.toString(), invoice: "i", state: "CLAIMED", createdAtMs: 1, upstreamPeer: peer, history: [],
    cell: { txHash: hash(901), index: 0, args: "0x", capacity: (300n * CKB).toString(), receiverCapacity: "0", change: "0", expirySeconds: "0", batch: [hash(900), hash(902)], share: capacityShare.toString() },
  });
  const seed = {
    receivers: { other: { id: "other", token: "t", lock: { codeHash: lock("33").codeHash, hashType: "type", args: lock("33").args }, hashAlgorithm: "ckb_hash", hashes: {} } },
    payments: { [hash(900)]: share(900, 200n * CKB, 200n * CKB, "peer-a"), [hash(902)]: share(902, 100n * CKB, 100n * CKB, "peer-b") },
  };
  const { lsp } = await lspWith({ maxCells: 2 }, seed);
  assert.equal(lsp.exposure(), 300n * CKB);
  assert.equal(lsp.exposureThroughPeer("peer-a"), 200n * CKB);
  assert.equal(lsp.exposureThroughPeer("peer-b"), 100n * CKB);
  // One cell is open, not two: a second cell is still allowed, so the payment
  // gets past the limits and on to building the cell, which this stand-in
  // client cannot do.
  const next = await hold(lsp, 903);
  assert.equal(next.note, undefined);
  const { lsp: capped } = await lspWith({ maxCells: 1 }, seed);
  assert.match((await hold(capped, 904)).note ?? "", /as many claim cells open as it allows/);
});

test("a payment the node settled by itself still ends as settled", async () => {
  const seed = liveCell("x");
  (seed.payments[hash(900)] as Record<string, unknown>).preimage = hash(7);
  const { lsp, node } = await lspWith({}, seed);
  Object.assign(node.fiber, {
    settleInvoice: async () => {
      throw new Error("settle_invoice: Invoice is already paid");
    },
    invoiceStatus: async () => "Paid",
  });
  await lsp.tick();
  assert.equal(lsp.getPayment(hash(900))!.state, "SETTLED");
});
