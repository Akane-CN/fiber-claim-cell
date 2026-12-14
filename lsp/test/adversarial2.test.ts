/**
 * Second adversarial round against the LSP's public methods, with a stand-in Fiber node.
 * "VULN: ..." tests show an attack that works today (they assert the bad outcome);
 * "refuses: ..." tests show an attack that is turned away.
 *
 *   npx tsx --test test/adversarial2.test.ts
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, statSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { ccc } from "../src/ccc.js";
import { CKB } from "../src/claim.js";
import type { FiberRpc, Hex, InvoiceStatus } from "../src/fiber.js";
import { AsyncReceiveLsp, LspError, type LspConfig } from "../src/lsp.js";
import { createLspServer } from "../src/server.js";

const HOUR = 3_600_000n;
const SECP = "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8";
const lock = (byte: string, argsBytes = 20) => ccc.Script.from({ codeHash: SECP, hashType: "type", args: "0x" + byte.repeat(argsBytes) });
const hash = (n: number) => ("0x" + n.toString(16).padStart(64, "0")) as Hex;
const sha256 = (s: string) => ("0x" + createHash("sha256").update(s).digest("hex")) as Hex;
const COIN = ccc.Script.from({ codeHash: "0x" + "c0".repeat(32), hashType: "type", args: "0x" + "c1".repeat(32) });
const LSP_NODE = "02" + "11".repeat(32);
const ATTACKER_NODE = "03" + "66".repeat(32);
const refused = (p: Promise<unknown> | (() => unknown)) =>
  Promise.resolve()
    .then(() => (typeof p === "function" ? p() : p))
    .then(() => "ok", (e: Error) => (e instanceof LspError ? e.message : `non-LspError: ${e.message}`));

/** A node that holds what it is paid, forwards what it is told to, and parses invoices from a book. */
function fakeNode() {
  const status = new Map<Hex, InvoiceStatus>();
  const issued: Hex[] = [];
  const forwarded: string[] = [];
  const book = new Map<string, { payee: string; hash: Hex; amount: bigint; udt?: string }>();
  const fiber = {
    nodeInfo: async () => ({ pubkey: LSP_NODE, version: "test", commit_hash: "", addresses: [] }),
    newHoldInvoice: async (p: { paymentHash: Hex }) => {
      status.set(p.paymentHash, "Open");
      issued.push(p.paymentHash);
      return { invoice_address: `invoice-${p.paymentHash}` };
    },
    invoiceStatus: async (h: Hex) => status.get(h) ?? "Open",
    incomingTlc: async () => ({ channelId: "0x01" as Hex, peer: "02" + "aa".repeat(32), expiryMs: BigInt(Date.now()) + 24n * HOUR }),
    cancelInvoice: async (h: Hex) => void status.set(h, "Cancelled"),
    parseInvoice: async (inv: string) => {
      const p = book.get(inv);
      if (!p) throw new Error("parse_invoice: bad invoice");
      return { invoice: { amount: "0x" + p.amount.toString(16), data: { payment_hash: p.hash, attrs: [{ payee_public_key: p.payee }, ...(p.udt ? [{ udt_script: p.udt }] : [])] } } };
    },
    sendPayment: async (p: { invoice: string }) => (forwarded.push(p.invoice), { status: "Inflight" }),
  } as unknown as FiberRpc;
  const pay = (h: Hex) => void status.set(h, "Received");
  const expireAll = () => issued.forEach((h) => status.get(h) === "Open" && status.set(h, "Expired"));
  return { fiber, issued, forwarded, book, pay, expireAll };
}

async function lspWith(overrides: Partial<LspConfig> = {}) {
  const statePath = join(mkdtempSync(join(tmpdir(), "fcc-adv2-")), "state.json");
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
    dMinMs: 160n * 60_000n,
    dRandMs: 4n * HOUR,
    dFwdMs: 4n * HOUR,
    deltaSettleMs: 4n * HOUR,
    tWakeMs: 20_000n,
    wMinMs: 6n * HOUR,
    deltaMarginMs: 1n * HOUR,
    invoiceExpirySeconds: 3600n,
    // As operator/lsp.ts configures it: the coin at 1 per CKB, and no exposure limits.
    udts: [{ name: "EMB", script: COIN, cellDeps: [], unitsPerCkb: 100_000_000n }],
    wake: async () => {},
    ...overrides,
  });
  await lsp.init();
  return { lsp, node, statePath };
}

const servers: { close: () => void }[] = [];
after(() => servers.forEach((s) => s.close()));

test("VULN: a stranger registers a receiver for someone else's lock with the stranger's own node; a payment meant for that lock goes down path A to the stranger", async () => {
  const PAYER_KEY = "operator-payer-key";
  const { lsp, node } = await lspWith({ payerKeyHashes: [sha256(PAYER_KEY)] });
  const victimLock = lock("3c"); // public: it is in every transaction the victim made
  const token = "stranger-token";
  // No signature, no proof of the lock: register() takes the lock on the caller's word (RFC 0001 says "signed with its own key").
  const { receiverId } = lsp.register({ lock: victimLock, nodePubkey: ATTACKER_NODE, hashAlgorithm: "ckb_hash", hashes: [hash(0x10)], authHash: sha256(token) });
  // A payer that pays "whoever registered this lock" (Embers' bounty: receiver id = sha256(lock hash ‖ auth hash)).
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 1000n * CKB, token: PAYER_KEY, udt: COIN });
  node.pay(paymentHash);
  await lsp.tick();
  assert.equal(lsp.getPayment(paymentHash).state, "HELD");
  node.book.set("stranger-invoice", { payee: ATTACKER_NODE, hash: paymentHash, amount: 990n * CKB, udt: ccc.hexFrom(COIN.toBytes()) });
  await lsp.receive(receiverId, token, paymentHash, "stranger-invoice");
  assert.deepEqual(node.forwarded, ["stranger-invoice"], "forwarded to the stranger's node");
  assert.equal(lsp.paymentOwner(paymentHash).lockHash, victimLock.hash(), "and lsp_async_payment_owner vouches for it as the victim's");
});

test("refuses: a stranger re-registering the victim's own receiver (same lock and auth hash) to change its node or add hashes", async () => {
  const { lsp } = await lspWith();
  const v = lsp.register({ lock: lock("11"), nodePubkey: "02" + "77".repeat(32), hashAlgorithm: "ckb_hash", hashes: [hash(0x20)], authHash: sha256("victim") });
  const again = lsp.register({ lock: lock("11"), nodePubkey: ATTACKER_NODE, hashAlgorithm: "ckb_hash", hashes: [hash(0x21)], authHash: sha256("victim") });
  assert.equal(again.receiverId, v.receiverId);
  assert.equal(again.token, "");
  const p = await lsp.requestInvoice({ receiverId: v.receiverId, amount: 100n * CKB });
  assert.equal(p.paymentHash, hash(0x20));
  assert.match(await refused(lsp.requestInvoice({ receiverId: v.receiverId, amount: 100n * CKB })), /no unused payment hashes/);
});

test("refuses: a receiver with a fat lock making the LSP front any amount of CKB on path B, sold at 1 coin per CKB", async () => {
  const { lsp, node } = await lspWith();
  // A lock with 20 kB of args (a lock of the attacker's own that ignores the padding) is refused at registration.
  assert.match(await refused(() => lsp.register({ lock: lock("ab", 20_000), hashAlgorithm: "ckb_hash", hashes: [hash(0x30)], authHash: sha256("fat-token") })), /lock args must be at most 64 bytes/);
  assert.match(await refused(() => lsp.register({ lock: lock("ab", 65), hashAlgorithm: "ckb_hash", hashes: [hash(0x30)], authHash: sha256("fat-token") })), /at most 64 bytes/);
  // A receiver registered before the cap (an older state file) is not fronted more than maxFrontedCapacity either.
  const token = "fat-token";
  const { receiverId } = lsp.register({ lock: lock("ab", 64), hashAlgorithm: "ckb_hash", hashes: [hash(0x30)], authHash: sha256(token) });
  (lsp as unknown as { state: { receivers: Record<string, { lock: { args: string } }> } }).state.receivers[receiverId].lock.args = lock("ab", 20_000).args;
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 30_000n * CKB, token, udt: COIN });
  node.pay(paymentHash);
  let funded: ccc.Transaction | undefined;
  (lsp as unknown as { config: LspConfig }).config.signer = {
    getRecommendedAddressObj: async () => ({ script: lock("22") }),
    signTransaction: async (tx: ccc.Transaction) => {
      funded = tx;
      throw new Error("stop before broadcast");
    },
  } as unknown as ccc.Signer;
  await lsp.tick(); // OPEN → HELD
  await lsp.tick(); // HELD: path B is closed to it, and it has no node for path A
  assert.equal(funded, undefined, "no claim cell is built");
  assert.equal(lsp.getPayment(paymentHash).state, "FAILED", "the payment goes back to the payer");
});

test("refuses: a registration storing ~64 kB of lock args and wake endpoint; idle receivers are dropped", async () => {
  const { lsp, statePath } = await lspWith();
  const call = async (params: unknown) => {
    const server = createLspServer(lsp, { registrationsPerClientPerHour: 0 });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    servers.push(server);
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    return (await (await fetch(url, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "lsp_async_register", params }) })).json()) as { result?: unknown; error?: { message: string } };
  };
  const before = statSync(statePath, { throwIfNoEntry: false })?.size ?? 0;
  for (let i = 0; i < 5; i++) {
    const r = await call({ lock: { codeHash: SECP, hashType: "type", args: "0x" + (i + 16).toString(16).repeat(14_000) }, hash_algorithm: "ckb_hash", hashes: [hash(0x4000 + i)] });
    assert.match(r.error?.message ?? "", /lock args/);
    const w = await call({ lock: { codeHash: SECP, hashType: "type", args: "0x" + "11".repeat(20) }, wake_endpoint: "x".repeat(30_000), hash_algorithm: "ckb_hash", hashes: [hash(0x4000 + i)] });
    assert.match(w.error?.message ?? "", /wake_endpoint/);
  }
  assert.equal((statSync(statePath, { throwIfNoEntry: false })?.size ?? 0) - before, 0, "nothing stored");

  // Idle receivers are dropped after 90 days; one with a payment in progress, or recent activity, is kept.
  const idle = lsp.register({ lock: lock("31"), hashAlgorithm: "ckb_hash", hashes: [hash(0x4100)], authHash: sha256("idle") });
  const paying = lsp.register({ lock: lock("32"), hashAlgorithm: "ckb_hash", hashes: [hash(0x4200)], authHash: sha256("paying") });
  const back = lsp.register({ lock: lock("33"), hashAlgorithm: "ckb_hash", hashes: [hash(0x4300)], authHash: sha256("back") });
  await lsp.requestInvoice({ receiverId: paying.receiverId, amount: 10n * CKB, token: "paying" }); // stays OPEN
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 80 * 86_400_000;
    lsp.listPayments(back.receiverId, "back"); // its own page comes back
    Date.now = () => realNow() + 91 * 86_400_000;
    await lsp.tick();
  } finally {
    Date.now = realNow;
  }
  const ids = Object.keys((lsp as unknown as { state: { receivers: Record<string, unknown> } }).state.receivers);
  assert.ok(!ids.includes(idle.receiverId), "the idle receiver is dropped");
  assert.ok(ids.includes(paying.receiverId), "a receiver with a payment in progress is kept");
  assert.ok(ids.includes(back.receiverId), "a receiver active in the last 90 days is kept");
});

test("refuses: anyone who sees a seller's invoice learning the seller's receiver id, or burning its free hashes without end", async () => {
  const { lsp, node } = await lspWith();
  const token = "seller-token";
  const hashes = Array.from({ length: 64 }, (_, i) => hash(0x5000 + i));
  const { receiverId } = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes, authHash: sha256(token) });
  // The seller's page asks for an invoice for a sale; the board publishes it (POST /locked).
  const sale = await lsp.requestInvoice({ receiverId, amount: 250n * CKB, token, udt: COIN });
  const owner = lsp.paymentOwner(sale.paymentHash);
  assert.equal(owner.lockHash, lock("11").hash());
  assert.equal("receiverId" in owner, false, "payment_owner names the lock, not the receiver id");
  // A receiver id learned some other way: anonymous invoices are 16 a day at most.
  let made = 0;
  for (let round = 0; round < 16; round++) {
    for (let i = 0; i < 4; i++) if ((await refused(lsp.requestInvoice({ receiverId, amount: 1n * CKB }))) === "ok") made++;
    node.expireAll();
    await lsp.tick();
  }
  assert.equal(made, 16);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n * CKB })), /today's invoices/);
  assert.equal(lsp.listPayments(receiverId, token).free, 64 - 1 - 16, "most hashes are left");
  // The seller's own page and known payers are not held to it.
  assert.equal(await refused(lsp.requestInvoice({ receiverId, amount: 1000n * CKB, token })), "ok");
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 86_400_000 + 1000;
    assert.equal(await refused(lsp.requestInvoice({ receiverId, amount: 1n * CKB })), "ok", "the next day the budget is back");
  } finally {
    Date.now = realNow;
  }
});

test("request_invoice on a chosen hash: only with the receiver's own token or a known payer key, and only an unused hash of its own", async () => {
  const PAYER_KEY = "operator-payer-key";
  const { lsp, node } = await lspWith({ payerKeyHashes: [sha256(PAYER_KEY)] });
  const token = "own-token";
  const { receiverId } = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(0x60), hash(0x61), hash(0x62)], authHash: sha256(token) });
  const other = lsp.register({ lock: lock("12"), hashAlgorithm: "ckb_hash", hashes: [hash(0x70)], authHash: sha256("other") });
  // The receiver's own page picks its hash.
  const got = await lsp.requestInvoice({ receiverId, amount: 100n * CKB, token, paymentHash: hash(0x62) });
  assert.equal(got.paymentHash, hash(0x62));
  assert.deepEqual(node.issued, [hash(0x62)]);
  // Nobody (an anonymous caller), or an unknown token, may not choose.
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, paymentHash: hash(0x61) })), /only the receiver itself/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token: "stranger", paymentHash: hash(0x61) })), /bad token/);
  // A known payer key may (a bounty pinned on chain), but only an unused hash of this receiver.
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token: PAYER_KEY, paymentHash: hash(0x70) })), /not an unused hash of this receiver/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token: PAYER_KEY, paymentHash: hash(0x62) })), /not an unused hash of this receiver/);
  const byPayer = await lsp.requestInvoice({ receiverId, amount: 100n * CKB, token: PAYER_KEY, paymentHash: hash(0x60) });
  assert.equal(byPayer.paymentHash, hash(0x60));
  assert.deepEqual(node.issued, [hash(0x62), hash(0x60)]);
  // Unknown, another receiver's, used, or malformed hashes are refused.
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token, paymentHash: hash(0x99) })), /not an unused hash of this receiver/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token, paymentHash: hash(0x70) })), /not an unused hash of this receiver/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token, paymentHash: hash(0x62) })), /not an unused hash of this receiver/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 100n * CKB, token, paymentHash: "0x62" as Hex })), /32 bytes/);
  assert.deepEqual(node.issued, [hash(0x62), hash(0x60)], "no other invoice was made");
  assert.equal(lsp.listPayments(receiverId, token).free, 1, "no other hash was burned");
  assert.equal(lsp.listPayments(other.receiverId, "other").free, 1);
  // Over JSON-RPC: payment_hash with the receiver's bearer token.
  const server = createLspServer(lsp);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  servers.push(server);
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const rpc = async (params: unknown, bearer?: string) =>
    (await (await fetch(url, { method: "POST", headers: bearer ? { authorization: `Bearer ${bearer}` } : {}, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "lsp_async_request_invoice", params }) })).json()) as { result?: { paymentHash: string }; error?: { message: string } };
  assert.match((await rpc({ receiver_id: receiverId, amount: "100", payment_hash: hash(0x61) })).error?.message ?? "", /only the receiver itself/);
  assert.equal((await rpc({ receiver_id: receiverId, amount: "100", payment_hash: hash(0x61) }, token)).result?.paymentHash, hash(0x61));
});
