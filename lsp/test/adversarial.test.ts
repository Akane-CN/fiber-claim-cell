/**
 * Abuse of the LSP's public methods, against a stand-in for the Fiber node.
 * Tests named "refuses: ..." are regression tests for problems an adversarial review found;
 * the others show a defence holding.
 *
 *   npx tsx --test test/adversarial.test.ts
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
const U128_MAX = (1n << 128n) - 1n;
const lock = (byte: string) =>
  ccc.Script.from({ codeHash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8", hashType: "type", args: "0x" + byte.repeat(20) });
const hash = (n: number) => ("0x" + n.toString(16).padStart(64, "0")) as Hex;

/** A node whose invoices stay Open until a test expires them; it refuses amounts beyond u128 as fnn does. */
function fakeNode() {
  const status = new Map<Hex, InvoiceStatus>();
  const issued: Hex[] = [];
  const expiry = new Map<Hex, bigint>();
  let refuse = false;
  const fiber = {
    nodeInfo: async () => ({ pubkey: "02" + "11".repeat(32), version: "test", commit_hash: "", addresses: [] }),
    newHoldInvoice: async (p: { paymentHash: Hex; amount: bigint; expirySeconds: bigint }) => {
      if (p.amount > U128_MAX) throw new Error("new_invoice: Invalid params: number too large to fit in target type");
      if (refuse) throw new Error("new_invoice: node is unhappy");
      status.set(p.paymentHash, "Open");
      expiry.set(p.paymentHash, p.expirySeconds);
      issued.push(p.paymentHash);
      return { invoice_address: `invoice-${p.paymentHash}` };
    },
    invoiceStatus: async (h: Hex) => status.get(h) ?? "Open",
    incomingTlc: async () => undefined,
    cancelInvoice: async (h: Hex) => void status.set(h, "Cancelled"),
  } as unknown as FiberRpc;
  const expireAll = () => issued.forEach((h) => status.get(h) === "Open" && status.set(h, "Expired"));
  return { fiber, issued, expireAll, expiry, refuseAll: (v: boolean) => void (refuse = v) };
}

async function lspWith(overrides: Partial<LspConfig> = {}) {
  const statePath = join(mkdtempSync(join(tmpdir(), "fcc-adv-")), "state.json");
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
  return { lsp, node, statePath };
}

const sha256 = (s: string) => ("0x" + createHash("sha256").update(s).digest("hex")) as Hex;
const VICTIM_TOKEN = "victim-token";
const PAYER_KEY = "operator-payer-key";

/** The victim: a receiver with 64 hashes, registered with an auth hash as the Embers page does. */
function victim(lsp: AsyncReceiveLsp, base = 0x1000) {
  const hashes = Array.from({ length: 64 }, (_, i) => hash(base + i));
  const authHash = sha256(VICTIM_TOKEN);
  const { receiverId } = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes, authHash });
  return { receiverId, hashes, token: VICTIM_TOKEN };
}
const refused = (p: Promise<unknown> | (() => unknown)) =>
  Promise.resolve()
    .then(() => (typeof p === "function" ? p() : p))
    .then(() => "ok", (e: Error) => (e instanceof LspError ? e.message : `non-LspError: ${e.message}`));

const servers: { close: () => void }[] = [];
after(() => servers.forEach((s) => s.close()));
async function http(lsp: AsyncReceiveLsp) {
  const server = createLspServer(lsp);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  servers.push(server);
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return async (method: string, params: unknown, token?: string) => {
    const r = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return (await r.json()) as { result?: any; error?: { code: number; message: string } };
  };
}

test("refuses: a stranger filling a receiver's open-invoice cap; the receiver and known payers keep the full cap", async () => {
  const { lsp, node } = await lspWith({ payerKeyHashes: [sha256(PAYER_KEY)] });
  const { receiverId, token } = victim(lsp);
  // Anonymous requests: 4 at most per receiver, and their invoices expire in 10 minutes.
  for (let i = 0; i < 4; i++) await lsp.requestInvoice({ receiverId, amount: 1n, description: "spam" });
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n })), /unauthenticated payers/);
  assert.ok(node.issued.every((h) => node.expiry.get(h) === 600n), "anonymous invoices expire after 600 s");
  // A wrong token is refused outright, not treated as anonymous.
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n, token: "guess" })), /bad token/);
  // The operator (payer key) and the receiver's own page still get invoices, with the normal expiry.
  const bounty = await lsp.requestInvoice({ receiverId, amount: 1000n * CKB, token: PAYER_KEY });
  assert.equal(node.expiry.get(bounty.paymentHash), 3600n);
  const sale = await lsp.requestInvoice({ receiverId, amount: 250n * CKB, token });
  assert.equal(node.expiry.get(sale.paymentHash), 3600n);
  // Authenticated requests may use the whole cap of 32 (4 anonymous + 28 authenticated).
  for (let i = 0; i < 26; i++) await lsp.requestInvoice({ receiverId, amount: 1n * CKB, token });
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n * CKB, token })), /too many unpaid invoices/);
  // Expired anonymous invoices free the anonymous slots again, but no more than 4 at a time.
  node.expireAll();
  await lsp.tick();
  for (let i = 0; i < 4; i++) await lsp.requestInvoice({ receiverId, amount: 1n });
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n })), /unauthenticated payers/);
});

test("refuses: burning a receiver's hashes with invoice requests the node rejects", async () => {
  const { lsp, node } = await lspWith({ maxInvoiceAmount: 10_000n * CKB, maxDescriptionBytes: 100 });
  const { receiverId } = victim(lsp);
  const free = () => lsp.listPayments(receiverId, VICTIM_TOKEN).free;
  // What the node would refuse is refused before a hash is used.
  for (let i = 0; i < 64; i++) {
    assert.match(await refused(lsp.requestInvoice({ receiverId, amount: U128_MAX + 1n })), /at most/);
  }
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 10_001n * CKB })), /at most/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n, description: "x".repeat(101) })), /description/);
  assert.equal(free(), 64, "no hash burned");
  assert.equal(node.issued.length, 0);
  // A refusal nobody could foresee burns the hash (it may back an invoice the node did make), but leaves a
  // FAILED record that counts against the anonymous cap: at most 4 per 10 minutes.
  node.refuseAll(true);
  for (let i = 0; i < 10; i++) await refused(lsp.requestInvoice({ receiverId, amount: 1n }));
  assert.equal(free(), 60);
  assert.equal(lsp.listPayments(receiverId, VICTIM_TOKEN).payments.filter((p) => p.state === "FAILED").length, 4);
  node.refuseAll(false);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n })), /unauthenticated payers/);
  assert.equal((await refused(lsp.requestInvoice({ receiverId, amount: 1n * CKB, token: VICTIM_TOKEN }))), "ok");
  // Ten minutes later the anonymous slots are free again.
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 11 * 60_000;
    assert.equal(await refused(lsp.requestInvoice({ receiverId, amount: 1n })), "ok");
  } finally {
    Date.now = realNow;
  }
});

test("refuses: lsp_async_payment_owner names only hashes that back an issued invoice", async () => {
  const { lsp, node } = await lspWith();
  const { receiverId } = victim(lsp);
  const { paymentHash } = await lsp.requestInvoice({ receiverId, amount: 250n * CKB });
  // A payer holding the invoice can check whose it is.
  assert.equal(lsp.paymentOwner(paymentHash).lockHash, lock("11").hash());
  // A registered hash that backs no invoice yet tells nothing.
  assert.throws(() => lsp.paymentOwner(hash(0x1000 + 63)), /unknown payment hash/);
  // Nor does a hash the node refused to issue an invoice for.
  node.refuseAll(true);
  await refused(lsp.requestInvoice({ receiverId, amount: 1n * CKB }));
  assert.throws(() => lsp.paymentOwner(hash(0x1000 + 1)), /unknown payment hash/);
});

test("refuses: unbounded registration (receiver cap, per-address limit over HTTP); FAILED payments are pruned", async () => {
  const { lsp } = await lspWith({ maxReceivers: 20 });
  let n = 0;
  for (let r = 0; r < 20; r++) {
    lsp.register({ lock: lock((r % 256).toString(16).padStart(2, "0")), hashAlgorithm: "ckb_hash", hashes: [hash(0x100000 + n++)] });
  }
  assert.match(await refused(() => lsp.register({ lock: lock("ee"), hashAlgorithm: "ckb_hash", hashes: [hash(0x200000)] })), /not taking new receivers/);
  // Over HTTP, one client address may register at most 30 receivers an hour (configurable).
  const { lsp: lsp2 } = await lspWith();
  const server = createLspServer(lsp2, { registrationsPerClientPerHour: 3 });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  servers.push(server);
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const register = async (i: number) =>
    (await (await fetch(url, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "lsp_async_register", params: { lock: lock("11"), hash_algorithm: "ckb_hash", hashes: [hash(0x300000 + i)] } }) })).json()) as { error?: { message: string } };
  for (let i = 0; i < 3; i++) assert.equal((await register(i)).error, undefined);
  assert.match((await register(3)).error?.message ?? "", /too many registrations/);
  // Re-registering an existing receiver (a page reload) is not counted.
  const { lsp: lsp4 } = await lspWith();
  const server4 = createLspServer(lsp4, { registrationsPerClientPerHour: 1 });
  await new Promise<void>((r) => server4.listen(0, "127.0.0.1", r));
  servers.push(server4);
  const url4 = `http://127.0.0.1:${(server4.address() as AddressInfo).port}`;
  const reg4 = async () =>
    (await (await fetch(url4, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "lsp_async_register", params: { lock: lock("11"), hash_algorithm: "ckb_hash", hashes: [hash(0x400000)], auth_hash: sha256(VICTIM_TOKEN) } }) })).json()) as { error?: { message: string }; result?: { receiverId: string } };
  const first = await reg4();
  for (let i = 0; i < 3; i++) assert.equal((await reg4()).result?.receiverId, first.result?.receiverId);
  // FAILED payments are dropped after pruneFailedAfterDays (30); their hashes stay used.
  const { lsp: lsp3, node, statePath } = await lspWith();
  const { receiverId } = victim(lsp3);
  await lsp3.requestInvoice({ receiverId, amount: 1n });
  node.expireAll();
  await lsp3.tick();
  assert.equal(lsp3.listPayments(receiverId, VICTIM_TOKEN).payments[0].state, "FAILED");
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 31 * 86_400_000;
    await lsp3.tick();
  } finally {
    Date.now = realNow;
  }
  assert.equal(lsp3.listPayments(receiverId, VICTIM_TOKEN).payments.length, 0);
  assert.equal(lsp3.listPayments(receiverId, VICTIM_TOKEN).free, 63);
  assert.match(await refused(() => lsp3.register({ lock: lock("77"), hashAlgorithm: "ckb_hash", hashes: [hash(0x1000)] })), /already registered/);
  assert.ok(statSync(statePath).size < 20_000);
});

test("register/add_hashes: a re-registration cannot add hashes; add_hashes needs the token; nobody can claim a hash already registered", async () => {
  const { lsp } = await lspWith();
  const { receiverId, hashes } = victim(lsp);
  const again = lsp.register({ lock: lock("11"), hashAlgorithm: "ckb_hash", hashes: [hash(0x9999)], authHash: sha256(VICTIM_TOKEN) });
  assert.equal(again.receiverId, receiverId);
  assert.equal(again.token, "");
  assert.throws(() => lsp.paymentOwner(hash(0x9999)), /unknown payment hash/);
  assert.match(await refused(() => lsp.addHashes(receiverId, "", [hash(0x9998)])), /bad token/);
  assert.match(await refused(() => lsp.addHashes(receiverId, "guess", [hash(0x9998)])), /bad token/);
  // Squatting the victim's hashes under another receiver.
  assert.match(await refused(() => lsp.register({ lock: lock("66"), hashAlgorithm: "ckb_hash", hashes: [hashes[0]] })), /already registered/);
  // More than 64 per call, or bad hex.
  assert.match(await refused(() => lsp.register({ lock: lock("67"), hashAlgorithm: "ckb_hash", hashes: Array.from({ length: 65 }, (_, i) => hash(0x7000 + i)) })), /at most 64/);
  assert.match(await refused(() => lsp.register({ lock: lock("68"), hashAlgorithm: "ckb_hash", hashes: ["0xZZ" as Hex] })), /32 bytes/);
});

test("requestInvoice: zero, negative, fee-eating amounts and unknown UDTs are refused", async () => {
  const { lsp } = await lspWith();
  const { receiverId } = victim(lsp);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 0n })), /does not cover the fee/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: -5n })), /does not cover the fee/);
  assert.match(await refused(lsp.requestInvoice({ receiverId, amount: 1n, udt: lock("99") })), /does not accept that UDT/);
});

test("HTTP: prototype-named receiver ids, garbage amounts and bad JSON give errors, never a bypass or a crash", async () => {
  const { lsp } = await lspWith();
  const { receiverId } = victim(lsp);
  const call = await http(lsp);
  for (const id of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
    const r = await call("lsp_async_request_invoice", { receiver_id: id, amount: "100" });
    assert.ok(r.error, `request_invoice ${id}`);
    const l = await call("lsp_async_list_payments", { receiver_id: id }, "x");
    assert.ok(l.error, `list_payments ${id}`);
    const a = await call("lsp_async_add_hashes", { receiver_id: id, hashes: [hash(0x5555)] }, "x");
    assert.ok(a.error, `add_hashes ${id}`);
  }
  assert.match((await call("lsp_async_request_invoice", { receiver_id: receiverId, amount: "abc" })).error?.message ?? "", /amount must be an integer/);
  assert.match((await call("lsp_async_request_invoice", { receiver_id: receiverId, amount: "1.5" })).error?.message ?? "", /amount must be an integer/);
  assert.match((await call("lsp_async_request_invoice", { receiver_id: receiverId })).error?.message ?? "", /amount must be an integer/);
  assert.equal((await call("lsp_async_payment_owner", { payment_hash: "__proto__" })).error?.message, "unknown payment hash");
  // Method lookup uses own properties only.
  for (const m of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
    assert.equal((await call(m, { echo: 1 })).error?.code, -32601, m);
  }
  // A token on request_invoice must be the receiver's or a payer key.
  assert.match((await call("lsp_async_request_invoice", { receiver_id: receiverId, amount: "100000" }, "guess")).error?.message ?? "", /bad token/);
  assert.ok((await call("lsp_async_request_invoice", { receiver_id: receiverId, amount: "100000" }, VICTIM_TOKEN)).result?.invoice);
  // Non-object bodies and params.
  for (const body of ["null", "[]", "5"]) {
    const r = await fetch(`http://127.0.0.1:${(servers.at(-1) as unknown as { address(): AddressInfo }).address().port}`, { method: "POST", body });
    assert.equal(((await r.json()) as { error: { code: number } }).error.code, -32600, body);
  }
  assert.equal((await call("lsp_async_get_info", [1])).error?.code, -32602);
  const bad = await fetch(`http://127.0.0.1:${(servers.at(-1) as unknown as { address(): AddressInfo }).address().port}`, { method: "POST", body: "{x" });
  assert.equal(((await bad.json()) as { error: { code: number } }).error.code, -32603);
  // Still serving.
  assert.ok((await call("lsp_async_get_info", {})).result);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});
