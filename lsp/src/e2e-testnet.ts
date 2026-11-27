/**
 * End-to-end run of RFC 0001 on real Fiber nodes and the CKB public testnet.
 *
 * Three scenarios, each paid by an ordinary Fiber node that knows nothing
 * about the protocol:
 *
 *   A  path A  — the receiver wakes up in time and is paid over its channel.
 *   B  path B  — the receiver stays offline, the LSP opens a claim cell, and
 *                the receiver later claims it on L1 with an empty wallet.
 *   C  refund  — nobody claims; the LSP refunds the cell and returns the
 *                payer's money.
 *   D  outage  — the LSP crashes while sending a claim cell, restarts, then is
 *                down when the cell expires; a separate watcher refunds it.
 *
 * And three for batch claim cells, where one cell pays for several payments:
 *
 *   E  batch         — three payments, each too small for a cell of its own,
 *                      are paid out in one cell and claimed in one transaction.
 *   F  batch refund  — nobody claims a batch cell; one refund returns every
 *                      payment in it.
 *   G  batch outage  — the LSP crashes while sending a batch cell and restarts.
 *
 * Usage (from lsp/):
 *   TESTNET_PRIVATE_KEY=0x... NODE_USE_ENV_PROXY=1 npm run e2e
 */
import { ccc } from "@ckb-ccc/core";
import { randomBytes } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CKB, type Deployment } from "./claim.js";
import type { Hex, Payment } from "./fiber.js";
import { AsyncReceiveLsp, type LspConfig, type PendingPayment } from "./lsp.js";
import {
  buildClaimForVerifiedCell,
  ClaimCellRejected,
  createHashPool,
  verifyClaimCell,
} from "./receiver.js";
import { callLsp, createLspServer } from "./server.js";
import {
  type FiberNode,
  listChannels,
  sleep,
  startTestEnv,
  waitFor,
  WORK_DIR,
} from "./testnet-env.js";
import { findClaims, sweepExpiredClaimCells } from "./watch.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEPLOYMENT_PATH = resolve(HERE, "../../e2e/deployment.testnet.json");
const REPORT_PATH = resolve(HERE, "../e2e-testnet-report.json");
const EXPLORER = "https://testnet.explorer.nervos.org/transaction/";
const LSP_PORT = 18300;
const WAKE_PORT = 18301;
const LSP_URL = `http://127.0.0.1:${LSP_PORT}`;

const HOUR = 3_600_000n;
const MINUTE = 60_000n;

type Check = { scenario: string; name: string; ok: boolean; detail: string };
const checks: Check[] = [];

function log(message: string) {
  console.log(`[${new Date().toISOString().slice(11, 19)}] ${message}`);
}

function check(scenario: string, name: string, ok: boolean, detail: string) {
  checks.push({ scenario, name, ok, detail });
  log(`${ok ? "ok  " : "FAIL"} ${scenario} / ${name}: ${detail}`);
}

/** The payer's spendable balance in its channel with the LSP. */
async function payerBalance(payer: FiberNode, lspPubkey: string): Promise<bigint> {
  const channels = await listChannels(payer, lspPubkey);
  return channels.reduce((sum, c) => sum + BigInt(c.local_balance), 0n);
}

async function waitPayment(payer: FiberNode, hash: Hex, timeoutMs: number): Promise<Payment> {
  return waitFor(
    `payer payment ${hash.slice(0, 10)}… to finish`,
    async () => {
      const payment = await payer.rpc.getPayment(hash);
      return payment.status === "Success" || payment.status === "Failed" ? payment : undefined;
    },
    timeoutMs,
    3000,
  );
}

async function main() {
  const env = await startTestEnv(log);
  const { client, funder, nodes } = env;
  const deployment = JSON.parse(readFileSync(DEPLOYMENT_PATH, "utf8")) as Deployment;

  // Each run starts the LSP with a clean slate; the chain and the nodes carry
  // whatever persists.
  const statePath = join(WORK_DIR, "lsp-state.json");
  rmSync(statePath, { force: true });

  const lspConfig: LspConfig = {
    fiber: nodes.lsp.rpc,
    client,
    signer: funder,
    deployment,
    statePath,
    currency: "Fibt",
    feePathA: { base: 0n, ppm: 1000n },
    feePathB: { base: 1n * CKB, ppm: 1000n },
    dFinalMs: 24n * HOUR,
    dMinMs: 160n * MINUTE,
    dRandMs: 4n * HOUR,
    dFwdMs: 4n * HOUR,
    deltaSettleMs: 4n * HOUR,
    tWakeMs: 20_000n,
    wMinMs: 6n * HOUR,
    deltaMarginMs: 1n * HOUR,
    // Batches here are flushed by count or by the receiver asking, never by
    // the clock.
    batch: { maxWaitMs: 6n * HOUR, maxCount: 3, claimWindowMs: 8n * HOUR },
    invoiceExpirySeconds: 3600n,
    wake: async (endpoint) => {
      await fetch(endpoint, { method: "POST" });
    },
    log: (message) => log(`lsp: ${message}`),
  };
  const lsp = new AsyncReceiveLsp(lspConfig);
  await lsp.init();
  const lspServer = createLspServer(lsp);
  await new Promise<void>((r) => lspServer.listen(LSP_PORT, "127.0.0.1", r));
  const ticker = setInterval(() => void lsp.tick(), 3000);

  // The wake endpoint stands in for a push service: it only says "wake up".
  let wakes = 0;
  let onWake: (() => void) | undefined;
  const wakeServer = createServer((_, response) => {
    wakes += 1;
    onWake?.();
    response.end();
  });
  await new Promise<void>((r) => wakeServer.listen(WAKE_PORT, "127.0.0.1", r));

  const info = await callLsp<{
    refundLock: ccc.ScriptLike;
    nodePubkey: string;
    claimLock: Deployment;
  }>(LSP_URL, "lsp_async_get_info", {});
  const txs: Record<string, string> = {};

  const freshLock = async () =>
    (
      await new ccc.SignerCkbPrivateKey(
        client,
        ccc.hexFrom(randomBytes(32)),
      ).getRecommendedAddressObj()
    ).script;
  // Fiber's JSON uses snake_case field names.
  const fundingLock = (
    await nodes.receiver.rpc.call<{
      default_funding_lock_script: { code_hash: Hex; hash_type: string; args: Hex };
    }>("node_info")
  ).default_funding_lock_script;
  const receiverNodeLock = ccc.Script.from({
    codeHash: fundingLock.code_hash,
    hashType: fundingLock.hash_type,
    args: fundingLock.args,
  });

  const register = (lock: ccc.Script, hashes: Hex[], withNode: boolean) =>
    callLsp<{ receiverId: string; token: string }>(LSP_URL, "lsp_async_register", {
      lock: { codeHash: lock.codeHash, hashType: lock.hashType, args: lock.args },
      node_pubkey: withNode ? nodes.receiver.pubkey : undefined,
      wake_endpoint: withNode ? `http://127.0.0.1:${WAKE_PORT}/` : undefined,
      hash_algorithm: "ckb_hash",
      hashes,
    });
  const registerBatching = (lock: ccc.Script, hashes: Hex[]) =>
    callLsp<{ receiverId: string; token: string }>(LSP_URL, "lsp_async_register", {
      lock: { codeHash: lock.codeHash, hashType: lock.hashType, args: lock.args },
      hash_algorithm: "ckb_hash",
      hashes,
      batching: true,
    });
  /** What the receiver is owed on chain for payments of these amounts, paid out together. */
  const netPathB = (amounts: bigint[]) => {
    const total = amounts.reduce((sum, a) => sum + a, 0n);
    return total - lspConfig.feePathB.base - (total * lspConfig.feePathB.ppm) / 1_000_000n;
  };
  /** Claim cells on chain right now whose lock args are exactly `args`. */
  const cellsWithArgs = async (args: Hex) => {
    let count = 0;
    for await (const found of client.findCells({ script: { codeHash: deployment.codeHash, hashType: "data2", args }, scriptType: "lock", scriptSearchMode: "exact", withData: false })) {
      count += found ? 1 : 0;
    }
    return count;
  };
  /**
   * The receiver's side of a batch claim: everything is taken from the LSP's
   * list only to know where to look, and then checked against the chain.
   */
  const batchVerifyParams = (pending: PendingPayment[], pool: { preimage: Hex; hash: Hex }[], receiverLock: ccc.Script) => {
    const cell = pending.find((p) => p.cell?.batch)!.cell!;
    const members = cell.batch!.map((hash) => pending.find((p) => p.paymentHash === hash)!);
    return {
      client,
      deployment,
      outPoint: { txHash: cell.txHash, index: cell.index },
      entry: cell.batch!.map((hash) => pool.find((e) => e.hash === hash)!),
      hashAlgorithm: "ckb_hash" as const,
      receiverLock,
      minReceiverCapacity: netPathB(members.map((p) => BigInt(p.amount))),
      minConfirmations: 4n,
      marginSeconds: 3600n,
    };
  };
  const waitConfirmed = (params: Parameters<typeof verifyClaimCell>[0]) =>
    waitFor(
      "claim cell to reach the required confirmations",
      async () => {
        try {
          return await verifyClaimCell(params);
        } catch (err) {
          if (err instanceof ClaimCellRejected && /confirmations/.test(err.message)) {
            return undefined;
          }
          throw err;
        }
      },
      300_000,
      5000,
    );
  const expectRejectedByReceiver = async (s: string, name: string, params: Parameters<typeof verifyClaimCell>[0], pattern: RegExp) => {
    try {
      await verifyClaimCell(params);
      check(s, name, false, "accepted");
    } catch (err) {
      check(s, name, err instanceof ClaimCellRejected && pattern.test((err as Error).message), (err as Error).message);
    }
  };
  /**
   * The payer pays an invoice. A send that finds no route is tried again:
   * right after a restart a channel needs a moment, and after a payment has
   * been returned the Fiber node will not route that amount or more over the
   * same channel for about 20 minutes (its payment-history estimate).
   */
  const pay = (invoice: string) =>
    waitFor("the payer to find a route", () => nodes.payer.rpc.sendPayment({ invoice }), 40 * 60_000, 5000);
  const requestInvoice = (receiverId: string, amount: bigint) =>
    callLsp<{ invoice: string; paymentHash: Hex }>(LSP_URL, "lsp_async_request_invoice", {
      receiver_id: receiverId,
      amount: amount.toString(),
    });
  const listPending = (receiverId: string, token: string) =>
    callLsp<PendingPayment[]>(LSP_URL, "lsp_async_list_pending", { receiver_id: receiverId }, token);
  const lspState = (hash: Hex) => lsp.getPayment(hash)?.state;
  const waitLspState = (hash: Hex, states: string[], timeoutMs: number) =>
    waitFor(
      `LSP payment ${hash.slice(0, 10)}… to reach ${states.join("/")}`,
      async () => (states.includes(lspState(hash) ?? "") ? lspState(hash) : undefined),
      timeoutMs,
      2000,
    );

  // ------------------------------------------------------------ A: path A
  {
    const s = "A: receiver wakes up, paid over its channel";
    const amount = 100n * CKB;
    const pool = createHashPool(2, "ckb_hash");
    const receiver = await register(receiverNodeLock, pool.map((e) => e.hash), true);
    const before = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    const { invoice, paymentHash } = await requestInvoice(receiver.receiverId, amount);
    const entry = pool.find((e) => e.hash === paymentHash)!;

    const woken = new Promise<void>((r) => (onWake = r));
    // Right after a restart a channel may need a moment before it can route.
    await pay(invoice);
    log(`${s}: payer sent ${paymentHash}`);
    await woken;
    check(s, "LSP held the payment and sent a wake-up", lspState(paymentHash) === "HELD", `LSP state ${lspState(paymentHash)}, wake-ups ${wakes}`);
    const inflight = await nodes.payer.rpc.getPayment(paymentHash);
    check(s, "payer's payment is pending while held", inflight.status === "Inflight", `payer status ${inflight.status}`);

    // The receiver comes online: it asks what is waiting, and hands the LSP an
    // invoice for the same hash, which only it can settle.
    const pending = await listPending(receiver.receiverId, receiver.token);
    const mine = pending.find((p) => p.paymentHash === paymentHash)!;
    const net = BigInt(mine.netPathA);
    const own = await nodes.receiver.rpc.newInvoice({
      amount: net,
      paymentPreimage: entry.preimage,
      hashAlgorithm: "ckb_hash",
      currency: "Fibt",
    });
    await callLsp(LSP_URL, "lsp_async_receive", {
      receiver_id: receiver.receiverId,
      payment_hash: paymentHash,
      invoice: own.invoice_address,
    }, receiver.token);

    const paid = await waitPayment(nodes.payer, paymentHash, 180_000);
    check(s, "payer's payment succeeded", paid.status === "Success", `status ${paid.status}${paid.failed_error ? `: ${paid.failed_error}` : ""}`);
    check(s, "payer received the receiver's preimage as proof", paid.payment_preimage === entry.preimage, `preimage ${paid.payment_preimage}`);
    await waitLspState(paymentHash, ["SETTLED"], 120_000).catch(() => undefined);
    check(s, "LSP settled its incoming invoice", lspState(paymentHash) === "SETTLED", `LSP state ${lspState(paymentHash)}`);
    const receiverInvoice = await nodes.receiver.rpc.invoiceStatus(paymentHash);
    check(s, "receiver's invoice is paid", receiverInvoice === "Paid", `receiver invoice ${receiverInvoice}, net ${ccc.fixedPointToString(net)} CKB`);
    const after = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    check(s, "payer paid exactly the invoice amount plus routing fee", before - after === amount + BigInt(paid.fee), `paid ${ccc.fixedPointToString(before - after)} CKB (fee ${BigInt(paid.fee)} shannons)`);
    onWake = undefined;
  }

  // ------------------------------------------------------------ B: path B
  {
    const s = "B: receiver offline, claims on L1 with an empty wallet";
    const amount = 300n * CKB;
    // A wallet that has never held any CKB, and no Fiber node at all.
    const receiverLock = await freshLock();
    const pool = createHashPool(1, "ckb_hash");
    const receiver = await register(receiverLock, pool.map((e) => e.hash), false);
    const { invoice, paymentHash } = await requestInvoice(receiver.receiverId, amount);
    const entry = pool[0];
    await pay(invoice);
    log(`${s}: payer sent ${paymentHash}`);

    await waitLspState(paymentHash, ["CELL_LIVE"], 300_000);
    const cell = lsp.getPayment(paymentHash)!.cell!;
    txs.claimCellCreate = EXPLORER + cell.txHash;
    check(s, "LSP opened a claim cell", true, EXPLORER + cell.txHash);
    const inflight = await nodes.payer.rpc.getPayment(paymentHash);
    check(s, "payer's payment is still pending", inflight.status === "Inflight", `payer status ${inflight.status}`);

    // The receiver comes online later and checks the cell against the chain
    // before revealing anything.
    const pending = await listPending(receiver.receiverId, receiver.token);
    const mine = pending.find((p) => p.paymentHash === paymentHash)!;
    const expectedNet = amount - 1n * CKB - amount / 1000n;
    const verifyParams = {
      client,
      deployment,
      outPoint: { txHash: mine.cell!.txHash, index: mine.cell!.index },
      entry,
      hashAlgorithm: "ckb_hash" as const,
      receiverLock,
      minReceiverCapacity: expectedNet,
      minConfirmations: 4n,
      marginSeconds: 3600n,
    };
    try {
      await verifyClaimCell({ ...verifyParams, minReceiverCapacity: expectedNet + 1n });
      check(s, "receiver refuses a cell that pays less than agreed", false, "accepted");
    } catch (err) {
      check(s, "receiver refuses a cell that pays less than agreed", err instanceof ClaimCellRejected, (err as Error).message);
    }
    const verified = await waitFor(
      "claim cell to reach the required confirmations",
      async () => {
        try {
          return await verifyClaimCell(verifyParams);
        } catch (err) {
          if (err instanceof ClaimCellRejected && /confirmations/.test(err.message)) {
            return undefined;
          }
          throw err;
        }
      },
      300_000,
      5000,
    );
    check(s, "receiver verified the claim cell on chain", true, `${verified.confirmations} confirmations, pays ${ccc.fixedPointToString(verified.args.receiverCapacity)} CKB`);

    const claim = buildClaimForVerifiedCell({
      deployment,
      cell: verified,
      receiverLock,
      refundLock: info.refundLock,
    });
    const claimHash = await client.sendTransaction(claim);
    txs.claim = EXPLORER + claimHash;
    await client.waitTransaction(claimHash, 0, 600_000, 3000);
    const received = await client.getCell({ txHash: claimHash, index: 0 });
    check(
      s,
      "receiver claimed with no signature and no CKB of its own",
      !!received && received.cellOutput.lock.eq(receiverLock) && received.cellOutput.capacity === expectedNet,
      `${EXPLORER + claimHash} — receiver holds ${received ? ccc.fixedPointToString(received.cellOutput.capacity) : "?"} CKB`,
    );

    const paid = await waitPayment(nodes.payer, paymentHash, 300_000);
    check(s, "payer's payment succeeded after the claim", paid.status === "Success", `status ${paid.status}${paid.failed_error ? `: ${paid.failed_error}` : ""}`);
    check(s, "payer received the preimage the receiver put on chain", paid.payment_preimage === entry.preimage, `preimage ${paid.payment_preimage}`);
    await waitLspState(paymentHash, ["SETTLED"], 120_000).catch(() => undefined);
    check(s, "LSP read the preimage from L1 and settled upstream", lspState(paymentHash) === "SETTLED", `LSP state ${lspState(paymentHash)}`);
  }


  // ------------------------------------------------------------- E: batch
  {
    const s = "E: three small payments, one claim cell, one claim";
    // 30 CKB each: none of them could be paid on chain alone, where a cell
    // needs 61 CKB.
    const amounts = [30n * CKB, 30n * CKB, 30n * CKB];
    const receiverLock = await freshLock();
    const pool = createHashPool(4, "ckb_hash");
    const receiver = await registerBatching(receiverLock, pool.map((e) => e.hash));
    const before = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    const hashes: Hex[] = [];
    for (const amount of amounts.slice(0, 2)) {
      const { invoice, paymentHash } = await requestInvoice(receiver.receiverId, amount);
      await pay(invoice);
      hashes.push(paymentHash);
      log(`${s}: payer sent ${paymentHash}`);
    }
    await Promise.all(hashes.map((h) => waitLspState(h, ["HELD"], 120_000)));
    // Several ticks later the two are still waiting for company.
    await sleep(15_000);
    check(s, "two held payments wait for the batch, no cell is opened", hashes.every((h) => lspState(h) === "HELD" && !lsp.getPayment(h)!.cell), `states ${hashes.map(lspState).join(", ")}; exposure ${lsp.exposure(receiver.receiverId)}`);
    const inflight = await Promise.all(hashes.map((h) => nodes.payer.rpc.getPayment(h)));
    check(s, "both payments are pending for the payer meanwhile", inflight.every((p) => p.status === "Inflight"), `payer status ${inflight.map((p) => p.status).join(", ")}`);

    // The third payment fills the batch.
    {
      const { invoice, paymentHash } = await requestInvoice(receiver.receiverId, amounts[2]);
      await pay(invoice);
      hashes.push(paymentHash);
      log(`${s}: payer sent ${paymentHash}`);
    }
    await Promise.all(hashes.map((h) => waitLspState(h, ["CELL_LIVE"], 300_000)));
    const records = hashes.map((h) => lsp.getPayment(h)!);
    const cell = records[0].cell!;
    txs.batchCellCreate = EXPLORER + cell.txHash;
    check(s, "the third payment made the LSP open one cell for all three", records.every((r) => r.cell!.txHash === cell.txHash && r.cell!.index === cell.index) && cell.batch?.length === 3 && (await cellsWithArgs(cell.args)) === 1, `${EXPLORER + cell.txHash} — batch of ${cell.batch?.length}`);
    const onChain = await client.getCellLive({ txHash: cell.txHash, index: cell.index }, false);
    const expectedNet = netPathB(amounts);
    check(s, "the cell is no larger than a cell for one payment", !!onChain && ccc.bytesFrom(onChain.cellOutput.lock.args).length === 89 && BigInt(cell.receiverCapacity) === expectedNet, `args ${onChain ? ccc.bytesFrom(onChain.cellOutput.lock.args).length : "?"} bytes, capacity ${onChain ? ccc.fixedPointToString(onChain.cellOutput.capacity) : "?"} CKB, pays ${ccc.fixedPointToString(BigInt(cell.receiverCapacity))} CKB`);
    check(s, "the LSP's committed CKB is the one cell, not three", lsp.exposure(receiver.receiverId) === BigInt(cell.capacity), `exposure ${ccc.fixedPointToString(lsp.exposure(receiver.receiverId))} CKB`);

    // The receiver comes online and checks the cell against the chain.
    const pending = await listPending(receiver.receiverId, receiver.token);
    const verifyParams = batchVerifyParams(pending, pool, receiverLock);
    await expectRejectedByReceiver(s, "receiver refuses a batch cell that pays less than the three payments are worth", { ...verifyParams, minReceiverCapacity: expectedNet + 1n }, /expected at least/);
    await expectRejectedByReceiver(s, "receiver refuses when the LSP's list leaves a payment out", { ...verifyParams, entry: verifyParams.entry.slice(0, 2) }, /does not commit to exactly these payments/);
    await expectRejectedByReceiver(s, "receiver refuses when the LSP's list is in another order", { ...verifyParams, entry: [verifyParams.entry[1], verifyParams.entry[0], verifyParams.entry[2]] }, /does not commit to exactly these payments/);
    await expectRejectedByReceiver(s, "receiver refuses to treat a batch cell as a single payment's cell", { ...verifyParams, entry: verifyParams.entry[0] }, /is a batch cell/);
    const verified = await waitConfirmed(verifyParams);
    check(s, "receiver verified the batch cell on chain", true, `${verified.confirmations} confirmations, pays ${ccc.fixedPointToString(verified.args.receiverCapacity)} CKB for ${verified.preimages.length} payments`);

    // A claim that holds back one preimage is not accepted by the chain.
    const partial = buildClaimForVerifiedCell({ deployment, cell: { ...verified, preimages: verified.preimages.slice(0, 2) }, receiverLock, refundLock: info.refundLock });
    try {
      const txHash = await client.sendTransaction(partial, undefined, { maxFeeRate: 0 });
      check(s, "the chain rejects a claim that reveals only two of the three preimages", false, `accepted ${txHash}`);
    } catch (err) {
      const message = String((err as Error).message).replace(/\s+/g, " ");
      check(s, "the chain rejects a claim that reveals only two of the three preimages", /error code 20\b/.test(message), message.slice(0, 200));
    }

    const claim = buildClaimForVerifiedCell({ deployment, cell: verified, receiverLock, refundLock: info.refundLock });
    const claimHash = await client.sendTransaction(claim);
    txs.batchClaim = EXPLORER + claimHash;
    await client.waitTransaction(claimHash, 0, 600_000, 3000);
    const received = await client.getCell({ txHash: claimHash, index: 0 });
    check(s, "one claim, with no signature and no CKB of the receiver's, paid all three", !!received && received.cellOutput.lock.eq(receiverLock) && received.cellOutput.capacity === expectedNet, `${EXPLORER + claimHash} — receiver holds ${received ? ccc.fixedPointToString(received.cellOutput.capacity) : "?"} CKB`);

    const paid = await Promise.all(hashes.map((h) => waitPayment(nodes.payer, h, 300_000)));
    check(s, "all three of the payer's payments succeeded after the claim", paid.every((p) => p.status === "Success"), `status ${paid.map((p) => p.status).join(", ")}`);
    check(s, "the payer holds each payment's own preimage", paid.every((p, i) => p.payment_preimage === pool.find((e) => e.hash === hashes[i])!.preimage), `preimages ${paid.map((p) => p.payment_preimage?.slice(0, 10)).join(", ")}…`);
    await Promise.all(hashes.map((h) => waitLspState(h, ["SETTLED"], 120_000).catch(() => undefined)));
    check(s, "LSP read all three preimages from L1 and settled each invoice", hashes.every((h) => lspState(h) === "SETTLED"), `LSP states ${hashes.map(lspState).join(", ")}`);
    await sleep(3000);
    const after = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    const fees = paid.reduce((sum, p) => sum + BigInt(p.fee), 0n);
    check(s, "payer paid exactly the three invoices plus routing fees", before - after === 90n * CKB + fees, `paid ${ccc.fixedPointToString(before - after)} CKB (fees ${fees} shannons)`);
    check(s, "no CKB is left committed for this receiver", lsp.exposure(receiver.receiverId) === 0n, `exposure ${lsp.exposure(receiver.receiverId)}`);
  }

  // ------------------------------------------------------------- C: refund
  {
    const s = "C: nobody claims, LSP refunds and the payer is made whole";
    const amount = 300n * CKB;
    const receiverLock = await freshLock();
    const pool = createHashPool(1, "ckb_hash");
    const receiver = await register(receiverLock, pool.map((e) => e.hash), false);
    // Test only: let the claim cell expire in 90 seconds instead of hours.
    (lsp as unknown as { config: { testClaimExpirySeconds?: bigint } }).config.testClaimExpirySeconds = 90n;
    const before = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    const { invoice, paymentHash } = await requestInvoice(receiver.receiverId, amount);
    await pay(invoice);
    log(`${s}: payer sent ${paymentHash}`);

    await waitLspState(paymentHash, ["CELL_LIVE", "REFUNDING", "FAILED"], 300_000);
    const cell = lsp.getPayment(paymentHash)!.cell!;
    txs.refundCellCreate = EXPLORER + cell.txHash;
    try {
      await verifyClaimCell({
        client,
        deployment,
        outPoint: { txHash: cell.txHash, index: cell.index },
        entry: pool[0],
        hashAlgorithm: "ckb_hash",
        receiverLock,
        minReceiverCapacity: 0n,
        minConfirmations: 1n,
        marginSeconds: 3600n,
      });
      check(s, "receiver refuses to claim this close to expiry", false, "accepted");
    } catch (err) {
      check(s, "receiver refuses to claim this close to expiry", err instanceof ClaimCellRejected && /expiry/.test((err as Error).message), (err as Error).message);
    }

    await waitLspState(paymentHash, ["FAILED"], 20 * 60_000);
    const record = lsp.getPayment(paymentHash)!;
    txs.refund = EXPLORER + record.refundTxHash;
    check(s, "LSP refunded the claim cell after expiry", !!record.refundTxHash, EXPLORER + record.refundTxHash);
    const failed = await waitPayment(nodes.payer, paymentHash, 180_000);
    check(s, "payer's payment failed cleanly", failed.status === "Failed", `status ${failed.status}: ${failed.failed_error}`);
    await sleep(3000);
    const after = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    check(s, "payer's channel balance is back to what it was", after === before, `before ${ccc.fixedPointToString(before)} CKB, after ${ccc.fixedPointToString(after)} CKB`);
    const lspInvoice = await nodes.lsp.rpc.invoiceStatus(paymentHash);
    check(s, "LSP's invoice is cancelled", lspInvoice === "Cancelled", `invoice ${lspInvoice}`);
  }


  // ------------------------------------------------------ F: batch refund
  {
    const s = "F: nobody claims a batch cell, one refund returns both payments";
    const amounts = [100n * CKB, 100n * CKB];
    const receiverLock = await freshLock();
    const pool = createHashPool(2, "ckb_hash");
    const receiver = await registerBatching(receiverLock, pool.map((e) => e.hash));
    // Still the 90-second test expiry set in scenario C.
    const before = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    const hashes: Hex[] = [];
    for (const amount of amounts) {
      const { invoice, paymentHash } = await requestInvoice(receiver.receiverId, amount);
      await pay(invoice);
      hashes.push(paymentHash);
      log(`${s}: payer sent ${paymentHash}`);
    }
    await Promise.all(hashes.map((h) => waitLspState(h, ["HELD"], 120_000)));
    await sleep(10_000);
    check(s, "two payments of a batch of up to three keep waiting", hashes.every((h) => lspState(h) === "HELD" && !lsp.getPayment(h)!.cell), `states ${hashes.map(lspState).join(", ")}`);
    // The receiver does not want to wait for a third.
    const flushed = await callLsp<{ held: number }>(LSP_URL, "lsp_async_flush", { receiver_id: receiver.receiverId }, receiver.token);
    await Promise.all(hashes.map((h) => waitLspState(h, ["CELL_LIVE", "REFUNDING", "FAILED"], 300_000)));
    const cell = lsp.getPayment(hashes[0])!.cell!;
    txs.batchRefundCellCreate = EXPLORER + cell.txHash;
    check(s, "the receiver's request flushed the batch into one cell", flushed.held === 2 && hashes.every((h) => lsp.getPayment(h)!.cell!.txHash === cell.txHash) && cell.batch?.length === 2, `${EXPLORER + cell.txHash} — batch of ${cell.batch?.length}`);

    await Promise.all(hashes.map((h) => waitLspState(h, ["FAILED"], 20 * 60_000)));
    const records = hashes.map((h) => lsp.getPayment(h)!);
    txs.batchRefund = EXPLORER + records[0].refundTxHash;
    check(s, "LSP refunded the batch cell after expiry, with one transaction", !!records[0].refundTxHash && records.every((r) => r.refundTxHash === records[0].refundTxHash), EXPLORER + records[0].refundTxHash);
    const failed = await Promise.all(hashes.map((h) => waitPayment(nodes.payer, h, 180_000)));
    check(s, "both of the payer's payments failed cleanly", failed.every((p) => p.status === "Failed"), `status ${failed.map((p) => p.status).join(", ")}`);
    await sleep(3000);
    const after = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    check(s, "payer's channel balance is back to what it was", after === before, `before ${ccc.fixedPointToString(before)} CKB, after ${ccc.fixedPointToString(after)} CKB`);
    const invoices = await Promise.all(hashes.map((h) => nodes.lsp.rpc.invoiceStatus(h)));
    check(s, "both of the LSP's invoices are cancelled", invoices.every((i) => i === "Cancelled"), `invoices ${invoices.join(", ")}`);
  }

  // ------------------------------------------------------------- D: outage
  {
    const s = "D: LSP crashes and is down at expiry; nothing is paid twice or lost";
    // The LSP process used so far stops here. Each "restart" below is a new
    // instance that knows only what is in the state file.
    clearInterval(ticker);
    await sleep(4000);
    const amount = 300n * CKB;
    const receiverLock = await freshLock();
    const pool = createHashPool(1, "ckb_hash");

    // First life: a limit that this payment does not fit under, and a node
    // connection that drops exactly when the claim cell is being sent.
    let dropSends = 1;
    const flaky = new Proxy(client, {
      get(target, prop, self) {
        if (prop === "sendTransaction" && dropSends > 0) {
          return async () => {
            dropSends -= 1;
            throw new Error("simulated crash: connection lost while sending");
          };
        }
        const value = Reflect.get(target, prop, self);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const config1: LspConfig = { ...lspConfig, client: flaky, testClaimExpirySeconds: 150n, maxExposurePerReceiver: 100n * CKB, log: (m) => log(`lsp#1: ${m}`) };
    const lsp1 = new AsyncReceiveLsp(config1);
    await lsp1.init();
    const receiver = lsp1.register({ lock: receiverLock, hashAlgorithm: "ckb_hash", hashes: pool.map((e) => e.hash) });
    const before = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    const { invoice, paymentHash } = await lsp1.requestInvoice({ receiverId: receiver.receiverId, amount });
    await pay(invoice);
    log(`${s}: payer sent ${paymentHash}`);
    await waitFor("lsp#1 to hold the payment", async () => { await lsp1.tick(); return lsp1.getPayment(paymentHash)?.state === "HELD"; }, 120_000, 2000);
    await lsp1.tick();
    await lsp1.tick();
    const waiting = lsp1.getPayment(paymentHash)!;
    check(s, "a payment over the exposure limit waits instead of opening a cell", waiting.state === "HELD" && !waiting.cell && /limit/.test(waiting.note ?? ""), `state ${waiting.state}, note "${waiting.note}", exposure ${lsp1.exposure(receiver.receiverId)}`);

    config1.maxExposurePerReceiver = undefined;
    await lsp1.tick();
    const crashed = lsp1.getPayment(paymentHash)!;
    const recorded = crashed.cell?.txHash;
    const seen = recorded ? await client.getTransaction(recorded) : undefined;
    check(s, "the claim cell is on record before it is on the network", crashed.state === "CELL_PENDING" && !!recorded && dropSends === 0 && (!seen || seen.status === "unknown"), `state ${crashed.state}, recorded ${recorded}, node knows it: ${seen?.status ?? "no"}`);

    // Second life: restart from the state file.
    const lsp2 = new AsyncReceiveLsp({ ...lspConfig, testClaimExpirySeconds: 150n, log: (m) => log(`lsp#2: ${m}`) });
    await lsp2.init();
    await waitFor("lsp#2 to get the claim cell confirmed", async () => { await lsp2.tick(); return lsp2.getPayment(paymentHash)?.state === "CELL_LIVE"; }, 300_000, 3000);
    const cell = lsp2.getPayment(paymentHash)!.cell!;
    txs.outageCellCreate = EXPLORER + cell.txHash;
    let cellsForThisPayment = 0;
    for await (const found of client.findCells({ script: { codeHash: deployment.codeHash, hashType: "data2", args: cell.args }, scriptType: "lock", scriptSearchMode: "exact", withData: false })) {
      cellsForThisPayment += found ? 1 : 0;
    }
    check(s, "after the restart the same transaction was sent, and only one claim cell exists", cell.txHash === recorded && cellsForThisPayment === 1, `${EXPLORER + cell.txHash} — ${cellsForThisPayment} cell(s) for this payment`);

    // The LSP goes down again and stays down past the expiry. A watcher that
    // holds no key and none of the LSP's state returns the capacity.
    log(`${s}: LSP is down; waiting for the cell to expire`);
    const refundTx = await waitFor(
      "the watcher to refund the expired cell",
      async () => {
        const swept = await sweepExpiredClaimCells({ client, deployment, refundLocks: [info.refundLock] });
        return swept.refunded.find((r) => r.outPoint.txHash === cell.txHash && Number(r.outPoint.index) === cell.index)?.txHash;
      },
      25 * 60_000,
      10_000,
    );
    txs.outageRefund = EXPLORER + refundTx;
    await client.waitTransaction(refundTx, 0, 600_000, 3000);
    const refunded = await client.getCell({ txHash: refundTx, index: 0 });
    check(s, "a keyless watcher refunded the cell to the LSP while the LSP was down", !!refunded && refunded.cellOutput.lock.eq(ccc.Script.from(info.refundLock)), `${EXPLORER + refundTx} — ${refunded ? ccc.fixedPointToString(refunded.cellOutput.capacity) : "?"} CKB back under the LSP's lock`);

    // Third life: the LSP comes back, sees what happened on chain, and
    // returns the payer's money.
    const lsp3 = new AsyncReceiveLsp({ ...lspConfig, log: (m) => log(`lsp#3: ${m}`) });
    await lsp3.init();
    await waitFor("lsp#3 to resolve the payment", async () => { await lsp3.tick(); return lsp3.getPayment(paymentHash)?.state === "FAILED"; }, 300_000, 3000);
    check(s, "the restarted LSP recognised the refund and released the payment", /refunded in/.test(lsp3.getPayment(paymentHash)!.note ?? ""), lsp3.getPayment(paymentHash)!.note ?? "");
    const failed = await waitPayment(nodes.payer, paymentHash, 180_000);
    await sleep(3000);
    const after = await payerBalance(nodes.payer, nodes.lsp.pubkey);
    check(s, "payer's payment failed cleanly and its balance is back", failed.status === "Failed" && after === before, `status ${failed.status}; before ${ccc.fixedPointToString(before)} CKB, after ${ccc.fixedPointToString(after)} CKB`);
    check(s, "no CKB is left committed to claim cells", lsp3.exposure() === 0n, `exposure ${lsp3.exposure()}`);
  }


  // ------------------------------------------------------ G: batch outage
  {
    const s = "G: LSP crashes while sending a batch cell; the batch is neither split nor paid twice";
    const amounts = [100n * CKB, 100n * CKB];
    const receiverLock = await freshLock();
    const pool = createHashPool(2, "ckb_hash");
    const batchConfig: LspConfig = { ...lspConfig, testClaimExpirySeconds: undefined };

    // First life: the node connection is gone from the moment the cell is
    // sent. Every payment of the batch then tries to send it again on its own
    // step, and none gets through.
    let dropped = 0;
    const flaky = new Proxy(client, {
      get(target, prop, self) {
        if (prop === "sendTransaction") {
          return async () => {
            dropped += 1;
            throw new Error("simulated crash: connection lost while sending");
          };
        }
        const value = Reflect.get(target, prop, self);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const lsp1 = new AsyncReceiveLsp({ ...batchConfig, client: flaky, log: (m) => log(`lsp#4: ${m}`) });
    await lsp1.init();
    const receiver = lsp1.register({ lock: receiverLock, hashAlgorithm: "ckb_hash", hashes: pool.map((e) => e.hash), batching: true });
    const hashes: Hex[] = [];
    for (const amount of amounts) {
      const { invoice, paymentHash } = await lsp1.requestInvoice({ receiverId: receiver.receiverId, amount });
      await pay(invoice);
      hashes.push(paymentHash);
      log(`${s}: payer sent ${paymentHash}`);
    }
    await waitFor("lsp#4 to hold both payments", async () => { await lsp1.tick(); return hashes.every((h) => lsp1.getPayment(h)?.state === "HELD"); }, 120_000, 2000);
    lsp1.flush(receiver.receiverId, receiver.token);
    await lsp1.tick();
    const crashed = hashes.map((h) => lsp1.getPayment(h)!);
    const recorded = crashed[0].cell?.txHash;
    const seen = recorded ? await client.getTransaction(recorded) : undefined;
    check(s, "both payments are on record with the same cell before it is on the network", crashed.every((p) => p.state === "CELL_PENDING" && p.cell?.txHash === recorded) && !!recorded && dropped >= 1 && (!seen || seen.status === "unknown"), `states ${crashed.map((p) => p.state).join(", ")}, recorded ${recorded}, sends dropped ${dropped}, node knows it: ${seen?.status ?? "no"}`);

    // Second life: restart from the state file.
    const lsp2 = new AsyncReceiveLsp({ ...batchConfig, log: (m) => log(`lsp#5: ${m}`) });
    await lsp2.init();
    await waitFor("lsp#5 to get the batch cell confirmed", async () => { await lsp2.tick(); return hashes.every((h) => lsp2.getPayment(h)?.state === "CELL_LIVE"); }, 300_000, 3000);
    const cell = lsp2.getPayment(hashes[0])!.cell!;
    txs.batchOutageCellCreate = EXPLORER + cell.txHash;
    const cellCount = await cellsWithArgs(cell.args);
    check(s, "after the restart the same transaction was sent, and one batch cell exists", cell.txHash === recorded && hashes.every((h) => lsp2.getPayment(h)!.cell!.txHash === recorded) && cellCount === 1, `${EXPLORER + cell.txHash} — ${cellCount} cell(s) for this batch`);

    // The receiver claims while the LSP is down again.
    const pending = lsp2.listPending(receiver.receiverId, receiver.token);
    const verified = await waitConfirmed(batchVerifyParams(pending, pool, receiverLock));
    const claim = buildClaimForVerifiedCell({ deployment, cell: verified, receiverLock, refundLock: info.refundLock });
    const claimHash = await client.sendTransaction(claim);
    txs.batchOutageClaim = EXPLORER + claimHash;
    await client.waitTransaction(claimHash, 0, 600_000, 3000);
    const received = await client.getCell({ txHash: claimHash, index: 0 });
    check(s, "the receiver claimed the batch while the LSP was down", !!received && received.cellOutput.lock.eq(receiverLock) && received.cellOutput.capacity === netPathB(amounts), `${EXPLORER + claimHash} — receiver holds ${received ? ccc.fixedPointToString(received.cellOutput.capacity) : "?"} CKB`);

    // A relay that holds no key finds both preimages in the one claim.
    const relayed = await waitFor("the relay to see the claim", async () => {
      const claims = await findClaims({ client, deployment, refundLocks: [info.refundLock], fromBlock: (await client.getTipHeader()).number - 200n });
      const mine = claims.filter((c) => c.txHash === claimHash);
      return mine.length > 0 ? mine : undefined;
    }, 120_000, 5000);
    check(s, "a keyless relay recovers each payment's hash and preimage from the batch claim", relayed.length === 2 && hashes.every((h) => relayed.some((c) => c.paymentHash === h && c.preimage === pool.find((e) => e.hash === h)!.preimage)), `${relayed.length} claims: ${relayed.map((c) => c.paymentHash.slice(0, 10)).join(", ")}…`);

    // Third life: the LSP comes back, reads the claim from the chain, settles both.
    const lsp3 = new AsyncReceiveLsp({ ...batchConfig, log: (m) => log(`lsp#6: ${m}`) });
    await lsp3.init();
    await waitFor("lsp#6 to settle both payments", async () => { await lsp3.tick(); return hashes.every((h) => lsp3.getPayment(h)?.state === "SETTLED"); }, 300_000, 3000);
    const paid = await Promise.all(hashes.map((h) => waitPayment(nodes.payer, h, 180_000)));
    check(s, "the restarted LSP settled both payments from what is on chain", paid.every((p, i) => p.status === "Success" && p.payment_preimage === pool.find((e) => e.hash === hashes[i])!.preimage), `status ${paid.map((p) => p.status).join(", ")}`);
    check(s, "no CKB is left committed to claim cells", lsp3.exposure() === 0n, `exposure ${lsp3.exposure()}`);
  }

  // ---------------------------------------------------------------- report
  const lspInfo = await nodes.lsp.rpc.nodeInfo();
  const failed = checks.filter((c) => !c.ok);
  const report = {
    network: "ckb-testnet",
    finishedAt: new Date().toISOString(),
    fiber: { version: lspInfo.version, commit: lspInfo.commit_hash },
    claimLock: deployment,
    transactions: txs,
    passed: checks.length - failed.length,
    failed: failed.length,
    checks,
  };
  writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + "\n");
  log(`${report.passed}/${checks.length} checks passed; report written to ${REPORT_PATH}`);
  lspServer.close();
  wakeServer.close();
  if (process.env.KEEP_NODES !== "1") {
    env.stop();
  }
  process.exit(failed.length > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
