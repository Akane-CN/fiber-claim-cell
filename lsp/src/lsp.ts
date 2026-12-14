/**
 * The LSP side of RFC 0001: hash-pool registration, hold-invoice issuance, and
 * the per-payment state machine that drives a held payment down path A
 * (forward over a channel) or path B (claim cell on L1).
 *
 * This is a prototype. It handles CKB payments, and xUDT payments for the UDTs
 * named in its config (`udts`), and keeps its state in one JSON file.
 *
 * Three rules keep the LSP from paying twice for one incoming payment:
 *   - a payment is only ever worked on by one caller at a time (`busy`), so
 *     path A and path B cannot both start for the same hash;
 *   - the signed claim-cell transaction is written to disk before it is
 *     broadcast, so after a crash the same transaction is sent again instead
 *     of a second one being built;
 *   - that transaction is never given up on what a node says about it (a
 *     refusal, "unknown"), only once one of its inputs is shown spent by
 *     another transaction, committed and buried (see `abandonConfirmations`).
 *     Give the LSP a chain client without silent fallbacks (ccc's public
 *     clients: `fallbacks: []`), so that one node's answers are not mixed
 *     with another's.
 */
import { ccc } from "@ckb-ccc/core";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import {
  buildRefundTx,
  ckbClaimCellCapacity,
  type ClaimUdt,
  udtClaimCellCapacity,
  claimLock,
  type ClaimArgs,
  type Deployment,
  decodeClaimArgs,
  encodeClaimArgs,
  hashPreimage,
  lockHash20,
  minimalCapacity,
  spendOfClaimCell,
  transactionFromNode,
} from "./claim.js";
import { type FiberRpc, type HashAlgorithm, type Hex, scriptJson } from "./fiber.js";

export type PaymentState =
  | "OPEN"
  | "HELD"
  | "FORWARDING"
  | "CELL_PENDING"
  | "CELL_LIVE"
  | "CLAIMED"
  | "REFUNDING"
  | "SETTLED"
  | "FAILED";

const FINAL_STATES: PaymentState[] = ["SETTLED", "FAILED"];
/** States in which the LSP's own CKB is committed to a claim cell. */
const EXPOSED_STATES: PaymentState[] = ["CELL_PENDING", "CELL_LIVE", "REFUNDING", "CLAIMED"];

export type Fee = { base: bigint; ppm: bigint };

/**
 * A UDT the LSP accepts payments in (RFC 0001, the xUDT case). On path B the
 * LSP fronts the receiver's UDT cell and recovers it in UDT at `unitsPerCkb`,
 * the rate quoted to receivers in get_info. Fees in UDT are the path fee's
 * `ppm`, plus its `base` converted at the same rate. That is the LSP selling
 * CKB for the UDT, so path B is open to a UDT payment only when its invoice was
 * requested with a payer key (`payerKeyHashes`) or the receiver's own token;
 * anonymous UDT invoices are not issued to receivers without a node, and go
 * back to the payer if path A does not take them.
 */
export type LspUdt = {
  name: string;
  script: ccc.ScriptLike;
  cellDeps: ccc.CellDepLike[];
  /** UDT base units per CKB (per 10^8 shannons). */
  unitsPerCkb: bigint;
};

export type LspConfig = {
  fiber: FiberRpc;
  client: ccc.Client;
  /** L1 signer that funds claim cells and receives refunds and change. */
  signer: ccc.Signer;
  deployment: Deployment;
  statePath: string;
  /** Fiber invoice currency: "Fibb" mainnet, "Fibt" testnet, "Fibd" devnet. */
  currency: string;
  feePathA: Fee;
  feePathB: Fee;
  /** final_expiry_delta of issued invoices (D_final). */
  dFinalMs: bigint;
  /** Fiber's minimum final expiry delta (D_min). */
  dMinMs: bigint;
  /** Random offset send_payment adds to an outgoing TLC, lower bound (D_rand). */
  dRandMs: bigint;
  /** Our forwarding expiry delta (D_fwd). */
  dFwdMs: bigint;
  /** Gap between claim-cell expiry and incoming TLC expiry (Δ_settle). */
  deltaSettleMs: bigint;
  /** How long to wait for the receiver before going on chain (T_wake). */
  tWakeMs: bigint;
  /** Shortest claim window worth opening (W_min). */
  wMinMs: bigint;
  /** How early before expiry the receiver must stop claiming (Δ_margin). */
  deltaMarginMs: bigint;
  /** Confirmations a receiver should wait for before claiming (N_conf). */
  minConfirmations?: number;
  /**
   * Most CKB the LSP will have out in claim cells at once, in shannons. While
   * a new cell would go over it, the payment waits; if room does not appear in
   * time, the payment is returned to the payer.
   */
  maxExposure?: bigint;
  /** The same limit for a single receiver. */
  maxExposurePerReceiver?: bigint;
  /**
   * Most CKB, in shannons, claim cells for anonymous payments (invoices
   * requested with no token) may hold at once. Default 10% of `maxExposure`.
   * Anonymous payments cost an attacker nothing but routing (its TLCs come back
   * in full when the cells are refunded), so they get a small share of their
   * own and cannot fill the limits that other payments need.
   */
  maxAnonymousExposure?: bigint;
  /** Most claim cells for anonymous payments alive at once. Default 10% of `maxCells` (at least 1). */
  maxAnonymousCells?: number;
  /**
   * CKB, in shannons, of `maxExposure` kept for payments whose invoice was
   * requested with a payer key (`payerKeyHashes`), such as a game operator's
   * bounties: payments without a payer key (anonymous, or with a receiver's own
   * token, which anyone can get by registering a receiver) may together hold
   * at most `maxExposure` minus this. Default half of `maxExposure` when payer
   * keys are configured, else 0.
   */
  payerKeyReservedExposure?: bigint;
  /** The same for `maxCells`: cells kept for payer-key payments. Default half of `maxCells` when payer keys are configured, else 0. */
  payerKeyReservedCells?: number;
  /**
   * Most claim cells for payer-key payments alive at once for one receiver lock
   * (the lock the cells pay, whatever receiver ids were registered under it).
   * Default 5. A known payer pays whoever earned it: one party with a few
   * locks of its own (a bounty farmer leaving its path-B cells unclaimed for
   * their whole window) could otherwise fill the payer-key share, and other
   * people's payments from the same payer would wait and be returned.
   */
  maxPayerKeyCellsPerLock?: number;
  /**
   * The same limit for payments that came in through one peer. A receiver id
   * costs nothing to make, so the per-receiver limit does not stop one party
   * registering many. Every payment has to come in through one of the LSP's
   * own channels, though, and those cannot be multiplied at will. Counted
   * apart for payer-key payments and for all others, so that strangers routing
   * through the peer a known payer uses do not fill the known payer's share.
   */
  maxExposurePerPeer?: bigint;
  /** Most claim cells alive at once, in total and for one receiver. */
  maxCells?: number;
  maxCellsPerReceiver?: number;
  /**
   * Smallest net amount worth a claim cell. Each cell ties up at least 130 CKB
   * of the LSP's and costs two transaction fees whether or not it is claimed.
   */
  minPathBAmount?: bigint;
  /**
   * Checks run before every new claim cell; each throws when what it watches
   * is not well. A claim cell is only safe to open while the things that
   * collect the incoming payment afterwards are up: the node, the watchtower,
   * the preimage relay. While any check fails no new cell is opened.
   */
  healthChecks?: (() => Promise<void>)[];
  /** Confirmations a refund needs before the incoming payment is released. Default 6. */
  refundConfirmations?: number;
  /**
   * A claim-cell transaction the chain RPC does not know is only given up on
   * (and another built for the same payment) once one of its inputs is shown
   * spent by another transaction, committed with at least this many
   * confirmations, seen twice at least a minute apart. Default 6.
   */
  abandonConfirmations?: number;
  /**
   * Unpaid invoices one receiver may have outstanding. Default 32. Only
   * requests authenticated as the receiver itself or as a payer listed in
   * `payerKeyHashes` may use all of it; anonymous requests have their own,
   * smaller cap (`maxAnonymousInvoicesPerReceiver`).
   */
  maxOpenInvoicesPerReceiver?: number;
  /**
   * sha256 (0x-prefixed hex) of the API keys of known payers, for example a
   * game operator that pays bounties. A request_invoice that carries one of
   * these keys as its bearer token is not held to the anonymous cap.
   */
  payerKeyHashes?: string[];
  /**
   * Unpaid invoices anonymous payers may have outstanding for one receiver,
   * counting invoices the node refused in the last
   * `anonymousInvoiceExpirySeconds`. Default 4. A receiver id is easy to
   * learn, so without this a stranger could fill the receiver's whole cap.
   */
  maxAnonymousInvoicesPerReceiver?: number;
  /** How long an anonymous request's invoice stays payable. Default 600 (10 minutes). */
  anonymousInvoiceExpirySeconds?: bigint;
  /**
   * Invoices anonymous payers may get for one receiver in 24 hours, paid or
   * not. Default 16. Each one uses up one of the receiver's hashes, so without
   * this a stranger could burn them all, a few at a time.
   */
  maxAnonymousInvoicesPerReceiverPerDay?: number;
  /**
   * Most CKB, in shannons, a UDT claim cell may front for the receiver's own
   * cell (its receiver capacity, which the receiver repays in the UDT). It
   * grows with the receiver's lock. Default 300 CKB.
   */
  maxFrontedCapacity?: bigint;
  /**
   * Receivers with no payment in progress and no activity (registration,
   * add_hashes, an authenticated call, a payment) for this many days are
   * dropped. Default 90.
   */
  pruneIdleReceiversAfterDays?: number;
  /** Largest invoice amount, in shannons or UDT base units. Default 2^128 − 1. */
  maxInvoiceAmount?: bigint;
  /** Longest invoice description, in UTF-8 bytes. Default 512. */
  maxDescriptionBytes?: number;
  /** Most receivers the LSP will keep. Default 50,000. */
  maxReceivers?: number;
  /** FAILED payments are dropped from the state this many days after they failed. Default 30. */
  pruneFailedAfterDays?: number;
  /** Unused hashes one receiver may have registered. Default 256. */
  maxFreeHashesPerReceiver?: number;
  /** How long an unpaid invoice stays payable. */
  invoiceExpirySeconds: bigint;
  /** Delivers the wake-up push. Must not carry payment details. */
  wake: (endpoint: string) => Promise<void>;
  /**
   * TEST ONLY. Makes claim cells expire this many seconds after creation
   * instead of at E_in − Δ_settle, so the refund path can be exercised without
   * waiting hours. An earlier expiry is always safe for the LSP.
   */
  testClaimExpirySeconds?: bigint;
  /** UDTs this LSP accepts besides CKB. */
  udts?: LspUdt[];
  log?: (message: string) => void;
};

type ReceiverRecord = {
  id: string;
  /** Random bearer token, for receivers registered without an auth hash. */
  token: string;
  /** sha256 of the receiver's own bearer token, when it supplied one. */
  authHash?: Hex;
  lock: { codeHash: Hex; hashType: string; args: Hex };
  nodePubkey?: string;
  wakeEndpoint?: string;
  hashAlgorithm: HashAlgorithm;
  hashes: Record<Hex, "free" | "used">;
  /** The receiver's last registration, add_hashes or authenticated call. */
  activeAtMs?: number;
};

type CellRecord = {
  txHash: Hex;
  index: number;
  args: Hex;
  capacity: string;
  receiverCapacity: string;
  change: string;
  expirySeconds: string;
  /** The signed creation transaction, kept so that it can be sent again. */
  signedTx?: Hex;
  /** UDT amount in the cell, for a UDT claim cell. */
  udtAmount?: string;
  /**
   * While the creation transaction is unknown to the node: another committed
   * transaction seen spending one of its inputs, and when it was first seen.
   */
  conflict?: { txHash: Hex; firstSeenAtMs: number };
  /**
   * How far the search for the spender of each input ("txHash:index") has
   * read the indexer: the block number to go on from, so that a busy lock is
   * read a page per tick until the spend is found rather than cut off.
   */
  searchedTo?: Record<string, string>;
};

type PaymentRecord = {
  paymentHash: Hex;
  receiverId: string;
  amount: string;
  /** The UDT the payment is in (its type script); CKB when absent. */
  udt?: { codeHash: Hex; hashType: string; args: Hex };
  invoice: string;
  state: PaymentState;
  createdAtMs: number;
  /** The last time the invoice was seen still unpaid. The TLC arrived later. */
  lastUnpaidAtMs?: number;
  /** When the incoming TLC was first seen. */
  heldAtMs?: number;
  /** The peer the incoming TLC came through. */
  upstreamPeer?: string;
  /**
   * When the incoming TLC expires, read from the node. If the node did not
   * report it, a lower bound: (last seen unpaid) + D_final.
   */
  eInMs?: number;
  outgoingInvoice?: string;
  cell?: CellRecord;
  refundTxHash?: Hex;
  preimage?: Hex;
  settleCalled?: boolean;
  note?: string;
  /** Requested without the receiver's or a known payer's key: held to the anonymous cap. */
  anonymous?: boolean;
  /** Requested with a payer key (`payerKeyHashes`): uses the exposure kept for known payers. */
  payerKey?: boolean;
  /** The node refused to issue the invoice: the hash is burned, no invoice exists. */
  issueFailed?: boolean;
  history: { atMs: number; state: PaymentState; note?: string }[];
};

type State = {
  receivers: Record<string, ReceiverRecord>;
  payments: Record<Hex, PaymentRecord>;
  /**
   * The used hashes of receivers dropped for being idle, by receiver id. They
   * stay single use, and a receiver that registers again under the same id
   * (same lock and auth hash) gets them back as its own used hashes.
   */
  retired?: Record<string, Hex[]>;
};

export type PendingPayment = {
  paymentHash: Hex;
  amount: string;
  state: PaymentState;
  /** What path A would deliver. */
  netPathA: string;
  eInMs?: number;
  cell?: CellRecord;
};

export class LspError extends Error {}

const ID_HEX_LEN = 32;
const MAX_HASHES_PER_CALL = 64;
/** A receiver's lock args: the LSP fronts a cell under that lock on path B, so its size is bounded. */
const MAX_LOCK_ARGS_BYTES = 64;
const MAX_WAKE_ENDPOINT_CHARS = 256;
const DAY_MS = 86_400_000;
/** A spend of a pending claim cell's input must be seen this far apart before the cell is given up. */
const CONFLICT_RECHECK_MS = 60_000;
/** Indexer entries read per tick when looking for the spender of a claim-cell input; the search goes on from there next tick. */
const MAX_SPENDER_SEARCH = 1000;
/** Blocks read again below where an earlier search stopped, in case a reorg moved a spend there. */
const SPENDER_SEARCH_REORG_MARGIN = 100n;
const DEFAULT_MAX_PAYER_KEY_CELLS_PER_LOCK = 5;
const U128_MAX = (1n << 128n) - 1n;
const U64_MAX = (1n << 64n) - 1n;
const sha256Hex = (s: string) => `0x${createHash("sha256").update(s).digest("hex")}`;
/** An own property of a record keyed by untrusted strings ("__proto__" is not a receiver). */
const own = <T>(record: Record<string, T>, key: string): T | undefined =>
  typeof key === "string" && Object.hasOwn(record, key) ? record[key] : undefined;

function sameString(a: string, b: string) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

const applyFee = (amount: bigint, fee: Fee) => amount - fee.base - (amount * fee.ppm) / 1_000_000n;
const CKB_SHANNONS = 100_000_000n;
const plainScript = (s: ccc.ScriptLike) => {
  const x = ccc.Script.from(s);
  return { codeHash: x.codeHash, hashType: x.hashType as string, args: x.args };
};
/** CKB (shannons) in UDT units at the quoted rate, rounded up. */
const toUdt = (u: LspUdt, shannons: bigint) => (shannons * u.unitsPerCkb + CKB_SHANNONS - 1n) / CKB_SHANNONS;
/** A UDT payment's net after a path's fee: `ppm`, plus `base` converted at the rate. */
const udtNet = (u: LspUdt, amount: bigint, fee: Fee) => amount - toUdt(u, fee.base) - (amount * fee.ppm) / 1_000_000n;

export class AsyncReceiveLsp {
  private state: State = { receivers: {}, payments: {} };
  private refundLock!: ccc.Script;
  private ticking = false;
  /** Payments some caller is working on right now. */
  private busy = new Set<Hex>();
  /** Every registered hash → its receiver, for the single-use check. */
  private hashOwner = new Map<string, string>();
  /** When idle receivers were last looked for (at most hourly). */
  private prunedIdleAtMs = 0;

  constructor(private readonly config: LspConfig) {
    if (existsSync(config.statePath)) {
      this.state = JSON.parse(readFileSync(config.statePath, "utf8")) as State;
    }
    for (const receiver of Object.values(this.state.receivers)) {
      // Records from before activity was tracked count from now.
      receiver.activeAtMs ??= Date.now();
      for (const hash of Object.keys(receiver.hashes)) {
        this.hashOwner.set(hash, receiver.id);
      }
    }
    for (const [id, hashes] of Object.entries(this.state.retired ?? {})) {
      for (const hash of hashes) {
        this.hashOwner.set(hash, id);
      }
    }
  }

  async init() {
    this.refundLock = (await this.config.signer.getRecommendedAddressObj()).script;
  }

  private log(message: string) {
    this.config.log?.(message);
  }

  private persist() {
    const tmp = `${this.config.statePath}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state, null, 2));
    renameSync(tmp, this.config.statePath);
  }

  private move(payment: PaymentRecord, state: PaymentState, note?: string) {
    payment.state = state;
    payment.note = note;
    payment.history.push({ atMs: Date.now(), state, note });
    this.persist();
    this.log(`${payment.paymentHash.slice(0, 10)}… → ${state}${note ? ` (${note})` : ""}`);
  }

  // ------------------------------------------------------------ public API

  /** The configured UDT matching a type script, if any. */
  private findUdt(script: ccc.ScriptLike): LspUdt | undefined {
    const hash = ccc.Script.from(script).hash();
    return (this.config.udts ?? []).find((u) => ccc.Script.from(u.script).hash() === hash);
  }

  /** The UDT a payment is in, or undefined for CKB. */
  private udtOf(payment: PaymentRecord): LspUdt | undefined {
    if (!payment.udt) {
      return undefined;
    }
    const udt = this.findUdt(payment.udt as ccc.ScriptLike);
    if (!udt) {
      throw new LspError("the payment is in a UDT this LSP no longer accepts");
    }
    return udt;
  }

  /** What a UDT claim cell holds, for building its refund. */
  private claimUdt(payment: PaymentRecord): ClaimUdt | undefined {
    const udt = this.udtOf(payment);
    return udt && { script: udt.script, cellDeps: udt.cellDeps, amount: BigInt(payment.cell!.udtAmount ?? "0") };
  }

  /** A payment's net after a path's fee, in its own unit. */
  private netOf(payment: PaymentRecord, fee: Fee): bigint {
    const udt = this.udtOf(payment);
    return udt ? udtNet(udt, BigInt(payment.amount), fee) : applyFee(BigInt(payment.amount), fee);
  }

  async getInfo() {
    const c = this.config;
    return {
      claimLock: { ...c.deployment, hashType: "data2" },
      refundLock: {
        codeHash: this.refundLock.codeHash,
        hashType: this.refundLock.hashType,
        args: this.refundLock.args,
      },
      refundLockHash: lockHash20(this.refundLock),
      currency: c.currency,
      network: c.currency === "Fibb" ? "mainnet" : c.currency === "Fibt" ? "testnet" : "devnet",
      feePathA: { base: c.feePathA.base.toString(), ppm: c.feePathA.ppm.toString() },
      feePathB: { base: c.feePathB.base.toString(), ppm: c.feePathB.ppm.toString() },
      dFinalMs: c.dFinalMs.toString(),
      deltaSettleMs: c.deltaSettleMs.toString(),
      tWakeMs: c.tWakeMs.toString(),
      deltaMarginMs: c.deltaMarginMs.toString(),
      minConfirmations: c.minConfirmations ?? 24,
      nodePubkey: (await c.fiber.nodeInfo()).pubkey,
      udts: (c.udts ?? []).map((u) => ({
        name: u.name,
        script: plainScript(u.script),
        cellDeps: u.cellDeps.map((d) => {
          const dep = ccc.CellDep.from(d);
          return { outPoint: { txHash: dep.outPoint.txHash, index: Number(dep.outPoint.index) }, depType: dep.depType };
        }),
        unitsPerCkb: u.unitsPerCkb.toString(),
      })),
    };
  }

  register(params: {
    lock: ccc.ScriptLike;
    nodePubkey?: string;
    wakeEndpoint?: string;
    hashAlgorithm: HashAlgorithm;
    hashes: Hex[];
    /**
     * sha256 of a bearer token the receiver derives itself. With it the
     * receiver id is a function of (lock, authHash), so registering again from
     * another device lands on the same record instead of creating a new one.
     */
    authHash?: Hex;
  }, beforeCreate?: () => void) {
    const lock = ccc.Script.from(params.lock);
    if (params.hashAlgorithm !== "ckb_hash" && params.hashAlgorithm !== "sha256") {
      throw new LspError("hash_algorithm must be ckb_hash or sha256");
    }
    if (params.authHash !== undefined && !/^0x[0-9a-f]{64}$/.test(params.authHash)) {
      throw new LspError("auth_hash must be 32 bytes of lower-case hex");
    }
    if (params.nodePubkey !== undefined && !/^[0-9a-f]{66}$/.test(params.nodePubkey)) {
      throw new LspError("node_pubkey must be a 33-byte compressed public key in hex");
    }
    // Path B fronts a cell under this lock, and the record is kept: both are bounded.
    if (ccc.bytesFrom(lock.args).length > MAX_LOCK_ARGS_BYTES) {
      throw new LspError(`lock args must be at most ${MAX_LOCK_ARGS_BYTES} bytes`);
    }
    if (params.wakeEndpoint !== undefined && (typeof params.wakeEndpoint !== "string" || params.wakeEndpoint.length > MAX_WAKE_ENDPOINT_CHARS)) {
      throw new LspError(`wake_endpoint must be a string of at most ${MAX_WAKE_ENDPOINT_CHARS} characters`);
    }
    const id = params.authHash
      ? createHash("sha256").update(lock.hash()).update(params.authHash).digest("hex").slice(0, ID_HEX_LEN)
      : ccc.hexFrom(randomBytes(ID_HEX_LEN / 2)).slice(2);
    const existing = own(this.state.receivers, id);
    if (existing) {
      // Registering again only tells the caller where it stands. Adding
      // hashes to an existing record needs the token (add_hashes): otherwise
      // anyone who saw the first registration could fill the pool with hashes
      // the receiver cannot open.
      existing.activeAtMs = Date.now();
      this.persist();
      return { receiverId: id, token: "", registered: Object.keys(existing.hashes).length };
    }
    const maxReceivers = this.config.maxReceivers ?? 50_000;
    if (Object.keys(this.state.receivers).length >= maxReceivers) {
      throw new LspError("this LSP is not taking new receivers");
    }
    const receiver: ReceiverRecord = {
      id,
      token: params.authHash ? "" : ccc.hexFrom(randomBytes(24)).slice(2),
      authHash: params.authHash,
      lock: { codeHash: lock.codeHash, hashType: lock.hashType, args: lock.args },
      nodePubkey: params.nodePubkey,
      wakeEndpoint: params.wakeEndpoint,
      hashAlgorithm: params.hashAlgorithm,
      hashes: {},
      activeAtMs: Date.now(),
    };
    // A receiver dropped for being idle and registering again (same lock and
    // auth hash, so the same id) gets back the hashes its payments used: its
    // page re-sends its pool from the start, and those are skipped, not refused.
    if (params.authHash) {
      for (const hash of this.state.retired?.[id] ?? []) {
        receiver.hashes[hash] = "used";
      }
      for (const p of Object.values(this.state.payments)) {
        if (p.receiverId === id) {
          receiver.hashes[p.paymentHash] = "used";
        }
      }
    }
    this.checkNewHashes(receiver, params.hashes);
    // Only a registration that creates a receiver is rate-limited (the front end's per-address limit).
    beforeCreate?.();
    this.state.receivers[receiver.id] = receiver;
    if (this.state.retired?.[id]) {
      delete this.state.retired[id];
    }
    for (const hash of Object.keys(receiver.hashes)) {
      this.hashOwner.set(hash, id);
    }
    this.addHashesTo(receiver, params.hashes);
    return {
      receiverId: receiver.id,
      token: receiver.token,
      registered: Object.keys(receiver.hashes).length,
    };
  }

  addHashes(receiverId: string, token: string, hashes: Hex[]) {
    const receiver = this.authenticate(receiverId, token);
    receiver.activeAtMs = Date.now();
    this.addHashesTo(receiver, hashes);
    return {
      free: this.freeHashes(receiverId),
      registered: Object.keys(receiver.hashes).length,
    };
  }

  /** Validates a batch of hashes in full before any of it is stored. */
  private checkNewHashes(receiver: ReceiverRecord | undefined, hashes: Hex[]) {
    if (!Array.isArray(hashes) || hashes.length > MAX_HASHES_PER_CALL) {
      throw new LspError(`at most ${MAX_HASHES_PER_CALL} hashes per call`);
    }
    const fresh = new Set<string>();
    for (const hash of hashes) {
      if (typeof hash !== "string" || !/^0x[0-9a-f]{64}$/.test(hash)) {
        throw new LspError("payment hash must be 32 bytes of lower-case hex");
      }
      if (receiver?.hashes[hash] !== undefined) {
        continue; // registering the same hash again is a no-op
      }
      // A hash is single use across the whole LSP, not just per receiver.
      if (this.hashOwner.has(hash) || this.state.payments[hash]) {
        throw new LspError(`payment hash already registered: ${hash}`);
      }
      fresh.add(hash);
    }
    const free = receiver ? Object.values(receiver.hashes).filter((s) => s === "free").length : 0;
    const limit = this.config.maxFreeHashesPerReceiver ?? 256;
    if (free + fresh.size > limit) {
      throw new LspError(`a receiver may hold at most ${limit} unused hashes`);
    }
  }

  private addHashesTo(receiver: ReceiverRecord, hashes: Hex[]) {
    this.checkNewHashes(receiver, hashes);
    for (const hash of hashes) {
      if (receiver.hashes[hash] === undefined) {
        receiver.hashes[hash] = "free";
        this.hashOwner.set(hash, receiver.id);
      }
    }
    this.persist();
  }

  private freeHashes(receiverId: string) {
    return Object.values(this.state.receivers[receiverId].hashes).filter((s) => s === "free")
      .length;
  }

  /** Whether `token` is this receiver's own bearer token. */
  private isReceiverToken(receiver: ReceiverRecord, token: string) {
    return (
      typeof token === "string" &&
      token !== "" &&
      (receiver.authHash ? sameString(sha256Hex(token), receiver.authHash) : sameString(receiver.token, token))
    );
  }

  /** Whether `token` is one of the configured payer keys. */
  private isPayerKey(token: string) {
    if (typeof token !== "string" || token === "") {
      return false;
    }
    const h = sha256Hex(token);
    return (this.config.payerKeyHashes ?? []).some((k) => sameString(k.toLowerCase(), h));
  }

  private authenticate(receiverId: string, token: string): ReceiverRecord {
    const receiver = own(this.state.receivers, receiverId);
    if (!receiver || !this.isReceiverToken(receiver, token)) {
      throw new LspError("unknown receiver or bad token");
    }
    // Kept alive by its own calls; written at most once a day.
    if (Date.now() - (receiver.activeAtMs ?? 0) > DAY_MS) {
      receiver.activeAtMs = Date.now();
      this.persist();
    }
    return receiver;
  }

  /**
   * Public: whose hash this is. A payer handed an invoice by a third party (for
   * example a game operator that holds a stake) can check, before paying, that
   * the payment can only be settled with the preimage of this receiver, whose
   * lock is shown. Only hashes that back an invoice issued here are known:
   * an unused hash is not disclosed, so a hash seen elsewhere cannot be turned
   * into a receiver id before it is used. The receiver id is not disclosed
   * either: whoever saw an invoice could otherwise ask for invoices in the
   * receiver's name and use up its hashes.
   */
  paymentOwner(paymentHash: string) {
    const payment = own(this.state.payments, paymentHash);
    const receiver = payment && !payment.issueFailed && payment.invoice ? own(this.state.receivers, payment.receiverId) : undefined;
    if (!receiver) {
      throw new LspError("unknown payment hash");
    }
    return {
      lock: receiver.lock,
      lockHash: ccc.Script.from(receiver.lock).hash(),
      hashAlgorithm: receiver.hashAlgorithm,
    };
  }

  /**
   * Public: anyone who wants to pay the receiver asks for an invoice.
   *
   * `token`, when given, must be the receiver's own bearer token or a payer
   * key listed in `payerKeyHashes`; such requests may use the receiver's whole
   * open-invoice cap. Requests without one are anonymous: they share a small
   * cap per receiver and a daily budget, and their invoices expire sooner.
   *
   * `paymentHash`, when given, picks which of the receiver's unused hashes
   * backs the invoice. The receiver itself (its own token) may choose, and so
   * may a payer key the LSP knows: a payer that pays only invoices on hashes
   * the receiver committed to elsewhere (a game's bounty, pinned in a
   * transaction the player signed) asks for exactly that hash, so that it
   * never pays an invoice on a hash whose preimage anyone but the receiver
   * may know (this LSP included). Anonymous callers may not choose: they
   * could otherwise burn a receiver's chosen hashes (a seller's sale).
   */
  async requestInvoice(params: { receiverId: string; amount: bigint; description?: string; udt?: ccc.ScriptLike; token?: string; paymentHash?: Hex }) {
    const c = this.config;
    const udt = params.udt === undefined ? undefined : this.findUdt(params.udt);
    if (params.udt !== undefined && !udt) {
      throw new LspError("this LSP does not accept that UDT");
    }
    const receiver = own(this.state.receivers, params.receiverId);
    if (!receiver) {
      throw new LspError("unknown receiver");
    }
    let anonymous = true;
    let byReceiver = false;
    let byPayer = false;
    if (params.token !== undefined && params.token !== "") {
      byReceiver = this.isReceiverToken(receiver, params.token);
      byPayer = !byReceiver && this.isPayerKey(params.token);
      if (byReceiver || byPayer) {
        anonymous = false;
      } else {
        throw new LspError("bad token");
      }
    }
    // On path B a UDT payment has the LSP front the receiver's cell in CKB, repaid
    // in the UDT at `unitsPerCkb`: an exchange. It is offered only to the payers
    // the LSP knows and to the receiver itself (a sale it asked for), never to
    // anyone with some of the UDT. A receiver with no node is paid on path B only.
    if (udt && anonymous && !receiver.nodePubkey) {
      throw new LspError(
        "this receiver is paid on chain, which for a UDT payment needs a known payer's key or the receiver's own token",
      );
    }
    if (params.paymentHash !== undefined) {
      if (!byReceiver && !byPayer) {
        throw new LspError("only the receiver itself or a known payer may choose the payment hash");
      }
      if (typeof params.paymentHash !== "string" || !/^0x[0-9a-f]{64}$/.test(params.paymentHash)) {
        throw new LspError("payment hash must be 32 bytes of lower-case hex");
      }
      if (!Object.hasOwn(receiver.hashes, params.paymentHash) || receiver.hashes[params.paymentHash] !== "free") {
        throw new LspError("that payment hash is not an unused hash of this receiver");
      }
    }
    // Everything the node could refuse is checked before a hash is burned.
    if (typeof params.amount !== "bigint") {
      throw new LspError("amount must be an integer");
    }
    if ((udt ? udtNet(udt, params.amount, c.feePathA) : applyFee(params.amount, c.feePathA)) <= 0n) {
      throw new LspError("amount does not cover the fee");
    }
    const maxAmount = c.maxInvoiceAmount !== undefined && c.maxInvoiceAmount < U128_MAX ? c.maxInvoiceAmount : U128_MAX;
    if (params.amount > maxAmount) {
      throw new LspError(`amount must be at most ${maxAmount}`);
    }
    const maxDescription = c.maxDescriptionBytes ?? 512;
    if (params.description !== undefined && (typeof params.description !== "string" || Buffer.byteLength(params.description, "utf8") > maxDescription)) {
      throw new LspError(`description must be a string of at most ${maxDescription} bytes`);
    }
    const paymentHash = params.paymentHash ?? (Object.keys(receiver.hashes) as Hex[]).find(
      (h) => receiver.hashes[h] === "free",
    );
    if (!paymentHash) {
      throw new LspError("receiver has no unused payment hashes");
    }
    const mine = Object.values(this.state.payments).filter((p) => p.receiverId === receiver.id);
    const open = mine.filter((p) => p.state === "OPEN").length;
    if (open >= (c.maxOpenInvoicesPerReceiver ?? 32)) {
      throw new LspError("this receiver has too many unpaid invoices; try again later");
    }
    const anonymousExpiry = c.anonymousInvoiceExpirySeconds ?? 600n;
    const expirySeconds = anonymous && anonymousExpiry < c.invoiceExpirySeconds ? anonymousExpiry : c.invoiceExpirySeconds;
    if (anonymous) {
      const since = Date.now() - Number(anonymousExpiry) * 1000;
      const held = mine.filter(
        (p) => p.anonymous && (p.state === "OPEN" || (p.issueFailed && p.createdAtMs > since)),
      ).length;
      if (held >= (c.maxAnonymousInvoicesPerReceiver ?? 4)) {
        throw new LspError(
          "this receiver has too many unpaid invoices from unauthenticated payers; try again later, or authenticate",
        );
      }
      const today = mine.filter((p) => p.anonymous && p.createdAtMs > Date.now() - DAY_MS).length;
      if (today >= (c.maxAnonymousInvoicesPerReceiverPerDay ?? 16)) {
        throw new LspError(
          "this receiver has had today's invoices for unauthenticated payers; try again tomorrow, or authenticate",
        );
      }
    }
    // Burn the hash before talking to the node: a hash must never back two
    // invoices, even if the call below fails (the node may have issued one
    // whose answer was lost).
    receiver.hashes[paymentHash] = "used";
    const payment: PaymentRecord = {
      paymentHash,
      receiverId: receiver.id,
      amount: params.amount.toString(),
      ...(udt ? { udt: plainScript(udt.script) as PaymentRecord["udt"] } : {}),
      invoice: "",
      state: "OPEN",
      createdAtMs: Date.now(),
      ...(anonymous ? { anonymous: true } : {}),
      ...(byPayer ? { payerKey: true } : {}),
      history: [{ atMs: Date.now(), state: "OPEN" }],
    };
    let invoice: string;
    // Recorded first, so that concurrent requests count it against the caps;
    // busy keeps tick() off it until the node has answered.
    this.state.payments[paymentHash] = payment;
    this.busy.add(paymentHash);
    try {
      this.persist();
      ({ invoice_address: invoice } = await c.fiber.newHoldInvoice({
        amount: params.amount,
        paymentHash,
        hashAlgorithm: receiver.hashAlgorithm,
        currency: c.currency,
        finalExpiryDeltaMs: c.dFinalMs,
        expirySeconds,
        description: params.description,
        udtTypeScript: udt?.script,
      }));
    } catch (err) {
      // No invoice to pay: a final FAILED record keeps the hash out of use and,
      // for an anonymous request, counts against the anonymous cap for a while.
      payment.issueFailed = true;
      this.move(payment, "FAILED", `node refused the invoice: ${(err as Error).message}`);
      throw new LspError("the node could not issue the invoice");
    } finally {
      this.busy.delete(paymentHash);
    }
    payment.invoice = invoice;
    this.persist();
    return { invoice, paymentHash };
  }

  listPending(receiverId: string, token: string): PendingPayment[] {
    this.authenticate(receiverId, token);
    return Object.values(this.state.payments)
      .filter(
        (p) =>
          p.receiverId === receiverId &&
          ["HELD", "FORWARDING", "CELL_PENDING", "CELL_LIVE"].includes(p.state),
      )
      .map((p) => ({
        paymentHash: p.paymentHash,
        amount: p.amount,
        state: p.state,
        netPathA: this.netOf(p, this.config.feePathA).toString(),
        eInMs: p.eInMs,
        cell: p.cell,
      }));
  }

  /** Every payment of this receiver, finished ones included, newest first. */
  listPayments(receiverId: string, token: string) {
    const receiver = this.authenticate(receiverId, token);
    const payments = Object.values(this.state.payments)
      .filter((p) => p.receiverId === receiverId)
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .map((p) => ({
        paymentHash: p.paymentHash,
        amount: p.amount,
        udt: p.udt,
        state: p.state,
        createdAtMs: p.createdAtMs,
        note: p.note,
        cell: p.cell,
      }));
    return {
      payments,
      registered: Object.keys(receiver.hashes).length,
      free: this.freeHashes(receiverId),
    };
  }

  /** Path A: the receiver is online and hands over an invoice for the same hash. */
  async receive(receiverId: string, token: string, paymentHash: Hex, invoice: string) {
    const receiver = this.authenticate(receiverId, token);
    const payment = own(this.state.payments, paymentHash);
    if (!payment || payment.receiverId !== receiver.id) {
      throw new LspError("unknown payment");
    }
    if (payment.state !== "HELD") {
      throw new LspError(`payment is ${payment.state}, path A needs HELD`);
    }
    if (payment.cell) {
      throw new LspError("a claim cell exists for this payment");
    }
    if (this.busy.has(paymentHash)) {
      throw new LspError("payment is being processed, try again");
    }
    this.busy.add(paymentHash);
    try {
      return await this.forward(payment, invoice);
    } finally {
      this.busy.delete(paymentHash);
    }
  }

  private async forward(payment: PaymentRecord, invoice: string) {
    const paymentHash = payment.paymentHash;
    const c = this.config;
    const receiver = this.state.receivers[payment.receiverId];
    if (!receiver.nodePubkey) {
      throw new LspError("this receiver registered no Fiber node; it is paid on chain");
    }
    const parsed = await c.fiber.parseInvoice(invoice);
    if (parsed.invoice.data.payment_hash !== paymentHash) {
      throw new LspError("invoice payment hash differs from the held payment");
    }
    const attr = (name: string) =>
      parsed.invoice.data.attrs.find((a) => name in a)?.[name] as string | undefined;
    // Only the node named at registration is paid, whoever holds the token.
    if (attr("payee_public_key") !== receiver.nodePubkey) {
      throw new LspError("invoice is not issued by the receiver's registered node");
    }
    // Same hash under another algorithm is a different lock: the preimage
    // that opens it would not open the payment held here.
    if ((attr("hash_algorithm") ?? "ckb_hash") !== receiver.hashAlgorithm) {
      throw new LspError("invoice uses a different hash algorithm than the held payment");
    }
    // The outgoing invoice is in the same unit as the held payment: CKB for CKB,
    // and the same UDT for a UDT payment.
    const udt = this.udtOf(payment);
    const invoiceUdt = attr("udt_script");
    if (udt) {
      if (invoiceUdt !== ccc.hexFrom(ccc.Script.from(udt.script).toBytes())) {
        throw new LspError("invoice must be in the same UDT as the held payment");
      }
    } else if (invoiceUdt !== undefined) {
      throw new LspError("invoice is denominated in a UDT");
    }
    const amount = BigInt(payment.amount);
    const net = this.netOf(payment, c.feePathA);
    const asked = parsed.invoice.amount ? BigInt(parsed.invoice.amount) : 0n;
    if (asked <= 0n || asked > net) {
      throw new LspError(`invoice amount must be between 1 and the net amount ${net}`);
    }
    const remaining = BigInt(payment.eInMs!) - BigInt(Date.now());
    if (remaining < c.dMinMs + c.dRandMs + c.dFwdMs) {
      throw new LspError("too close to the incoming TLC expiry for path A");
    }
    if ((await c.fiber.invoiceStatus(paymentHash)) !== "Received") {
      throw new LspError("the incoming payment is no longer held");
    }
    // Re-checked after the awaits above; `busy` keeps the tick out meanwhile.
    if (payment.state !== "HELD" || payment.cell) {
      throw new LspError(`payment is ${payment.state}, path A needs HELD`);
    }

    payment.outgoingInvoice = invoice;
    this.move(payment, "FORWARDING");
    try {
      await c.fiber.sendPayment({
        invoice,
        // Keep the outgoing TLC expiring at least D_fwd before the incoming one.
        tlcExpiryLimitMs: remaining - c.dFwdMs,
        // Routing must be paid out of what the LSP keeps, never out of pocket.
        maxFeeAmount: amount - asked,
      });
    } catch (err) {
      // The node may have taken the payment even though the call failed. The
      // payment stays FORWARDING and the next tick asks the node what happened.
      throw new LspError(`forwarding failed: ${(err as Error).message}`);
    }
    return { state: payment.state };
  }

  getPayment(paymentHash: Hex) {
    return this.state.payments[paymentHash];
  }

  // ----------------------------------------------------------- state machine

  /** Advances every unfinished payment by one step. Call it periodically. */
  async tick() {
    if (this.ticking) {
      return;
    }
    this.ticking = true;
    try {
      this.pruneFailed();
      this.pruneIdleReceivers();
      for (const payment of Object.values(this.state.payments)) {
        if (FINAL_STATES.includes(payment.state) || this.busy.has(payment.paymentHash)) {
          continue;
        }
        this.busy.add(payment.paymentHash);
        try {
          await this.step(payment);
        } catch (err) {
          this.log(`${payment.paymentHash.slice(0, 10)}… step failed: ${(err as Error).message}`);
        } finally {
          this.busy.delete(payment.paymentHash);
        }
      }
    } finally {
      this.ticking = false;
    }
  }

  /**
   * Drops FAILED payments some days after they failed, so that the state does
   * not grow without bound. Their hashes stay marked used on the receiver, so
   * none can back a second invoice.
   */
  private pruneFailed(now = Date.now()) {
    const cutoff = now - (this.config.pruneFailedAfterDays ?? 30) * 86_400_000;
    let pruned = 0;
    for (const [hash, p] of Object.entries(this.state.payments)) {
      const at = p.history.at(-1)?.atMs ?? p.createdAtMs;
      if (p.state === "FAILED" && at < cutoff && !this.busy.has(hash as Hex)) {
        delete this.state.payments[hash as Hex];
        pruned++;
      }
    }
    if (pruned > 0) {
      this.persist();
      this.log(`pruned ${pruned} failed payment(s)`);
    }
  }

  /**
   * Drops receivers that have been idle for some days: no registration,
   * add_hashes or authenticated call, and no payment created or moved. A
   * receiver with a payment still in progress is always kept. Its used hashes
   * are kept (`retired`), so they stay used, and a receiver that registers
   * again under the same lock and auth hash is not refused for them.
   */
  private pruneIdleReceivers(now = Date.now()) {
    if (now - this.prunedIdleAtMs < 3_600_000) {
      return;
    }
    this.prunedIdleAtMs = now;
    const cutoff = now - (this.config.pruneIdleReceiversAfterDays ?? 90) * DAY_MS;
    const lastSeen = new Map<string, number>();
    const inProgress = new Set<string>();
    for (const p of Object.values(this.state.payments)) {
      const at = Math.max(p.createdAtMs, p.history.at(-1)?.atMs ?? 0);
      lastSeen.set(p.receiverId, Math.max(lastSeen.get(p.receiverId) ?? 0, at));
      if (!FINAL_STATES.includes(p.state) || this.busy.has(p.paymentHash)) {
        inProgress.add(p.receiverId);
      }
    }
    let pruned = 0;
    for (const [id, r] of Object.entries(this.state.receivers)) {
      if (inProgress.has(id) || Math.max(r.activeAtMs ?? now, lastSeen.get(id) ?? 0) >= cutoff) {
        continue;
      }
      // Unused hashes are released; used ones stay single use, kept under the
      // receiver's id so that it can register again (see register()).
      const used: Hex[] = [];
      for (const [hash, s] of Object.entries(r.hashes) as [Hex, "free" | "used"][]) {
        if (s === "used") {
          used.push(hash);
        } else {
          this.hashOwner.delete(hash);
        }
      }
      if (used.length > 0) {
        (this.state.retired ??= {})[id] = used;
      }
      delete this.state.receivers[id];
      pruned++;
    }
    if (pruned > 0) {
      this.persist();
      this.log(`pruned ${pruned} idle receiver(s)`);
    }
  }

  private async step(payment: PaymentRecord) {
    switch (payment.state) {
      case "OPEN":
        return this.stepOpen(payment);
      case "HELD":
        return this.stepHeld(payment);
      case "FORWARDING":
        return this.stepForwarding(payment);
      case "CELL_PENDING":
        return this.stepCellPending(payment);
      case "CELL_LIVE":
        return this.stepCellLive(payment);
      case "CLAIMED":
        return this.stepClaimed(payment);
      case "REFUNDING":
        return this.stepRefunding(payment);
    }
  }

  private async stepOpen(payment: PaymentRecord) {
    if (!payment.invoice) {
      // The process stopped while the node was issuing this invoice. If the
      // node has it, carry on as usual; if not, nothing can be paid.
      const known = await this.config.fiber.invoiceStatus(payment.paymentHash).then(
        () => true,
        () => false,
      );
      if (!known) {
        payment.issueFailed = true;
        this.move(payment, "FAILED", "the node has no invoice for this hash");
        return;
      }
    }
    const status = await this.config.fiber.invoiceStatus(payment.paymentHash);
    if (status === "Open") {
      payment.lastUnpaidAtMs = Date.now(); // kept in memory; a restart falls back to an older, safer value
    } else if (status === "Received") {
      payment.heldAtMs = Date.now();
      // The node only accepts a final-hop TLC that still has the invoice's
      // final_expiry_delta left when it arrives, and it arrived after the last
      // time the invoice was seen unpaid. That makes this a lower bound on
      // E_in even if this process was slow or down when the TLC came in.
      const bound = (payment.lastUnpaidAtMs ?? payment.createdAtMs) + Number(this.config.dFinalMs);
      // Better: the TLC itself, which carries its real expiry and says which
      // peer it came through.
      const tlc = await this.config.fiber.incomingTlc(payment.paymentHash).catch(() => undefined);
      payment.upstreamPeer = tlc?.peer;
      payment.eInMs = tlc ? Number(tlc.expiryMs) : bound;
      this.move(payment, "HELD");
      const receiver = this.state.receivers[payment.receiverId];
      if (receiver.wakeEndpoint) {
        this.config
          .wake(receiver.wakeEndpoint)
          .catch((err) => this.log(`wake failed: ${(err as Error).message}`));
      }
    } else if (status === "Cancelled" || status === "Expired") {
      this.move(payment, "FAILED", `invoice ${status.toLowerCase()} before payment`);
    }
  }

  private async stepHeld(payment: PaymentRecord) {
    const c = this.config;
    const receiver = this.state.receivers[payment.receiverId];
    const now = BigInt(Date.now());
    const eIn = BigInt(payment.eInMs!);
    const pathAOpen = !!receiver.nodePubkey && now + c.dMinMs + c.dRandMs + c.dFwdMs <= eIn;

    // Give an online-capable receiver T_wake to show up before going on chain.
    if (receiver.nodePubkey && now - BigInt(payment.heldAtMs!) < c.tWakeMs) {
      return;
    }

    // Never pay out against a payment the node is no longer holding.
    const status = await c.fiber.invoiceStatus(payment.paymentHash);
    if (status !== "Received") {
      this.move(payment, "FAILED", `incoming payment is ${status.toLowerCase()}, no longer held`);
      return;
    }

    const amount = BigInt(payment.amount);
    const receiverLock = ccc.Script.from(receiver.lock);
    const tClaimMs = eIn - c.deltaSettleMs;
    const inTime = now + c.wMinMs + c.deltaMarginMs <= tClaimMs;
    const udt = this.udtOf(payment);
    let pathBOpen: boolean;
    let receiverCapacity: bigint;
    let capacity: bigint;
    let udtAmount: bigint | undefined;
    if (udt) {
      // The LSP fronts the receiver's UDT cell and takes its capacity back in
      // UDT, at the quoted rate, out of the payment.
      ({ capacity, receiverCapacity } = udtClaimCellCapacity(receiverLock, this.refundLock, udt.script));
      udtAmount = udtNet(udt, amount, c.feePathB) - toUdt(udt, receiverCapacity);
      // The receiver's lock sets how much CKB is fronted, repaid only in the UDT.
      // Fronted only for an invoice a known payer or the receiver itself asked
      // for (see requestInvoice): an anonymous one goes back if path A does not take it.
      pathBOpen =
        !payment.anonymous && udtAmount > 0n && inTime && receiverCapacity <= (c.maxFrontedCapacity ?? 300n * CKB_SHANNONS);
    } else {
      receiverCapacity = applyFee(amount, c.feePathB);
      capacity = ckbClaimCellCapacity(receiverCapacity, this.refundLock).capacity;
      pathBOpen =
        receiverCapacity >= minimalCapacity(receiverLock) &&
        receiverCapacity >= (c.minPathBAmount ?? 0n) &&
        inTime;
    }

    if (pathBOpen) {
      const over = this.overExposure(payment, capacity) ?? (await this.unhealthy());
      if (!over) {
        return this.createClaimCell(payment, receiver, receiverLock, receiverCapacity, tClaimMs, udt && { udt, amount: udtAmount! });
      }
      // Room may appear as other cells are claimed or refunded; until the
      // claim window closes this payment simply waits.
      if (payment.note !== over) {
        this.move(payment, "HELD", over);
      }
      return;
    }
    if (!pathAOpen) {
      await c.fiber.cancelInvoice(payment.paymentHash);
      this.move(payment, "FAILED", "neither path is available; incoming TLC returned");
    }
  }

  private async createClaimCell(
    payment: PaymentRecord,
    receiver: ReceiverRecord,
    receiverLock: ccc.Script,
    receiverCapacity: bigint,
    tClaimMs: bigint,
    withUdt?: { udt: LspUdt; amount: bigint },
  ) {
    const c = this.config;
    const expirySeconds =
      c.testClaimExpirySeconds !== undefined
        ? BigInt(Math.floor(Date.now() / 1000)) + c.testClaimExpirySeconds
        : tClaimMs / 1000n;
    const args: ClaimArgs = {
      hashAlgorithm: receiver.hashAlgorithm,
      paymentHash: payment.paymentHash,
      receiverLockHash: lockHash20(receiverLock),
      refundLockHash: lockHash20(this.refundLock),
      expirySeconds,
      receiverCapacity,
    };
    const { capacity, change } = withUdt
      ? udtClaimCellCapacity(receiverLock, this.refundLock, withUdt.udt.script)
      : ckbClaimCellCapacity(receiverCapacity, this.refundLock);
    const tx = ccc.Transaction.from({
      outputs: [{ lock: claimLock(c.deployment, args), capacity, ...(withUdt ? { type: withUdt.udt.script } : {}) }],
      outputsData: [withUdt ? ccc.hexFrom(ccc.numLeToBytes(withUdt.amount, 16)) : "0x"],
    });
    if (withUdt) {
      // The UDT comes from the LSP's own L1 wallet; what is left over goes back to it.
      tx.addCellDeps(...withUdt.udt.cellDeps);
      await tx.completeInputsByUdt(c.signer, withUdt.udt.script);
      const left = (await tx.getInputsUdtBalance(c.client, withUdt.udt.script)) - tx.getOutputsUdtBalance(withUdt.udt.script);
      if (left > 0n) {
        tx.addOutput({ lock: this.refundLock, type: withUdt.udt.script }, ccc.numLeToBytes(left, 16));
      }
    }
    await tx.completeInputsByCapacity(c.signer);
    await tx.completeFeeBy(c.signer, 1000n);
    const signed = await c.signer.signTransaction(tx);
    const txHash = signed.hash();
    payment.cell = {
      txHash,
      index: 0,
      args: encodeClaimArgs(args),
      capacity: capacity.toString(),
      receiverCapacity: receiverCapacity.toString(),
      change: change.toString(),
      expirySeconds: expirySeconds.toString(),
      signedTx: ccc.hexFrom(signed.toBytes()),
      ...(withUdt ? { udtAmount: withUdt.amount.toString() } : {}),
    };
    // Written down before it is sent. From here on path A is closed for this
    // hash, and a restart sends this same transaction again rather than
    // building another one.
    this.move(payment, "CELL_PENDING", `claim cell ${txHash}`);
    try {
      await this.broadcastClaimCell(payment.cell);
    } catch (err) {
      // Refused on this send, but that does not show the transaction is in no
      // pool: the RPC may have taken it and lost its answer, or (ccc's
      // fallbacks, a load balancer) the answer may come from another node, one
      // that is behind and cannot resolve an input yet ("Unknown(OutPoint)").
      // Dropping it here could put a second claim cell next to it, opened by
      // the same preimage. It stays CELL_PENDING: stepCellPending sends it
      // again, and gives it up only when one of its inputs is shown spent by
      // another transaction, committed and buried (a stale cell in the
      // wallet's view, say). Nothing is marked unusable on such an answer.
      const named = unresolvedOutPoint(err);
      this.log(
        `${payment.paymentHash.slice(0, 10)}… claim cell transaction not taken on its first send${named ? ` (input ${named.txHash}:${named.index} not resolved)` : ""}: ${(err as Error).message}`,
      );
    }
  }

  private async broadcastClaimCell(cell: CellRecord) {
    try {
      await this.config.client.sendTransaction(ccc.Transaction.fromBytes(cell.signedTx!));
    } catch (err) {
      // Already in the pool or already on chain is what we want.
      if (!/Duplicated|already (exists|known)/i.test(String((err as Error).message))) {
        throw err;
      }
    }
  }

  private async stepCellPending(payment: PaymentRecord) {
    const c = this.config;
    const cell = payment.cell!;
    // The node's own answer: ccc's cache would answer "pending" (or "sent") for good once the
    // node has dropped the transaction, and it would never be sent again nor given up.
    const tx = await transactionFromNode(c.client, cell.txHash);
    if (tx?.status === "committed") {
      delete cell.conflict;
      this.move(payment, "CELL_LIVE");
      return;
    }
    if (tx && tx.status !== "rejected" && tx.status !== "unknown") {
      this.clearConflict(cell);
      return; // in the pool
    }
    if (!cell.signedTx) {
      return;
    }
    // The node does not have the transaction. That alone says nothing: a node
    // that is behind (or another backend behind a load balancer) answers
    // "unknown" for the transaction and for its inputs, and ccc returns a cell
    // it calls "unknown" as undefined, just as a dead one. The transaction is
    // only given up on once it can never confirm: one of its inputs spent by
    // another transaction that is committed and buried, seen so twice a while
    // apart. Otherwise a second claim cell could end up next to it, and one
    // preimage would open both.
    const signed = ccc.Transaction.fromBytes(cell.signedTx);
    const spent = await this.spentElsewhere(signed, cell.txHash, cell);
    if (spent === "self") {
      delete cell.conflict;
      this.move(payment, "CELL_LIVE", "claim cell transaction found committed by the indexer");
      return;
    }
    if (spent) {
      const need = BigInt(c.abandonConfirmations ?? 6);
      if (spent.confirmations < need) {
        return; // not buried yet: wait, and do not send the transaction again
      }
      const now = Date.now();
      if (cell.conflict?.txHash !== spent.txHash) {
        cell.conflict = { txHash: spent.txHash, firstSeenAtMs: now };
        this.persist();
        this.log(`${payment.paymentHash.slice(0, 10)}… claim cell input spent by ${spent.txHash}; looking again before giving up`);
        return;
      }
      if (now - cell.conflict.firstSeenAtMs < CONFLICT_RECHECK_MS) {
        return;
      }
      await this.forgetAbandoned(signed, spent.outPoint);
      payment.cell = undefined;
      this.move(payment, "HELD", `claim cell transaction can no longer confirm: an input was spent in ${spent.txHash}`);
      return;
    }
    this.clearConflict(cell);
    // Nothing shows it cannot confirm: keep waiting, and make sure the node has it.
    try {
      await this.broadcastClaimCell(cell);
      this.log(`${payment.paymentHash.slice(0, 10)}… claim cell transaction sent again`);
    } catch (err) {
      // A node that is behind may not know the inputs yet; this is not a reason to give up.
      this.log(`${payment.paymentHash.slice(0, 10)}… claim cell transaction not taken by the node: ${(err as Error).message}`);
    }
  }

  private clearConflict(cell: CellRecord) {
    if (cell.conflict) {
      delete cell.conflict;
      this.persist();
    }
  }

  /**
   * A claim-cell transaction given up on (one of its inputs is spent by
   * another transaction, committed and buried) will never confirm. ccc's cache
   * may still offer what it knows of it to the wallet: the spent input (a
   * stale cell, say one another wallet with the same key spent), and, if the
   * transaction was ever taken, its outputs (which will never exist) while its
   * other inputs are held back as spent. The spent input and the outputs are
   * marked unusable; its other inputs that the node shows live are offered again.
   */
  private async forgetAbandoned(tx: ccc.Transaction, spentInput: ccc.OutPoint) {
    const cache = (this.config.client as { cache?: Partial<ccc.ClientCache> }).cache;
    if (!cache) {
      return;
    }
    const txHash = tx.hash();
    const quiet = async (f: () => Promise<unknown> | undefined) => {
      try {
        await f();
      } catch (err) {
        this.log(`cache update failed: ${(err as Error).message}`);
      }
    };
    await quiet(() => cache.markUnusable?.(spentInput, ...tx.outputs.map((_, index) => ({ txHash, index }))));
    for (const input of tx.inputs) {
      const op = input.previousOutput;
      if (op.txHash === spentInput.txHash && op.index === spentInput.index) {
        continue;
      }
      const live = await this.config.client.getCellLive(op, true, false).catch(() => undefined);
      if (live) {
        await quiet(() => cache.markUsable?.(live));
      }
    }
  }

  /**
   * Whether an input of `tx` has been spent by a committed transaction, read
   * from the indexer (only committed transactions are indexed): "self" if that
   * transaction is `tx` itself, the other transaction, the input and its
   * confirmations if not, undefined if no such spend is found. Never inferred
   * from a cell being absent.
   *
   * Each input's lock is read in block order from the block that made the
   * input (a cell is spent once, after it is made, so the first spend found is
   * the one), at most MAX_SPENDER_SEARCH entries per input per call. Where a
   * search stops is kept on the cell record, and the next call goes on from
   * there: a busy lock is read a page at a time, never cut off.
   */
  private async spentElsewhere(
    tx: ccc.Transaction,
    txHash: Hex,
    cell?: CellRecord,
  ): Promise<"self" | { txHash: Hex; outPoint: ccc.OutPoint; confirmations: bigint } | undefined> {
    const c = this.config;
    for (const input of tx.inputs) {
      const outPoint = input.previousOutput;
      const inputKey = `${outPoint.txHash}:${Number(outPoint.index)}`;
      const prev = await c.client.getCell(outPoint).catch(() => undefined);
      const lock = prev?.cellOutput.lock ?? this.refundLock;
      // The spend comes after the cell was made: search from that block on when it is known.
      const made = await transactionFromNode(c.client, outPoint.txHash).catch(() => undefined);
      const madeAt = made?.status === "committed" && made.blockNumber !== undefined ? made.blockNumber : undefined;
      const stored = cell?.searchedTo?.[inputKey] !== undefined ? BigInt(cell.searchedTo[inputKey]) : undefined;
      const resumeAt = stored !== undefined ? stored - SPENDER_SEARCH_REORG_MARGIN : undefined;
      const from =
        resumeAt !== undefined && (madeAt === undefined || resumeAt > madeAt) ? (resumeAt > 0n ? resumeAt : 0n) : madeAt;
      // Entries up to where an earlier search stopped are read again (the reorg margin) but do not
      // count toward this call's page: each call reads up to MAX_SPENDER_SEARCH entries past it, so
      // a stretch of more than a page within the margin cannot hold the search in place.
      let counted = 0;
      let lastBlock: bigint | undefined;
      for await (const entry of c.client.findTransactions(
        {
          script: lock,
          scriptType: "lock",
          scriptSearchMode: "exact",
          ...(from !== undefined ? { filter: { blockRange: [from, U64_MAX] as [bigint, bigint] } } : {}),
        },
        "asc",
      )) {
        const block = "blockNumber" in entry ? BigInt(entry.blockNumber) : undefined;
        const fresh = stored === undefined || block === undefined || block > stored;
        // Stop for this tick once past the first block read (so that each call gets further), and go on from here next time.
        if (fresh && ++counted > MAX_SPENDER_SEARCH && (block === undefined || from === undefined || block > from)) {
          this.searchedTo(cell, inputKey, block);
          lastBlock = undefined;
          break;
        }
        lastBlock = block ?? lastBlock;
        if (!("isInput" in entry) || !entry.isInput) {
          continue;
        }
        const spending = await transactionFromNode(c.client, entry.txHash);
        if (spending?.status !== "committed" || spending.blockNumber === undefined) {
          continue;
        }
        const spentHere = spending.transaction.inputs.some(
          (i) => i.previousOutput.txHash === outPoint.txHash && i.previousOutput.index === outPoint.index,
        );
        if (!spentHere) {
          continue;
        }
        if (entry.txHash === txHash) {
          return "self";
        }
        const tip = (await c.client.getTipHeader()).number;
        return { txHash: entry.txHash, outPoint, confirmations: tip - spending.blockNumber + 1n };
      }
      // Read to the end: next time, go on from the last block read.
      this.searchedTo(cell, inputKey, lastBlock);
    }
    return undefined;
  }

  /** Records how far the spender search for an input has read; never moves it back. */
  private searchedTo(cell: CellRecord | undefined, inputKey: string, block: bigint | undefined) {
    const prev = cell?.searchedTo?.[inputKey];
    if (!cell || block === undefined || (prev !== undefined && BigInt(prev) >= block)) {
      return;
    }
    (cell.searchedTo ??= {})[inputKey] = block.toString();
    this.persist();
  }

  private exposed(filter: (p: PaymentRecord) => boolean = () => true): PaymentRecord[] {
    return Object.values(this.state.payments).filter(
      (p) => p.cell && EXPOSED_STATES.includes(p.state) && filter(p),
    );
  }

  /** CKB currently committed to claim cells, in total or for one receiver. */
  exposure(receiverId?: string): bigint {
    return this.exposed((p) => receiverId === undefined || p.receiverId === receiverId).reduce(
      (sum, p) => sum + BigInt(p.cell!.capacity),
      0n,
    );
  }

  /** CKB committed to claim cells for payments that came in through one peer (all payments, or those matching `filter`). */
  exposureThroughPeer(peer: string, filter: (p: PaymentRecord) => boolean = () => true): bigint {
    return this.exposed((p) => p.upstreamPeer === peer && filter(p)).reduce(
      (sum, p) => sum + BigInt(p.cell!.capacity),
      0n,
    );
  }

  /** CKB committed to claim cells for anonymous payments. */
  anonymousExposure(): bigint {
    return this.exposed((p) => !!p.anonymous).reduce((sum, p) => sum + BigInt(p.cell!.capacity), 0n);
  }

  /**
   * The limits on claim cells, by who asked for the invoice:
   *   - every payment: `maxExposure`, `maxCells`;
   *   - payments without a payer key (anonymous, or with the receiver's own
   *     token, which anyone gets by registering a receiver): `maxExposure` less
   *     `payerKeyReservedExposure` (and the same for cells), so that strangers
   *     cannot take what a known payer (a game's bounties) needs;
   *   - anonymous payments, besides: `maxAnonymousExposure` and `maxAnonymousCells`;
   *   - payer-key payments to one receiver lock: `maxPayerKeyCellsPerLock`;
   *   - one receiver: `maxExposurePerReceiver`, `maxCellsPerReceiver`;
   *   - one peer: `maxExposurePerPeer`, counted apart for payer-key payments and for the rest.
   */
  private budgets(payment: PaymentRecord) {
    const c = this.config;
    const tenth = (x: bigint | number | undefined) =>
      x === undefined ? undefined : typeof x === "bigint" ? x / 10n : Math.max(1, Math.floor(x / 10));
    const keyed = (c.payerKeyHashes ?? []).length > 0;
    const reserved = c.payerKeyReservedExposure ?? (keyed && c.maxExposure !== undefined ? c.maxExposure / 2n : 0n);
    const reservedCells = c.payerKeyReservedCells ?? (keyed && c.maxCells !== undefined ? Math.floor(c.maxCells / 2) : 0);
    const isKeyed = (p: PaymentRecord) => !!p.payerKey;
    const budgets: { full: string; many: string; filter: (p: PaymentRecord) => boolean; exposure?: bigint; cells?: number }[] = [
      {
        full: "claim cells are at the LSP's total limit",
        many: "the LSP has as many claim cells open as it allows",
        filter: () => true,
        exposure: c.maxExposure,
        cells: c.maxCells,
      },
    ];
    if (!payment.payerKey) {
      budgets.push({
        full: "claim cells are at the limit for payments without a payer key",
        many: "as many claim cells are open for payments without a payer key as allowed",
        filter: (p) => !isKeyed(p),
        exposure: c.maxExposure === undefined ? undefined : c.maxExposure - reserved,
        cells: c.maxCells === undefined ? undefined : c.maxCells - reservedCells,
      });
    }
    if (payment.anonymous) {
      budgets.push({
        full: "claim cells are at the limit for anonymous payments",
        many: "as many claim cells are open for anonymous payments as allowed",
        filter: (p) => !!p.anonymous,
        exposure: c.maxAnonymousExposure ?? tenth(c.maxExposure) as bigint | undefined,
        cells: c.maxAnonymousCells ?? tenth(c.maxCells) as number | undefined,
      });
    }
    if (payment.payerKey) {
      const receiver = this.state.receivers[payment.receiverId];
      const mine = receiver ? lockHash20(receiver.lock) : undefined;
      const lockOf = (p: PaymentRecord) => {
        try {
          return decodeClaimArgs(p.cell!.args).receiverLockHash;
        } catch {
          return undefined;
        }
      };
      budgets.push({
        full: "",
        many: "this receiver's lock has as many claim cells open for payer-key payments as allowed",
        filter: (p) => isKeyed(p) && mine !== undefined && lockOf(p) === mine,
        cells: c.maxPayerKeyCellsPerLock ?? DEFAULT_MAX_PAYER_KEY_CELLS_PER_LOCK,
      });
    }
    budgets.push({
      full: "claim cells are at this receiver's limit",
      many: "this receiver has as many claim cells open as allowed",
      filter: (p) => p.receiverId === payment.receiverId,
      exposure: c.maxExposurePerReceiver,
      cells: c.maxCellsPerReceiver,
    });
    // A payment whose peer is unknown counts against one shared allowance.
    const peer = payment.upstreamPeer ?? "";
    budgets.push({
      full: "claim cells are at the limit for the peer this payment came through",
      many: "",
      filter: (p) => (p.upstreamPeer ?? "") === peer && isKeyed(p) === isKeyed(payment),
      exposure: c.maxExposurePerPeer,
    });
    return budgets;
  }

  /** Why a new claim cell of `capacity` for `payment` must wait, if it must. */
  private overExposure(payment: PaymentRecord, capacity: bigint): string | undefined {
    const budgets = this.budgets(payment);
    for (const b of budgets) {
      if (b.exposure !== undefined && this.exposed(b.filter).reduce((sum, p) => sum + BigInt(p.cell!.capacity), 0n) + capacity > b.exposure) {
        return `waiting: ${b.full}`;
      }
    }
    for (const b of budgets) {
      if (b.cells !== undefined && this.exposed(b.filter).length >= b.cells) {
        return `waiting: ${b.many}`;
      }
    }
    return undefined;
  }

  /** Why no claim cell may be opened right now, if something is not well. */
  private async unhealthy(): Promise<string | undefined> {
    for (const check of this.config.healthChecks ?? []) {
      try {
        await check();
      } catch (err) {
        return `waiting: not opening claim cells (${(err as Error).message})`;
      }
    }
    return undefined;
  }

  private async stepCellLive(payment: PaymentRecord) {
    const c = this.config;
    const cell = payment.cell!;
    const outPoint = { txHash: cell.txHash, index: cell.index };
    const live = await c.client.getCellLive(outPoint, false, false);
    if (!live) {
      return this.resolveSpentCell(payment);
    }
    if (BigInt(Math.floor(Date.now() / 1000)) < BigInt(cell.expirySeconds)) {
      return;
    }
    const refund = buildRefundTx({
      deployment: c.deployment,
      outPoint,
      expirySeconds: BigInt(cell.expirySeconds),
      refundLock: this.refundLock,
      capacity: BigInt(cell.capacity),
      udt: this.claimUdt(payment),
    });
    try {
      payment.refundTxHash = await c.client.sendTransaction(refund);
      this.move(payment, "REFUNDING", `refund ${payment.refundTxHash}`);
    } catch (err) {
      // "Immature" until the chain's median time passes the expiry: retry.
      if (!/Immature/i.test(String((err as Error).message))) {
        throw err;
      }
    }
  }

  /** The claim cell is gone: find out whether it was claimed or refunded. */
  private async resolveSpentCell(payment: PaymentRecord) {
    const c = this.config;
    const cell = payment.cell!;
    const outPoint = { txHash: cell.txHash, index: cell.index };
    const lock = ccc.Script.from({
      codeHash: c.deployment.codeHash,
      hashType: "data2",
      args: cell.args,
    });
    const receiver = this.state.receivers[payment.receiverId];
    for await (const entry of c.client.findTransactions(
      { script: lock, scriptType: "lock", scriptSearchMode: "exact" },
      "desc",
    )) {
      if (!("isInput" in entry) || !entry.isInput) {
        continue;
      }
      const spending = await transactionFromNode(c.client, entry.txHash);
      if (!spending || spending.status !== "committed") {
        continue;
      }
      const how = spendOfClaimCell(spending.transaction, outPoint);
      if (how === undefined) {
        continue; // spends some other cell with the same lock
      }
      if (how.preimage && hashPreimage(receiver.hashAlgorithm, how.preimage) === payment.paymentHash) {
        payment.preimage = how.preimage;
        this.move(payment, "CLAIMED", `claimed in ${entry.txHash}`);
      } else {
        await this.failAfterRefund(payment, entry.txHash, spending.blockNumber);
      }
      return;
    }
    // Spent but not indexed yet: look again on the next tick.
  }

  private async stepRefunding(payment: PaymentRecord) {
    const c = this.config;
    const cell = payment.cell!;
    // What happened to the cell is read from the chain, never inferred from
    // the refund we sent: the receiver's claim may have landed first.
    const live = await c.client.getCellLive({ txHash: cell.txHash, index: cell.index }, false, false);
    if (!live) {
      return this.resolveSpentCell(payment);
    }
    // The node's own answer: ccc's cache says "sent" for the refund for good once it has left the pool.
    const tx = await transactionFromNode(c.client, payment.refundTxHash!);
    if (!tx || tx.status === "rejected" || tx.status === "unknown") {
      this.move(payment, "CELL_LIVE", "refund not in the pool, rechecking the cell");
    }
  }

  /**
   * The cell went back to the LSP. The incoming payment is released only once
   * that is buried deep enough that a reorg cannot swap it for a claim.
   */
  private async failAfterRefund(payment: PaymentRecord, txHash: Hex, blockNumber?: bigint) {
    const need = BigInt(this.config.refundConfirmations ?? 6);
    const tip = (await this.config.client.getTipHeader()).number;
    const have = blockNumber === undefined ? 0n : tip - blockNumber + 1n;
    if (have < need) {
      if (payment.state !== "REFUNDING") {
        payment.refundTxHash = txHash;
        this.move(payment, "REFUNDING", `refund ${txHash}`);
      }
      return;
    }
    await this.config.fiber.cancelInvoice(payment.paymentHash);
    this.move(payment, "FAILED", `refunded in ${txHash}; incoming TLC returned`);
  }

  private async stepForwarding(payment: PaymentRecord) {
    let outgoing;
    try {
      outgoing = await this.config.fiber.getPayment(payment.paymentHash);
    } catch (err) {
      // The node has no such payment: the send never started.
      if (/Payment session not found/i.test((err as Error).message)) {
        payment.outgoingInvoice = undefined;
        this.move(payment, "HELD", "path A send did not start");
        return;
      }
      throw err;
    }
    const receiver = this.state.receivers[payment.receiverId];
    if (outgoing.status === "Success" && outgoing.payment_preimage) {
      if (hashPreimage(receiver.hashAlgorithm, outgoing.payment_preimage) !== payment.paymentHash) {
        throw new Error("outgoing payment succeeded with a preimage that does not open the held payment");
      }
      payment.preimage = outgoing.payment_preimage;
      this.move(payment, "CLAIMED", "receiver settled over the channel");
    } else if (outgoing.status === "Failed") {
      payment.outgoingInvoice = undefined;
      this.move(payment, "HELD", `path A failed: ${outgoing.failed_error ?? "unknown"}`);
    }
  }

  private async stepClaimed(payment: PaymentRecord) {
    const fiber = this.config.fiber;
    if (!payment.settleCalled) {
      await fiber.settleInvoice(payment.paymentHash, payment.preimage!);
      payment.settleCalled = true;
      this.persist();
    }
    // settle_invoice succeeds even if the node already returned the TLC, so
    // only the invoice turning Paid counts as having been paid.
    const status = await fiber.invoiceStatus(payment.paymentHash);
    if (status === "Paid") {
      this.move(payment, "SETTLED");
    }
  }
}

/** The out point a node could not resolve ("TransactionFailedToResolve … Unknown(OutPoint(0x…))"), if that is the error. */
export function unresolvedOutPoint(err: unknown): { txHash: ccc.Hex; index: number } | undefined {
  const m = /TransactionFailedToResolve[\s\S]*?(?:Unknown|Dead)\(OutPoint\((0x[0-9a-f]{72})\)\)/i.exec(String((err as Error)?.message ?? err));
  if (!m) return undefined;
  const bytes = ccc.bytesFrom(m[1]);
  return { txHash: ccc.hexFrom(bytes.slice(0, 32)), index: Number(ccc.numLeFromBytes(bytes.slice(32, 36))) };
}
