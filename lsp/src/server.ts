/**
 * HTTP JSON-RPC front end for the LSP (RFC 0001, "LSP interface").
 *
 * Receiver methods take the receiver id as a parameter and the token issued at
 * registration as a bearer token. `lsp_async_get_info`,
 * `lsp_async_request_invoice` and `lsp_async_payment_owner` are public;
 * `lsp_async_request_invoice` takes an optional bearer token (the receiver's
 * own, or a payer key the LSP knows) that lifts it from the anonymous cap;
 * with either it may also name which of the receiver's unused hashes to use
 * (`payment_hash`): a payer that pays only hashes the receiver committed to
 * (a bounty pinned on chain) never depends on the LSP for which hash it is. A UDT invoice for a receiver with no
 * Fiber node (paid on chain, with CKB the LSP fronts) needs one of the two.
 *
 * The module bounds what one receiver can make it store, and this front end
 * bounds how many receivers one client address may register per hour. Other
 * per-client rate limits are left to whatever the operator puts in front of it.
 */
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { Hex } from "./fiber.js";
import { type AsyncReceiveLsp, LspError } from "./lsp.js";

type Params = Record<string, any>;

const MAX_BODY_BYTES = 64 * 1024;

function readBody(request: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new LspError("request too large"));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", reject);
  });
}

/** A JSON-RPC integer parameter (a decimal string or a safe integer). */
function integer(v: unknown, name: string): bigint {
  if ((typeof v === "string" && /^-?[0-9]{1,80}$/.test(v)) || (typeof v === "number" && Number.isSafeInteger(v))) {
    return BigInt(v);
  }
  throw new LspError(`${name} must be an integer`);
}

export type LspServerOptions = {
  /**
   * New receivers one client address may register per hour. Default 30; 0 turns the limit off.
   * Registering again an existing receiver (same lock and auth hash) is not counted.
   */
  registrationsPerClientPerHour?: number;
  /** The client's address. Default: the socket's remote address (set this behind a proxy). */
  clientAddress?: (request: IncomingMessage) => string;
};

export function createLspServer(lsp: AsyncReceiveLsp, options: LspServerOptions = {}): Server {
  const perHour = options.registrationsPerClientPerHour ?? 30;
  const registrations = new Map<string, number[]>();
  const allowRegistration = (client: string) => {
    if (perHour <= 0) {
      return;
    }
    const now = Date.now();
    const recent = (registrations.get(client) ?? []).filter((t) => now - t < 3_600_000);
    if (recent.length >= perHour) {
      registrations.set(client, recent);
      throw new LspError("too many registrations from this address; try again later");
    }
    recent.push(now);
    registrations.set(client, recent);
    if (registrations.size > 10_000) {
      for (const [k, v] of registrations) if (v.every((t) => now - t >= 3_600_000)) registrations.delete(k);
    }
  };
  const methods: Record<string, (params: Params, token: string, client: string) => unknown> = {
    lsp_async_get_info: () => lsp.getInfo(),
    lsp_async_register: (p, _token, client) =>
      lsp.register(
        {
        lock: p.lock,
        nodePubkey: p.node_pubkey,
        wakeEndpoint: p.wake_endpoint,
        hashAlgorithm: p.hash_algorithm,
        hashes: p.hashes,
        authHash: p.auth_hash,
        },
        () => allowRegistration(client),
      ),
    lsp_async_add_hashes: (p, token) => lsp.addHashes(p.receiver_id, token, p.hashes),
    lsp_async_request_invoice: (p, token) =>
      lsp.requestInvoice({
        receiverId: p.receiver_id,
        amount: integer(p.amount, "amount"),
        description: p.description,
        udt: p.udt,
        token,
        paymentHash: p.payment_hash,
      }),
    lsp_async_payment_owner: (p) => lsp.paymentOwner(p.payment_hash),
    lsp_async_list_pending: (p, token) => lsp.listPending(p.receiver_id, token),
    lsp_async_list_payments: (p, token) => lsp.listPayments(p.receiver_id, token),
    lsp_async_receive: (p, token) =>
      lsp.receive(p.receiver_id, token, p.payment_hash as Hex, p.invoice),
  };

  // The receive page is a web app on another origin, so browsers must be
  // allowed to call this API. Nothing here relies on cookies.
  const cors = {
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "content-type, authorization",
    "access-control-allow-methods": "POST, OPTIONS",
    // Every call carries a bearer token, so a browser asks first (a preflight) unless it may reuse the answer:
    // without this, a receive page that polls sends twice the requests. Browsers cap it (Chromium: 2 hours).
    "access-control-max-age": "86400",
  };

  return createServer(async (request, response) => {
    if (request.method === "OPTIONS") {
      response.writeHead(204, cors);
      response.end();
      return;
    }
    let id: unknown = null;
    const reply = (body: object) => {
      response.writeHead(200, { "content-type": "application/json", ...cors });
      response.end(JSON.stringify({ jsonrpc: "2.0", id, ...body }));
    };
    try {
      const call = JSON.parse(await readBody(request)) as {
        id?: unknown;
        method: string;
        params?: Params;
      } | null;
      if (typeof call !== "object" || call === null || Array.isArray(call)) {
        return reply({ error: { code: -32600, message: "invalid request" } });
      }
      id = call.id ?? null;
      // Own properties only: "constructor" or "__proto__" are not methods.
      const handler = typeof call.method === "string" && Object.hasOwn(methods, call.method) ? methods[call.method] : undefined;
      if (!handler) {
        return reply({ error: { code: -32601, message: `unknown method ${String(call.method).slice(0, 64)}` } });
      }
      const params = call.params ?? {};
      if (typeof params !== "object" || params === null || Array.isArray(params)) {
        return reply({ error: { code: -32602, message: "params must be an object" } });
      }
      const token = (request.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
      const client = options.clientAddress?.(request) ?? request.socket.remoteAddress ?? "unknown";
      reply({ result: await handler(params, token, client) });
    } catch (err) {
      // Only the module's own errors are meant for callers; anything else may
      // carry details of the node behind it.
      if (err instanceof LspError) {
        reply({ error: { code: -32000, message: err.message } });
      } else {
        console.error(err);
        reply({ error: { code: -32603, message: "internal error" } });
      }
    }
  });
}

/** Client-side helper for the interface above. */
export async function callLsp<T>(
  url: string,
  method: string,
  params: Params,
  token?: string,
): Promise<T> {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = (await response.json()) as { result?: T; error?: { message: string } };
  if (body.error) {
    throw new Error(`${method}: ${body.error.message}`);
  }
  return body.result as T;
}
