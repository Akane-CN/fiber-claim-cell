// The HTTP front end's CORS answers: every receiver call carries a bearer token, so browsers preflight it; the
// preflight's answer must be cacheable, or a polling receive page sends every request twice.
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import type { AsyncReceiveLsp } from "../src/lsp.js";
import { createLspServer } from "../src/server.js";

test("the preflight answer allows the bearer header and may be cached by the browser", async () => {
  const server = createLspServer({} as AsyncReceiveLsp);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const res = await fetch(url, { method: "OPTIONS", headers: { origin: "https://game.example", "access-control-request-method": "POST", "access-control-request-headers": "authorization, content-type" } });
    assert.ok(res.status === 204 || res.status === 200, `status ${res.status}`);
    assert.equal(res.headers.get("access-control-allow-origin"), "*");
    assert.match(res.headers.get("access-control-allow-headers") ?? "", /authorization/);
    assert.ok(Number(res.headers.get("access-control-max-age")) >= 7200, "browsers may reuse it for at least their cap (2 hours in Chromium)");
  } finally {
    server.close();
  }
});
