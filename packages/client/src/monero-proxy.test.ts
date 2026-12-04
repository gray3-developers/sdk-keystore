import assert from "node:assert/strict";
import http from "node:http";
import { after, before, describe, it } from "node:test";
import { createHash, randomBytes } from "node:crypto";
import { GrayError } from "@gray3/core";
import { MoneroWallet, checkMoneroProxyPath } from "./monero-wallet.js";
import { startMoneroDaemonHeaderProxy } from "./platform/node-monero-proxy.js";

const md5 = (s: string) => createHash("md5").update(s).digest("hex");

type Proxy = Awaited<ReturnType<typeof startMoneroDaemonHeaderProxy>>;

function request(
  port: number,
  opts: { path: string; host?: string; auth?: string; method?: string },
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path: opts.path,
        method: opts.method ?? "POST",
        headers: {
          host: opts.host ?? `127.0.0.1:${port}`,
          "content-type": "application/json",
          ...(opts.auth ? { authorization: opts.auth } : {}),
        },
      },
      (res) => {
        let body = "";
        res.on("data", (c) => (body += c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
      },
    );
    req.on("error", reject);
    req.end('{"jsonrpc":"2.0","id":"0","method":"get_block_count"}');
  });
}

function digestAuth(
  challenge: string,
  creds: { username: string; password: string },
  method: string,
  uri: string,
): string {
  const get = (k: string) => new RegExp(`${k}="?([^",]+)"?`).exec(challenge)?.[1] ?? "";
  const realm = get("realm");
  const nonce = get("nonce");
  const nc = "00000001";
  const cnonce = randomBytes(8).toString("hex");
  const ha1 = md5(`${creds.username}:${realm}:${creds.password}`);
  const ha2 = md5(`${method}:${uri}`);
  const response = md5(`${ha1}:${nonce}:${nc}:${cnonce}:auth:${ha2}`);
  return `Digest username="${creds.username}", realm="${realm}", nonce="${nonce}", uri="${uri}", response="${response}", qop=auth, nc=${nc}, cnonce="${cnonce}"`;
}

describe("Monero daemon header proxy", () => {
  let upstream: http.Server;
  let proxy: Proxy;
  let port: number;
  const seen: Array<{ url: string; header: string | undefined }> = [];

  before(async () => {
    upstream = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        seen.push({ url: req.url ?? "", header: req.headers["x-gray-auth"] as string | undefined });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: "0", result: { count: 42, status: "OK" } }));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
    const addr = upstream.address() as { port: number };
    proxy = await startMoneroDaemonHeaderProxy({
      upstreamUri: `http://127.0.0.1:${addr.port}`,
      headers: { "x-gray-auth": "server-secret" },
    });
    port = Number(new URL(proxy.uri).port);
  });

  after(async () => {
    await proxy.close();
    await new Promise<void>((r) => {
      upstream.close(() => r());
      upstream.closeAllConnections();
    });
  });

  it("issues per-session random credentials", async () => {
    const other = await startMoneroDaemonHeaderProxy({ upstreamUri: "http://127.0.0.1:1", headers: { a: "b" } });
    try {
      assert.notEqual(other.password, proxy.password);
      assert.ok(proxy.password.length >= 32);
    } finally {
      await other.close();
    }
  });

  it("challenges unauthenticated requests and forwards authenticated ones", async () => {
    const first = await request(port, { path: "/json_rpc" });
    assert.equal(first.status, 401);
    const challenge = String(first.headers["www-authenticate"]);
    assert.match(challenge, /^Digest /);
    assert.equal(seen.length, 0);

    const auth = digestAuth(challenge, proxy, "POST", `http://127.0.0.1:${port}/json_rpc`);
    const ok = await request(port, { path: "/json_rpc", auth });
    assert.equal(ok.status, 200);
    assert.equal(seen.at(-1)?.header, "server-secret");
  });

  it("rejects a wrong password and a forged nonce", async () => {
    const first = await request(port, { path: "/json_rpc" });
    const challenge = String(first.headers["www-authenticate"]);
    const bad = digestAuth(challenge, { username: proxy.username, password: "guess" }, "POST", "/json_rpc");
    assert.equal((await request(port, { path: "/json_rpc", auth: bad })).status, 401);
    const forged = digestAuth(challenge.replace(/nonce="[^"]+"/, 'nonce="ffff"'), proxy, "POST", "/json_rpc");
    assert.equal((await request(port, { path: "/json_rpc", auth: forged })).status, 401);
  });

  it("rejects digest computed for a different path", async () => {
    const first = await request(port, { path: "/get_info" });
    const challenge = String(first.headers["www-authenticate"]);
    const auth = digestAuth(challenge, proxy, "POST", "/json_rpc");
    assert.equal((await request(port, { path: "/get_info", auth })).status, 401);
  });

  it("rejects foreign Host headers (DNS rebinding)", async () => {
    const r = await request(port, { path: "/json_rpc", host: `evil.example:${port}` });
    assert.equal(r.status, 421);
  });

  it("refuses non-allowlisted and traversal paths before auth", async () => {
    for (const path of [
      "/admin",
      "/json_rpc/../stop_daemon",
      "/%2e%2e/json_rpc",
      "/json_rpc%2f..",
      "//json_rpc",
      "/stop_daemon",
      "/json_rpc?x=1",
    ]) {
      const r = await request(port, { path });
      assert.equal(r.status, 404, path);
    }
    assert.equal(checkMoneroProxyPath("/get_blocks.bin"), null);
    assert.notEqual(checkMoneroProxyPath("/..\\json_rpc"), null);
  });

  it("monero-ts daemon client authenticates with the session credentials", async () => {
    const moneroTs = (await import("monero-ts")).default;
    try {
      const daemon = await moneroTs.connectToDaemonRpc({
        uri: proxy.uri,
        username: proxy.username,
        password: proxy.password,
      });
      assert.equal(await daemon.getHeight(), 42);
      const wrong = await moneroTs.connectToDaemonRpc({
        uri: proxy.uri,
        username: proxy.username,
        password: "nope",
      });
      await assert.rejects(wrong.getHeight());
    } finally {
      await (moneroTs as unknown as { shutdown?: () => Promise<void> }).shutdown?.();
    }
  });
});

describe("Monero wallet file safety", () => {
  it("refuses a wallet `path` with an empty password", async () => {
    await assert.rejects(
      MoneroWallet.openNative({ path: "./wallet.keys" }),
      (e: unknown) => e instanceof GrayError && e.code === "invalid_argument",
    );
    await assert.rejects(
      MoneroWallet.openNative({ path: "./wallet.keys", password: "" }),
      GrayError,
    );
  });
});
