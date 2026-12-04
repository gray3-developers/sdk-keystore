import { createServer, type Server, type ServerResponse } from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { GrayError } from "@gray3/core";
import { checkMoneroProxyPath } from "../monero/proxy-paths.js";

function parseDigestHeader(header: string): Record<string, string> | null {
  const m = /^Digest\s+(.*)$/is.exec(header.trim());
  if (!m) return null;
  const out: Record<string, string> = {};
  const re = /([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))/g;
  let part: RegExpExecArray | null;
  while ((part = re.exec(m[1]!)) !== null) {
    out[part[1]!.toLowerCase()] = part[2] ?? part[3] ?? "";
  }
  return out;
}

/**
 * Local HTTP forwarder that injects headers monero-ts cannot set
 * (Gray Cloud auth, or advanced custom headers).
 *
 * Hardening (loopback port is reachable by any local process / browser page):
 * - per-session random HTTP Digest credentials (monero-ts sends them via
 *   `server: { uri, username, password }`; a URL path token is not possible
 *   because monero-ts drops the URI path)
 * - `Host` must be this loopback listener (blocks DNS rebinding)
 * - only `MONERO_PROXY_ALLOWED_PATHS`; traversal / encoded paths refused
 *
 * Forwards JSON and binary (`.bin`) bodies/responses unchanged.
 * @internal Node only.
 */
export async function startMoneroDaemonHeaderProxy(input: {
  upstreamUri: string;
  headers: Record<string, string>;
}): Promise<{
  uri: string;
  username: string;
  password: string;
  close: () => Promise<void>;
  server: Server;
}> {
  const md5 = (s: string) => createHash("md5").update(s).digest("hex");
  const upstream = input.upstreamUri
    .replace(/\/+$/, "")
    .replace(/\/json_rpc$/i, "");
  const username = `gray-${randomBytes(8).toString("hex")}`;
  const password = randomBytes(24).toString("hex");
  const realm = "gray-monero-proxy";
  const ha1 = md5(`${username}:${realm}:${password}`);
  const issuedNonces = new Set<string>();
  let port = 0;

  const sendError = (
    res: ServerResponse,
    status: number,
    message: string,
    extraHeaders: Record<string, string> = {},
  ) => {
    res.writeHead(status, { "Content-Type": "application/json", ...extraHeaders });
    res.end(JSON.stringify({ error: { message } }));
  };

  const challenge = () => {
    const nonce = randomBytes(16).toString("hex");
    issuedNonces.add(nonce);
    if (issuedNonces.size > 1024) {
      const first = issuedNonces.values().next().value;
      if (first !== undefined) issuedNonces.delete(first);
    }
    return {
      // No spaces after commas: monero-ts' JS digest parser does not trim them.
      "WWW-Authenticate": `Digest qop="auth",algorithm=MD5,realm="${realm}",nonce="${nonce}"`,
    };
  };

  const authorized = (method: string, rawUrl: string, header: string | undefined) => {
    if (!header) return false;
    const p = parseDigestHeader(header);
    if (!p) return false;
    if (p.username !== username || p.realm !== realm) return false;
    if (!p.nonce || !issuedNonces.has(p.nonce)) return false;
    const uri = p.uri ?? "";
    let uriPath = uri;
    if (/^https?:\/\//i.test(uri)) {
      try {
        uriPath = new URL(uri).pathname;
      } catch {
        return false;
      }
    }
    if (uriPath !== rawUrl) return false;
    const ha2 = md5(`${method}:${uri}`);
    const expected =
      p.qop === "auth"
        ? md5(`${ha1}:${p.nonce}:${p.nc ?? ""}:${p.cnonce ?? ""}:auth:${ha2}`)
        : md5(`${ha1}:${p.nonce}:${ha2}`);
    const got = Buffer.from((p.response ?? "").toLowerCase());
    const want = Buffer.from(expected);
    return got.length === want.length && timingSafeEqual(got, want);
  };

  const server = createServer(async (req, res) => {
    try {
      const host = String(req.headers.host ?? "").toLowerCase();
      if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
        sendError(res, 421, "Unexpected Host");
        return;
      }
      const method = (req.method ?? "POST").toUpperCase();
      if (method !== "POST" && method !== "GET") {
        sendError(res, 405, "Method not allowed");
        return;
      }
      const path = req.url ?? "";
      const pathError = checkMoneroProxyPath(path);
      if (pathError) {
        sendError(res, 404, pathError);
        return;
      }
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      if (!authorized(method, path, req.headers.authorization)) {
        sendError(res, 401, "Unauthorized", challenge());
        return;
      }
      const body = Buffer.concat(chunks);
      const reqCt = req.headers["content-type"];
      const upstreamRes = await fetch(
        `${upstream}${path}`,
        {
          method,
          headers: {
            Accept: "*/*",
            ...(typeof reqCt === "string" && reqCt
              ? { "Content-Type": reqCt }
              : body.length
                ? { "Content-Type": "application/json" }
                : {}),
            ...input.headers,
          },
          ...(body.length ? { body } : {}),
        },
      );
      const buf = Buffer.from(await upstreamRes.arrayBuffer());
      const ct =
        upstreamRes.headers.get("content-type") ?? "application/octet-stream";
      res.writeHead(upstreamRes.status, { "Content-Type": ct });
      res.end(buf);
    } catch (err) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      sendError(
        res,
        502,
        `Upstream daemon request failed: ${
          err instanceof Error ? err.name : "error"
        }`,
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new GrayError({
      code: "internal",
      message: "Failed to bind Monero daemon header proxy",
    });
  }
  port = addr.port;
  return {
    uri: `http://127.0.0.1:${addr.port}`,
    username,
    password,
    server,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        // Keep-alive sockets from monero-ts would otherwise hold close() open.
        server.closeAllConnections();
      }),
  };
}
