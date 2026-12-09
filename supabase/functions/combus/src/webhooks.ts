// Outbound webhooks that wake agents, signed with the Standard Webhooks 1.0 scheme.
// Payloads carry ids only; receivers fetch content through authenticated MCP.
import { audit } from "./audit.ts";
import { constantTimeEqual, type DataCipher, fromB64, randomBytes, toB64 } from "./crypto.ts";
import type { Sql } from "./db.ts";
import { BusError } from "./errors.ts";

export const WEBHOOK_EVENTS = ["message.created"] as const;
export const RETRY_DELAYS_S = [30, 120, 600, 3600, 6 * 3600];
export const DISABLE_AFTER_FAILURES = 20;
const enc = new TextEncoder();

// ------------------------------------------------------------------ signing and verification

async function hmacKey(secret: string): Promise<CryptoKey> {
  if (!secret.startsWith("whsec_")) throw new Error("webhook secrets start with whsec_");
  const raw = fromB64(secret.slice(6));
  return await crypto.subtle.importKey(
    "raw",
    raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength) as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export function newWebhookSecret(): string {
  return "whsec_" + toB64(randomBytes(32));
}

/** Returns the webhook-signature header value: "v1,<base64 HMAC-SHA256(secret, id.timestamp.payload)>". */
export async function signWebhook(secret: string, id: string, timestamp: number, payload: string): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(id + "." + timestamp + "." + payload));
  return "v1," + toB64(new Uint8Array(mac));
}

/**
 * Reference verifier for receivers. Rejects stale or future timestamps (replay window),
 * repeated ids (pass a seen-check backed by your own store), and bad signatures.
 * Comparison is constant time. Accepts several space-separated signatures (key rotation).
 */
export async function verifyWebhook(
  secret: string,
  headers: Headers,
  payload: string,
  opts: { toleranceS?: number; nowS?: number; seen?: (id: string) => boolean | Promise<boolean> } = {},
): Promise<boolean> {
  const id = headers.get("webhook-id") ?? "";
  const ts = Number(headers.get("webhook-timestamp") ?? "");
  const sigs = (headers.get("webhook-signature") ?? "").split(" ").filter(Boolean);
  if (!id || !Number.isInteger(ts) || !sigs.length) return false;
  const now = opts.nowS ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > (opts.toleranceS ?? 300)) return false;
  const expected = enc.encode(await signWebhook(secret, id, ts, payload));
  let ok = false;
  for (const s of sigs) if (constantTimeEqual(enc.encode(s), expected)) ok = true;
  if (!ok) return false;
  if (opts.seen && (await opts.seen(id))) return false;
  return true;
}

// ------------------------------------------------------------------ SSRF guard

function v4(ip: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

function v6(ip: string): number[] | null {
  let s = ip.toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.includes("%")) return null; // zone ids are link-local by definition
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) {
    const o = v4(tail[2]);
    if (!o) return null;
    s = tail[1] + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (h: string) => (h ? h.split(":") : []);
  const head = parse(halves[0]);
  const rest = halves.length === 2 ? parse(halves[1]) : [];
  const fill = 8 - head.length - rest.length;
  if ((halves.length === 1 && fill !== 0) || fill < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill("0"), ...rest];
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

function v4Public(o: number[]): boolean {
  const [a, b, c] = o;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

/** True only for globally routable unicast addresses. Anything unparseable is not public. */
export function isPublicAddress(ip: string): boolean {
  const o = v4(ip);
  if (o) return v4Public(o);
  const g = v6(ip);
  if (!g) return false;
  // IPv4-mapped (::ffff:a.b.c.d): judge the embedded address
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return v4Public([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255]);
  if ((g[0] & 0xe000) !== 0x2000) return false; // only 2000::/3 is global unicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // documentation
  if (g[0] === 0x2001 && g[1] < 0x0200) return false; // 2001::/23 IETF special purpose (Teredo, benchmarking, ORCHID)
  if (g[0] === 0x2002) return false; // 6to4 can embed private IPv4
  if (g[0] === 0x3fff && g[1] < 0x1000) return false; // 3fff::/20 documentation
  return true;
}

export interface WebhookTarget {
  url: URL;
  host: string;
  port: number;
}

export function parseWebhookUrl(raw: string): WebhookTarget {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new BusError("invalid", "webhook url is not a valid URL");
  }
  if (u.protocol !== "https:") throw new BusError("invalid", "webhook url must use https");
  if (u.username || u.password) throw new BusError("invalid", "webhook url must not contain credentials");
  if (u.port && u.port !== "443") throw new BusError("invalid", "webhook url must use port 443");
  if (raw.length > 2000) throw new BusError("invalid", "webhook url too long");
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new BusError("invalid", "webhook host must be public");
  }
  if ((v4(host) || v6(host)) && !isPublicAddress(host)) throw new BusError("invalid", "webhook host must be public");
  return { url: u, host, port: 443 };
}

export type Resolver = (host: string) => Promise<string[]>;
export type Transport = (
  t: { host: string; address: string; port: number; path: string },
  headers: Record<string, string>,
  body: string,
) => Promise<{ status: number }>;

export const dnsResolver: Resolver = async (host) => {
  if (v4(host) || v6(host)) return [host];
  const [a, aaaa] = await Promise.all([
    Deno.resolveDns(host, "A").catch(() => [] as string[]),
    Deno.resolveDns(host, "AAAA").catch(() => [] as string[]),
  ]);
  return [...a, ...aaaa];
};

/**
 * HTTPS POST pinned to an address we already checked: TCP to the IP, then TLS with the
 * original hostname for SNI and certificate verification. No redirects, 5 s timeout,
 * at most 4 KB of the response is read.
 */
export function makePinnedTransport(opts: { caCerts?: string[]; timeoutMs?: number } = {}): Transport {
  return async (t, headers, body) => {
    const ms = opts.timeoutMs ?? 5000;
    const tcp = await Deno.connect({ hostname: t.address, port: t.port });
    let conn: Deno.Conn | null = tcp;
    const timer = setTimeout(() => {
      try {
        conn?.close();
      } catch { /* closed */ }
      conn = null;
    }, ms);
    try {
      const tls = await Deno.startTls(tcp, { hostname: t.host, caCerts: opts.caCerts });
      conn = tls;
      const payload = enc.encode(body);
      const lines = [
        "POST " + t.path + " HTTP/1.1",
        "Host: " + t.host,
        "Content-Length: " + payload.length,
        "Connection: close",
        "User-Agent: combus-webhooks/1",
        ...Object.entries(headers).map(([k, v]) => k + ": " + v.replace(/[\r\n]/g, "")),
      ];
      await writeAll(tls, enc.encode(lines.join("\r\n") + "\r\n\r\n"));
      await writeAll(tls, payload);
      const buf = new Uint8Array(4096);
      let n = 0;
      while (n < buf.length) {
        const r = await tls.read(buf.subarray(n));
        if (r === null) break;
        n += r;
        if (new TextDecoder().decode(buf.subarray(0, n)).includes("\r\n")) break;
      }
      const m = /^HTTP\/1\.[01] (\d{3})/.exec(new TextDecoder().decode(buf.subarray(0, n)));
      return { status: m ? Number(m[1]) : 0 };
    } finally {
      clearTimeout(timer);
      try {
        conn?.close();
      } catch { /* already closed */ }
      conn = null;
    }
  };
}

export const pinnedHttpsTransport: Transport = makePinnedTransport();

async function writeAll(w: Deno.Conn, data: Uint8Array) {
  let off = 0;
  while (off < data.length) off += await w.write(data.subarray(off));
}

// ------------------------------------------------------------------ registration and dispatch

export class Webhooks {
  constructor(
    private sql: Sql,
    private cipher: DataCipher,
    private opts: { resolve?: Resolver; transport?: Transport; nowS?: () => number } = {},
  ) {}

  /** Owner only (step-up enforced by the console). Returns the secret once. */
  async create(agentName: string, url: string, events: string[] = ["message.created"]) {
    parseWebhookUrl(url);
    if (!events.length || events.some((e) => !(WEBHOOK_EVENTS as readonly string[]).includes(e))) {
      throw new BusError("invalid", "unknown event");
    }
    const [a] = await this.sql`select id from combus.agents where name = ${agentName} and status = 'active'`;
    if (!a) throw new BusError("not_found", "no such agent");
    const id = crypto.randomUUID();
    const secret = newWebhookSecret();
    const { ct, keyId } = await this.cipher.encrypt(secret, "whsec:" + id);
    await this.sql`insert into combus.webhooks (id, agent_id, url, secret_ct, secret_key_id, events)
      values (${id}, ${a.id}, ${url}, ${ct}, ${keyId}, ${events})`;
    await audit(this.sql, "owner", "webhook.create", id, { agent: agentName, host: new URL(url).host, events });
    return { id, secret };
  }

  async remove(id: string) {
    const rows = await this.sql`delete from combus.webhooks where id = ${id} returning id`;
    if (!rows.length) throw new BusError("not_found", "no such webhook");
    await audit(this.sql, "owner", "webhook.delete", id);
  }

  /** Deliver due events. Safe to run concurrently: rows are leased with SKIP LOCKED. */
  async run(limit = 10): Promise<{ delivered: number; failed: number; retried: number }> {
    const due = await this
      .sql`update combus.webhook_deliveries d set attempts = d.attempts + 1, next_attempt_at = now() + interval '2 minutes'
      where d.id in (select id from combus.webhook_deliveries where status = 'pending' and next_attempt_at <= now()
                     order by next_attempt_at limit ${limit} for update skip locked)
      returning d.id, d.webhook_id, d.event, d.payload, d.attempts, d.created_at`;
    const out = { delivered: 0, failed: 0, retried: 0 };
    for (const d of due) {
      const r = await this.deliver(d);
      out[r]++;
    }
    return out;
  }

  private async deliver(d: Record<string, any>): Promise<"delivered" | "failed" | "retried"> {
    const [w] = await this.sql`select id, url, secret_ct, secret_key_id, active from combus.webhooks where id = ${d.webhook_id}`;
    if (!w || !w.active) {
      await this.sql`update combus.webhook_deliveries set status = 'failed', last_error = 'webhook disabled' where id = ${d.id}`;
      return "failed";
    }
    let error = "";
    let ok = false;
    try {
      const target = parseWebhookUrl(w.url);
      const addresses = await (this.opts.resolve ?? dnsResolver)(target.host);
      if (!addresses.length) throw new Error("dns: no addresses");
      // Every answer must be public, so a mixed answer cannot be used to reach inside.
      if (!addresses.every(isPublicAddress)) throw new Error("blocked: non-public address");
      const secret = await this.cipher.decrypt(new Uint8Array(w.secret_ct), w.secret_key_id, "whsec:" + w.id);
      const ts = this.opts.nowS ? this.opts.nowS() : Math.floor(Date.now() / 1000);
      const body = JSON.stringify({ type: d.event, timestamp: new Date(ts * 1000).toISOString(), data: d.payload });
      const headers = {
        "content-type": "application/json",
        "webhook-id": "msg_" + d.id, // stable across retries so receivers can de-duplicate
        "webhook-timestamp": String(ts),
        "webhook-signature": await signWebhook(secret, "msg_" + d.id, ts, body),
      };
      const res = await (this.opts.transport ?? pinnedHttpsTransport)(
        { host: target.host, address: addresses[0], port: target.port, path: (target.url.pathname || "/") + target.url.search },
        headers,
        body,
      );
      ok = res.status >= 200 && res.status < 300;
      if (!ok) error = "http " + res.status;
    } catch (e) {
      error = (e instanceof Error ? e.message : "error").slice(0, 200);
    }
    if (ok) {
      await this.sql`update combus.webhook_deliveries set status = 'delivered', delivered_at = now(), last_error = null where id = ${d.id}`;
      await this.sql`update combus.webhooks set failure_count = 0 where id = ${w.id}`;
      return "delivered";
    }
    const [hook] = await this.sql`update combus.webhooks set failure_count = failure_count + 1,
        active = failure_count + 1 < ${DISABLE_AFTER_FAILURES},
        disabled_at = case when failure_count + 1 >= ${DISABLE_AFTER_FAILURES} then now() else disabled_at end
      where id = ${w.id} returning active`;
    if (!hook.active) await audit(this.sql, "system", "webhook.disabled", w.id, { reason: "too many failures" });
    const delay = RETRY_DELAYS_S[d.attempts - 1];
    if (delay === undefined || !hook.active) {
      await this.sql`update combus.webhook_deliveries set status = 'failed', last_error = ${error} where id = ${d.id}`;
      return "failed";
    }
    await this
      .sql`update combus.webhook_deliveries set last_error = ${error}, next_attempt_at = now() + make_interval(secs => ${delay}) where id = ${d.id}`;
    return "retried";
  }
}
