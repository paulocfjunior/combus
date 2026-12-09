// All configuration comes from the environment. Secrets are never logged.
//
// COMBUS_PUBLIC_URL is the single source for the public base URL, the OAuth issuer,
// the MCP resource identifier (<base>/mcp) and the WebAuthn RP ID (its host). Moving
// to a custom domain is a change of this one value plus reconnecting clients and
// enrolling a new passkey (passkeys are bound to the RP ID).

export interface Config {
  publicUrl: string; // no trailing slash
  issuer: string;
  mcpResource: string;
  origin: string;
  rpId: string;
  rpName: string;
  basePath: string; // path part of publicUrl, "" when served at the root
  functionName: string;
  dbUrl: string;
  tokenPepper: Uint8Array;
  dataKeys: string;
  attestationKey: Uint8Array;
  accessTtlSeconds: number;
  refreshIdleSeconds: number;
  grantMaxSeconds: number;
  dcrEnabled: boolean;
  maxPendingClients: number;
  clientIpHeader: string | null;
  /** Shared secret a trusted front (the Worker) sends in PROXY_SECRET_HEADER; null when the function is reached directly. */
  proxySecret: string | null;
  allowedMcpOrigins: string[];
  /** Static agent keys are opt-in: OAuth is the default way for MCP clients to authenticate. */
  agentKeysEnabled: boolean;
  /** Longest lifetime an agent key may be minted with (default 30 days). */
  agentKeyMaxDays: number;
  htmlAllowed: boolean;
}

// Shared hosting suffixes: an RP ID equal to one of these would bind the passkey to a
// domain the owner does not control. A project subdomain under them is allowed.
const SHARED_SUFFIXES = ["supabase.co", "supabase.in", "workers.dev", "pages.dev", "vercel.app", "netlify.app", "fly.dev", "onrender.com", "github.io"];

export function loadConfig(env: (k: string) => string | undefined): Config {
  const need = (k: string) => {
    const v = env(k);
    if (!v) throw new Error(`missing required setting ${k}`);
    return v;
  };
  const publicUrl = need("COMBUS_PUBLIC_URL").replace(/\/+$/, "");
  const u = new URL(publicUrl);
  const isLoopback = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !isLoopback) throw new Error("COMBUS_PUBLIC_URL must be https");
  if (u.search || u.hash) throw new Error("COMBUS_PUBLIC_URL must not have a query or fragment");
  const rpId = u.hostname;
  if (SHARED_SUFFIXES.includes(rpId)) throw new Error("RP ID cannot be a bare shared hosting domain");
  const b64 = (k: string, min: number) => {
    const raw = Uint8Array.from(atob(need(k)), (c) => c.charCodeAt(0));
    if (raw.length < min) throw new Error(`${k} is too short`);
    return raw;
  };
  const num = (k: string, d: number, lo: number, hi: number) => {
    const v = env(k);
    const n = v ? Number(v) : d;
    if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(`${k} out of range`);
    return n;
  };
  const proxySecret = env("COMBUS_PROXY_SECRET") || null;
  if (proxySecret !== null && proxySecret.length < 32) throw new Error("COMBUS_PROXY_SECRET is too short");
  const clientIpHeader = env("COMBUS_CLIENT_IP_HEADER")?.toLowerCase() || null;
  // A client IP header is only trustworthy when every request is proven to come from the front.
  if (clientIpHeader && !proxySecret && !isLoopback) throw new Error("COMBUS_CLIENT_IP_HEADER needs COMBUS_PROXY_SECRET");
  return {
    publicUrl,
    issuer: publicUrl,
    mcpResource: publicUrl + "/mcp",
    origin: u.origin,
    rpId,
    rpName: env("COMBUS_RP_NAME") ?? "Combus",
    basePath: u.pathname.replace(/\/+$/, ""),
    functionName: env("COMBUS_FUNCTION_NAME") ?? "combus",
    dbUrl: need("COMBUS_DB_URL"),
    tokenPepper: b64("COMBUS_TOKEN_PEPPER", 32),
    dataKeys: need("COMBUS_DATA_KEYS"),
    attestationKey: b64("COMBUS_ATTESTATION_KEY", 32),
    accessTtlSeconds: num("COMBUS_ACCESS_TTL_SECONDS", 900, 300, 3600),
    refreshIdleSeconds: num("COMBUS_REFRESH_IDLE_SECONDS", 30 * 86400, 3600, 90 * 86400),
    grantMaxSeconds: num("COMBUS_GRANT_MAX_SECONDS", 90 * 86400, 86400, 365 * 86400),
    dcrEnabled: (env("COMBUS_DCR_ENABLED") ?? "true") === "true",
    maxPendingClients: num("COMBUS_MAX_PENDING_CLIENTS", 5, 1, 50),
    clientIpHeader,
    proxySecret,
    agentKeysEnabled: (env("COMBUS_AGENT_KEYS_ENABLED") ?? "false") === "true",
    agentKeyMaxDays: num("COMBUS_AGENT_KEY_MAX_DAYS", 30, 1, 365),
    allowedMcpOrigins: (env("COMBUS_ALLOWED_MCP_ORIGINS") ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    // Supabase rewrites text/html GET responses to text/plain on its default domain,
    // so the console only works behind a custom domain or a front proxy.
    htmlAllowed: (env("COMBUS_HTML_ALLOWED") ?? (u.hostname.endsWith(".supabase.co") ? "false" : "true")) === "true",
  };
}
