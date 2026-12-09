// Thin wrappers over WebCrypto. No hand-rolled primitives: HMAC-SHA256, SHA-256,
// AES-256-GCM and Ed25519 all come from the platform implementation.
import { timingSafeEqual } from "@std/crypto/timing-safe-equal";

const enc = new TextEncoder();

/** WebCrypto wants ArrayBuffer-backed views; copy when a view is backed by anything else. */
export function ab(x: Uint8Array): Uint8Array<ArrayBuffer> {
  return x.buffer instanceof ArrayBuffer ? (x as Uint8Array<ArrayBuffer>) : new Uint8Array(x);
}
const dec = new TextDecoder();

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replaceAll("-", "+").replaceAll("_", "/") + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function fromB64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** A 256-bit random token with a type prefix that secret scanners can recognise. */
export function newToken(prefix: "cbat" | "cbrt" | "cbak" | "cbsn" | "cboc" | "cbbs" | "cbcd"): string {
  return `${prefix}_${b64url(randomBytes(32))}`;
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", ab(bytes)));
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Keyed hash used for every secret we store (tokens, codes, session ids). */
export class SecretHasher {
  private constructor(private key: CryptoKey) {}

  static async create(pepper: Uint8Array): Promise<SecretHasher> {
    if (pepper.length < 32) throw new Error("token pepper must be at least 32 bytes");
    const key = await crypto.subtle.importKey("raw", ab(pepper), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new SecretHasher(key);
  }

  async hash(secret: string): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.sign("HMAC", this.key, enc.encode(secret)));
  }
}

/** AES-256-GCM with a key ring: the first key encrypts, any key decrypts. */
export class DataCipher {
  private constructor(private keys: Map<string, CryptoKey>, private activeId: string) {}

  /** spec: "id1:base64key,id0:base64key" (first entry is active) */
  static async fromSpec(spec: string): Promise<DataCipher> {
    const keys = new Map<string, CryptoKey>();
    let active = "";
    for (const part of spec.split(",").map((p) => p.trim()).filter(Boolean)) {
      const i = part.indexOf(":");
      if (i < 1) throw new Error("data key entries must look like id:base64");
      const id = part.slice(0, i);
      const raw = fromB64(part.slice(i + 1));
      if (raw.length !== 32) throw new Error("data keys must be 32 bytes");
      keys.set(id, await crypto.subtle.importKey("raw", ab(raw), "AES-GCM", false, ["encrypt", "decrypt"]));
      if (!active) active = id;
    }
    if (!active) throw new Error("no data key configured");
    return new DataCipher(keys, active);
  }

  async encrypt(plaintext: string, aad: string): Promise<{ ct: Uint8Array; keyId: string }> {
    const iv = randomBytes(12);
    const key = this.keys.get(this.activeId)!;
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: ab(iv), additionalData: enc.encode(aad) }, key, enc.encode(plaintext)),
    );
    const out = new Uint8Array(iv.length + ct.length);
    out.set(iv);
    out.set(ct, iv.length);
    return { ct: out, keyId: this.activeId };
  }

  async decrypt(ct: Uint8Array, keyId: string, aad: string): Promise<string> {
    const key = this.keys.get(keyId);
    if (!key) throw new Error("unknown data key id");
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ab(ct.slice(0, 12)), additionalData: enc.encode(aad) },
      key,
      ab(ct.slice(12)),
    );
    return dec.decode(pt);
  }
}

/** Server attestation key (Ed25519). */
export class Attestor {
  private constructor(private priv: CryptoKey, public readonly pub: CryptoKey, public readonly publicRaw: Uint8Array) {}

  static async fromPkcs8(pkcs8: Uint8Array): Promise<Attestor> {
    const priv = await crypto.subtle.importKey("pkcs8", ab(pkcs8), { name: "Ed25519" }, true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", priv);
    const pubJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
    const pub = await crypto.subtle.importKey("jwk", pubJwk, { name: "Ed25519" }, true, ["verify"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pub));
    return new Attestor(priv, pub, raw);
  }

  static async generatePkcs8(): Promise<Uint8Array> {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
    return new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  }

  async sign(data: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, this.priv, ab(data)));
  }

  async verify(sig: Uint8Array, data: Uint8Array): Promise<boolean> {
    return await crypto.subtle.verify({ name: "Ed25519" }, this.pub, ab(sig), ab(data));
  }
}

/** Deterministic JSON: object keys sorted, no whitespace. Only plain data is allowed. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "number" || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    return "{" + Object.keys(obj).filter((k) => obj[k] !== undefined).sort()
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
  }
  throw new Error("canonicalJson: unsupported value");
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
