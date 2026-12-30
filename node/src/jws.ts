/**
 * Compact JWS (RFC 7515) with Ed25519 only, and the public JWKS document.
 *
 * The header is an exact allowlist: alg, kid and typ. So `alg: none`, an embedded jwk, a remote jku or x5u and crit
 * extensions are all refused by the same rule, before any key is looked up.
 */
import { createPublicKey, KeyObject, sign as edSign, verify as edVerify } from "node:crypto";
import { X402ProofError } from "./errors.ts";
import { isObject, parseObject, writeJson, type JsonObject } from "./strict-json.ts";
import { matches } from "./patterns.ts";

export const RECEIPT_TYP = "x402-receipt+jwt";
const ALG = "EdDSA";
const MAX_TOKEN_CHARS = 8_192;
const MAX_JWKS_BYTES = 65_536;
const MAX_JWKS_KEYS = 16;
const KID = /^[A-Za-z0-9._:-]{1,128}$/;

export function b64uEncode(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

/** Strict: no padding, no other characters, and only the one canonical spelling. */
export function b64uDecode(segment: string): Buffer {
  const data = Buffer.from(segment, "base64url");
  if (segment === "" || data.toString("base64url") !== segment) {
    throw new X402ProofError("malformed_input", "not canonical base64url");
  }
  return data;
}

function checkKid(kid: unknown): string {
  if (!matches(KID, kid)) {
    throw new X402ProofError("bad_kid", "key id is missing or not usable");
  }
  return kid;
}

export class SigningKey {
  readonly kid: string;
  readonly #privateKey: KeyObject;

  constructor(kid: string, privateKey: KeyObject) {
    this.kid = checkKid(kid);
    if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") {
      throw new X402ProofError("wrong_key_type", "an Ed25519 private key is needed");
    }
    this.#privateKey = privateKey;
  }

  sign(data: Uint8Array): Buffer {
    return edSign(null, data, this.#privateKey);
  }

  publicJwk(): JsonObject {
    const { x } = createPublicKey(this.#privateKey).export({ format: "jwk" });
    return { kty: "OKP", crv: "Ed25519", use: "sig", alg: ALG, kid: this.kid, x };
  }
}

export type PublicKeySet = ReadonlyMap<string, KeyObject>;

/** Reads a JWKS document. Other key types are skipped; a private key in it is an error. */
export function readJwks(raw: Uint8Array): PublicKeySet {
  const entries = parseObject(raw, MAX_JWKS_BYTES)["keys"];
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > MAX_JWKS_KEYS) {
    throw new X402ProofError("bad_jwks", "JWKS needs 1 to 16 keys");
  }
  const keys = new Map<string, KeyObject>();
  for (const entry of entries as unknown[]) {
    if (!isObject(entry)) throw new X402ProofError("bad_jwks", "JWKS entry is not an object");
    if ("d" in entry || "k" in entry) {
      throw new X402ProofError("private_key_in_jwks", "JWKS has private key material");
    }
    if (entry["kty"] !== "OKP" || entry["crv"] !== "Ed25519") continue;
    // Only a missing name has the default. A null is another value, and the key is skipped.
    const { alg = ALG, use = "sig" } = entry;
    if (alg !== ALG || use !== "sig") continue;
    const kid = checkKid(entry["kid"]);
    if (keys.has(kid)) throw new X402ProofError("bad_jwks", "JWKS has the same key id twice");
    const x = entry["x"];
    if (typeof x !== "string" || b64uDecode(x).length !== 32) {
      throw new X402ProofError("bad_jwks", "Ed25519 key has the wrong length");
    }
    keys.set(kid, createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" }));
  }
  if (keys.size === 0) throw new X402ProofError("bad_jwks", "JWKS has no Ed25519 key");
  return keys;
}

/** The body of GET /.well-known/jwks.json: public halves only. */
export function jwksDocument(issuer: string, keys: readonly SigningKey[]): Buffer {
  if (keys.length === 0 || keys.length > MAX_JWKS_KEYS || new Set(keys.map((k) => k.kid)).size !== keys.length) {
    throw new X402ProofError("bad_jwks", "1 to 16 keys with different key ids are needed");
  }
  return writeJson({ issuer, keys: keys.map((k) => k.publicJwk()) });
}

export function signClaims(claims: JsonObject, key: SigningKey, typ = RECEIPT_TYP): string {
  const input = `${b64uEncode(writeJson({ alg: ALG, kid: key.kid, typ }))}.${b64uEncode(writeJson(claims))}`;
  const token = `${input}.${b64uEncode(key.sign(Buffer.from(input, "ascii")))}`;
  if (token.length > MAX_TOKEN_CHARS) {
    throw new X402ProofError("too_large", "receipt is larger than a header may be");
  }
  return token;
}

/** Checks the signature and returns the claims. Throws on anything that is not exactly right. */
export function verifyClaims(
  token: string,
  keys: PublicKeySet,
  typ = RECEIPT_TYP,
): { kid: string; claims: JsonObject } {
  const usable = typeof token === "string" && token.length <= MAX_TOKEN_CHARS && /^[\x00-\x7f]*$/.test(token);
  const parts = usable ? token.split(".") : [];
  const [headerPart, claimsPart, signaturePart] = parts;
  if (parts.length !== 3 || headerPart === undefined || claimsPart === undefined || signaturePart === undefined) {
    throw new X402ProofError("malformed_token", "not a compact JWS");
  }
  const header = parseObject(b64uDecode(headerPart));
  if (header["alg"] !== ALG) throw new X402ProofError("alg_rejected", "only alg EdDSA is accepted");
  if (Object.keys(header).sort().join() !== "alg,kid,typ") {
    throw new X402ProofError("header_rejected", "header may only have alg, kid and typ");
  }
  if (header["typ"] !== typ) throw new X402ProofError("typ_rejected", "token is of another type");
  const kid = checkKid(header["kid"]);
  const key = keys.get(kid);
  if (key === undefined) throw new X402ProofError("unknown_kid", "key id is not in the JWKS");
  if (key.asymmetricKeyType !== "ed25519") throw new X402ProofError("wrong_key_type", "not an Ed25519 key");
  const signed = Buffer.from(`${headerPart}.${claimsPart}`, "ascii");
  if (!edVerify(null, signed, key, b64uDecode(signaturePart))) {
    throw new X402ProofError("bad_signature", "signature does not match");
  }
  return { kid, claims: parseObject(b64uDecode(claimsPart)) };
}
