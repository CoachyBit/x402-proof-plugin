/** Discovery documents built from one list of doors, so they cannot disagree. */
import type { Door } from "./seller.ts";
import { writeJson, type JsonObject } from "./strict-json.ts";
import { termsJson } from "./terms.ts";

export const JWKS_PATH = "/.well-known/jwks.json";
export const MANIFEST_PATHS = ["/.well-known/x402", "/.well-known/x402.json"] as const;
export const OPENAPI_PATH = "/openapi.json";
export const LLMS_PATH = "/llms.txt";

export interface Service {
  readonly name: string;
  readonly version: string;
  /** The public address, for example https://seller.example */
  readonly origin: string;
  readonly description: string;
}

/** The body of /.well-known/x402 and, byte for byte the same, /.well-known/x402.json. */
export function manifest(service: Service, doors: readonly Door[]): Buffer {
  return writeJson({
    x402Version: 2,
    name: service.name,
    description: service.description,
    version: service.version,
    url: service.origin,
    resources: doors.map((door) => ({
      resource: service.origin + door.path,
      method: door.method,
      type: "http",
      description: door.description,
      accepts: door.terms.map(termsJson),
    })),
    discovery: {
      openapi: service.origin + OPENAPI_PATH,
      llms: service.origin + LLMS_PATH,
      jwks: service.origin + JWKS_PATH,
    },
  });
}

/** A small OpenAPI 3.1 document with the 402 answer of each paid door. */
export function openapi(service: Service, doors: readonly Door[]): Buffer {
  const paths: Record<string, JsonObject> = {};
  for (const door of doors) {
    (paths[door.path] ??= {})[door.method.toLowerCase()] = {
      summary: door.description,
      "x-payment-info": { protocol: "x402", accepts: door.terms.map(termsJson) },
      responses: {
        "200": { description: "The answer, with a signed receipt in X-x402-Proof" },
        "402": { description: "Payment required" },
      },
    };
  }
  return writeJson({
    openapi: "3.1.0",
    info: { title: service.name, version: service.version, description: service.description },
    servers: [{ url: service.origin }],
    paths,
  });
}

/** A plain text overview for language models. */
export function llmsTxt(service: Service, doors: readonly Door[]): Buffer {
  const lines = [`# ${service.name}`, `> ${service.description}`, "", "## Paid endpoints (HTTP 402, x402 version 2)"];
  for (const door of doors) {
    const prices = door.terms.map((t) => `${t.amountAtomic} of ${t.asset} on ${t.network}`).join(", ");
    lines.push(`- ${door.method} ${service.origin}${door.path}: ${door.description} Price in atomic units: ${prices}`);
  }
  lines.push("", `Receipts: X-x402-Proof header, public keys at ${service.origin}${JWKS_PATH}`, "");
  return Buffer.from(lines.join("\n"), "utf8");
}
