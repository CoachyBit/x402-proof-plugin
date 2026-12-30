/** A listener for node:http with the paid doors and the discovery documents of one seller. */
import type { IncomingMessage, RequestListener } from "node:http";
import * as discovery from "./discovery.ts";
import { X402ProofError } from "./errors.ts";
import { describeError } from "./headers.ts";
import { jwksDocument } from "./jws.ts";
import { readDoor, type Door, type HttpRequest, type HttpResponse, type SellerGate } from "./seller.ts";
import { writeJson } from "./strict-json.ts";

const JSON_TYPE = "application/json";

export interface AppOptions {
  readonly service: discovery.Service;
  readonly gate: SellerGate;
  readonly doors: readonly Door[];
  readonly maxBodyBytes?: number;
}

function plainError(status: number, error: string): HttpResponse {
  return { status, headers: { "Content-Type": JSON_TYPE }, body: writeJson({ error, charged: false, zero_burn: true }) };
}

/** Routes one request without any server. */
export function createApp(options: AppOptions): (request: HttpRequest) => Promise<HttpResponse> {
  const { service, gate, doors } = options;
  if (gate.origin !== service.origin) {
    throw new X402ProofError("malformed_input", "gate and service must have the same origin");
  }
  doors.forEach(readDoor);
  const paid = new Map(doors.map((door) => [`${door.method} ${door.path}`, door]));
  if (paid.size !== doors.length) {
    throw new X402ProofError("malformed_input", "two doors have the same method and path");
  }
  const paidPaths = new Set(doors.map((door) => door.path));
  const manifest = discovery.manifest(service, doors);
  const documents = new Map<string, readonly [string, Buffer]>([
    [discovery.JWKS_PATH, [JSON_TYPE, jwksDocument(service.origin, [gate.key])]],
    ...discovery.MANIFEST_PATHS.map((path) => [path, [JSON_TYPE, manifest]] as const),
    [discovery.OPENAPI_PATH, [JSON_TYPE, discovery.openapi(service, doors)]],
    [discovery.LLMS_PATH, ["text/plain; charset=utf-8", discovery.llmsTxt(service, doors)]],
  ]);
  return async (request) => {
    const door = paid.get(`${request.method} ${request.path}`);
    if (door !== undefined) return gate.handle(door, request);
    const document = documents.get(request.path);
    if (document !== undefined && request.method === "GET") {
      const [type, body] = document;
      return { status: 200, headers: { "Content-Type": type, "Cache-Control": "public, max-age=300" }, body };
    }
    const known = document !== undefined || paidPaths.has(request.path);
    return known ? plainError(405, "method_not_allowed") : plainError(404, "not_found");
  };
}

/** The body, or null when it is larger than allowed. */
async function readBody(message: IncomingMessage, maxBytes: number): Promise<Buffer | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of message as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > maxBytes) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function createListener(options: AppOptions): RequestListener {
  const app = createApp(options);
  const maxBytes = options.maxBodyBytes ?? 1_000_000;

  async function answer(message: IncomingMessage, connected: () => boolean): Promise<HttpResponse> {
    const body = await readBody(message, maxBytes);
    if (body === null) return plainError(413, "request_too_large");
    const [path = "/", query = ""] = (message.url ?? "/").split(/\?(.*)/s);
    const headers = Object.fromEntries(
      Object.entries(message.headers).map(([name, value]) => [name, Array.isArray(value) ? value.join(", ") : value]),
    );
    return app({ method: message.method ?? "GET", path, query, headers, body, connected });
  }

  return (message, response) => {
    let closed = false; // "close" also comes after the whole answer has gone out, and then nobody asks any more
    response.once("close", () => (closed = true));
    answer(message, () => !closed && !message.socket.destroyed)
      .catch((error: unknown) => {
        process.stderr.write(`x402-proof-plugin request failed: ${describeError(error)}\n`);
        return plainError(500, "internal_error");
      })
      .then((result) => {
        const close = result.status === 413 ? { Connection: "close" } : {};
        response.writeHead(result.status, { ...result.headers, ...close, "Content-Length": result.body.byteLength });
        response.end(result.body);
      })
      .catch((error: unknown) => response.destroy(error instanceof Error ? error : undefined));
  };
}
