/** Every error this package raises on purpose. `code` is stable; the message never holds untrusted text. */
export class X402ProofError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "X402ProofError";
    this.code = code;
  }
}
