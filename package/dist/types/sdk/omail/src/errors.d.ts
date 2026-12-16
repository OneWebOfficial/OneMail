/**
 * Errors of the package. Messages never contain key bytes, the mailbox state or the RPC
 * address (it often carries an API key). Protocol and store failures of the shared library
 * stay `MailError` (re-exported from the index) with their own codes.
 */
export type OmailErrorCode = "bad-config" | "no-state" | "would-replace" | "already-replied" | "state-dir-insecure" | "state-locked" | "state-corrupt" | "state-changed" | "state-foreign" | "closed" | "rpc-error" | "rpc-timeout" | "rpc-too-large" | "rpc-bad-answer" | "wrong-chain" | "contracts-mismatch" | "replaced";
export declare class OmailError extends Error {
    readonly code: OmailErrorCode;
    constructor(code: OmailErrorCode, message: string);
}
