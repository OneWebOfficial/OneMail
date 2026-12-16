/**
 * ONS Mail errors. A module of its own, without dependencies, so that screens can recognise a
 * mail error without loading the cryptography.
 */
/** Every failure of the protocol library is a MailError with a stable code. */
export type MailErrorCode = "bad-input" | "bad-format" | "too-large" | "decrypt-failed" | "not-for-us" | "no-session" | "duplicate" | "too-many-skipped" | "sender-mismatch" | "conflict" | "not-set-up" | "no-recipient-keys" | "replaced" | "stale-recipient" | "wrong-passphrase";
export declare class MailError extends Error {
    readonly code: MailErrorCode;
    constructor(code: MailErrorCode, message: string);
}
