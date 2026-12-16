export type Bytes = Uint8Array;
/** Source of random bytes. Must be cryptographically secure outside tests. */
export type Rng = (length: number) => Bytes;
export declare const KEY_LEN = 32;
export declare const NONCE_LEN = 24;
export declare const AEAD_TAG_LEN = 16;
export declare const KEM_PUBLIC_LEN = 1184;
export declare const KEM_SECRET_LEN = 2400;
export declare const KEM_CT_LEN = 1088;
export declare const KEM_SEED_LEN = 64;
export { MailError, type MailErrorCode } from "./errors.js";
export declare const systemRng: Rng;
export declare function utf8(text: string): Bytes;
export declare function concat(...parts: Bytes[]): Bytes;
export declare function u32(value: number): Bytes;
export declare function readU32(bytes: Bytes, at: number): number;
/** Constant-time comparison (length is not secret). */
export declare function equal(a: Bytes, b: Bytes): boolean;
export declare function toHex(bytes: Bytes): string;
export declare function fromHex(hex: string): Bytes;
export declare function requireLen(bytes: Bytes, length: number, what: string): Bytes;
export interface KeyPair {
    privateKey: Bytes;
    publicKey: Bytes;
}
export declare function generateKeyPair(rng: Rng): KeyPair;
/**
 * X25519 shared secret. Throws on a public key that yields the all-zero output (a low-order
 * point), so a peer cannot force a known secret.
 */
export declare function dh(privateKey: Bytes, publicKey: Bytes): Bytes;
export interface KemKeyPair {
    secretKey: Bytes;
    publicKey: Bytes;
}
export declare function kemGenerate(rng: Rng): KemKeyPair;
export declare function kemEncapsulate(publicKey: Bytes, rng: Rng): {
    cipherText: Bytes;
    sharedSecret: Bytes;
};
/** Never fails on a wrong ciphertext: ML-KEM then returns an unrelated secret. */
export declare function kemDecapsulate(cipherText: Bytes, secretKey: Bytes): Bytes;
export declare function hkdf(ikm: Bytes, salt: Bytes, info: Bytes, length: number): Bytes;
export declare function hmac(key: Bytes, message: Bytes): Bytes;
export declare function hash(message: Bytes): Bytes;
export declare function seal(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes): Bytes;
/** Returns null when the key, nonce, data or ciphertext does not match. */
export declare function open(key: Bytes, nonce: Bytes, ciphertext: Bytes, aad: Bytes): Bytes | null;
