/**
 * ONS Mail protocol, padding. Plaintext is framed as `uint32 length || content || zeros` and
 * padded to a fixed bucket, so the ciphertext length reveals only the bucket.
 */
import { type Bytes } from "./primitives.js";
export declare const PAD_BUCKETS: readonly [256, 512, 1024, 2048, 4096];
/** Largest content, in bytes, one message can carry. */
export declare const MAX_CONTENT: number;
export declare function pad(content: Bytes): Bytes;
export declare function unpad(padded: Bytes): Bytes;
/** Size on the wire of the padded plaintext for a content of `length` bytes. */
export declare function bucketFor(length: number): number;
