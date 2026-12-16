/**
 * ONS Mail, turning the account state into JSON and back (device storage and backups).
 * Bytes become `{"$b": "<hex>"}`. Reading validates the whole shape: a damaged or foreign
 * record is refused with MailError "bad-format" instead of producing a half-working account.
 */
import type { MailAccount } from "./account.js";
import { type Bytes } from "./primitives.js";
type Json = null | boolean | number | string | Json[] | {
    [key: string]: Json;
};
/** Any value made of plain objects, arrays, strings, numbers, booleans, null and bytes. */
export declare function toJson(value: unknown): Json;
export declare function fromJson(value: Json): unknown;
export declare function stringify(value: unknown): string;
export declare function parse(text: string): unknown;
export declare function isRecord(v: unknown): v is Record<string, unknown>;
export declare function bytesOf(v: unknown, what: string, length?: number): Bytes;
export declare function intOf(v: unknown, what: string, max?: number): number;
export declare function stringOf(v: unknown, what: string): string;
export declare function addressOf(v: unknown, what: string): string;
/** Checks a value read back with `parse` and returns it as an account. */
export declare function accountOf(v: unknown): MailAccount;
export {};
