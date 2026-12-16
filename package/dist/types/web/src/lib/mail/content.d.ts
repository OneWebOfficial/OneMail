type Bytes = Uint8Array;
/**
 * Longest text, in UTF-8 bytes: the largest message content (padding.ts, MAX_CONTENT) minus
 * the type byte. A literal on purpose, so that this module loads without the cryptography; a
 * unit test keeps the two in step.
 */
export declare const MAX_TEXT_BYTES = 4091;
export type MailContent = {
    kind: "text";
    text: string;
} | {
    kind: "unknown";
    type: number | null;
};
export declare function encodeText(text: string): Bytes;
export declare function decodeContent(content: Bytes): MailContent;
/** UTF-8 length of `text`, for a live counter in the compose box. */
export declare function textBytes(text: string): number;
export {};
