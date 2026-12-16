/**
 * The list of opaque tags the web app may hand to One Browser, so the browser can show
 * "N new messages" for replies in conversations that already exist (the owner's restriction of
 * 2026-12-14: replies only; nothing that can decrypt or reveal a first-contact sender).
 *
 * What leaves this module, and only this (see `noticeThreads`):
 * - per thread (at most NOTICE_THREADS, newest first), at most NOTICE_PER_THREAD tags, each the
 *   32-byte public tag `tagFor(hk, n)` of one UPCOMING message: the next NOTICE_NEXT of the
 *   receiving chain, the first NOTICE_NEXT_CHAIN of the peer's next chain, and up to
 *   NOTICE_SKIPPED of the tags of messages skipped before (still unread).
 *
 * What a tag is: `HMAC(HMAC(hk, "ONS-Mail-v1 tag key"), n)` (ratchet.ts `tagFor`). It is one-way:
 * it holds no key, the header key `hk` (which also gives the header cipher key, a different HMAC
 * label) and the chain key `ck` (which gives the message keys) are separate secrets that are never
 * derived from it, and the tags that follow cannot be computed from it. The same values are
 * already public on chain once the message is sent. A holder of the list can therefore do one
 * thing: recognise those messages' tags in the mailbox's public logs. It cannot compute any
 * further tag, read, decrypt or authenticate a message, or tell a first contact (which carries the
 * fixed INIT_TAG, never in the list: `noticeThreads` leaves it out). It does NOT hide who replies:
 * a matching log was sent by the peer's own wallet, so its transaction `from` is public, and a
 * holder of the list (One Browser keeps it under the wallet password) can see who replies to the
 * account, in which thread, when, and how large the message is, for the next few messages of each
 * thread; never what they write.
 *
 * Nothing here sends anything: `ui/app/mailNotices.ts` hands the list to One Browser's own
 * provider on this computer, and to no other wallet, and to no server.
 */
import { type MailAccount } from "./account.js";
export declare const NOTICE_THREADS = 64;
export declare const NOTICE_NEXT = 8;
export declare const NOTICE_NEXT_CHAIN = 4;
export declare const NOTICE_SKIPPED = 4;
export declare const NOTICE_PER_THREAD: number;
/** The rdns One Browser announces its provider under (EIP-6963; desktop/preload/web.ts). */
export declare const ONE_BROWSER_RDNS = "works.ons.browser";
/** Per thread, 64-hex tags (no 0x); empty threads and duplicates left out; never INIT_TAG. */
export declare function noticeThreads(account: MailAccount): string[][];
export type NoticeState = "on" | "paused" | "off";
/** The request One Browser takes: `[{ v: 1, account, threads }]`, nothing else. An empty list withdraws. */
export declare function noticeParams(account: string, threads: string[][]): [{
    v: 1;
    account: string;
    threads: string[][];
}];
/** One Browser's answer: `{ state }` with a known state; anything else is not an answer of One Browser. */
export declare function parseNoticeAnswer(v: unknown): NoticeState | null;
/** The provider is One Browser's (its EIP-6963 identity). Labelling only: the answer is checked too (`parseNoticeAnswer`), and an empty list is sent first. */
export declare function isOneBrowser(info: {
    rdns?: unknown;
    name?: unknown;
} | null | undefined): boolean;
