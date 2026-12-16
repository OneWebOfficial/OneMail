/**
 * ONS Mail, what one mailbox keeps on the device: the account state (keys, threads, how far
 * the chain was read) and the readable messages. Message keys are deleted after use, so this
 * store is the ONLY readable copy of the mail: a commit writes the new key state and the
 * message it produced together, or neither.
 *
 * Every commit names the revision it was built on. If another tab or worker committed in
 * between, the commit is refused ("conflict") and nothing is written; the caller reloads.
 */
import type { MailAccount } from "./account.js";
import type { KvBackend } from "./kv.js";
import { type Bytes } from "./primitives.js";
export interface RecentLog {
    /** Short hash of a mailbox log already handled. */
    k: string;
    /** Its block. */
    b: number;
}
export interface MailState {
    rev: number;
    account: MailAccount;
    /** Every mailbox log up to and including this block has been handled. */
    cursor: number;
    /** Logs handled in the newest blocks, so re-reading them after a reorganisation is cheap. */
    recent: RecentLog[];
}
export interface StoredMessage {
    /** Short hash of (tag, data): the same on the sender's and the recipient's device. */
    id: string;
    peer: string;
    direction: "in" | "out";
    /** Decrypted content (see content.ts). */
    content: Bytes;
    /** Seconds: block time once on chain, local time while pending. */
    time: number;
    block: number | null;
    status: "pending" | "onchain";
    sessionId: string;
    /** Outgoing and not yet seen on chain: what to (re-)submit to the mailbox. */
    tag?: Bytes;
    data?: Bytes;
    newSession?: boolean;
    identityChanged?: boolean;
    staleIdentity?: boolean;
}
export interface Commit {
    account?: MailAccount;
    cursor?: number;
    recent?: RecentLog[];
    putMessages?: StoredMessage[];
    /** Ids of messages to remove. */
    delMessages?: string[];
}
/** What the user decided about a correspondent, and how far they have read. Display only. */
export interface Contact {
    /** Mail from this address belongs in the inbox, not under requests. */
    accepted?: boolean;
    /** Mail from this address is hidden. */
    blocked?: boolean;
    /** Time (seconds) of the newest message the user has seen. */
    readUpTo?: number;
}
declare function messageOf(v: unknown): StoredMessage;
export declare function stateOf(v: unknown): MailState;
export { messageOf };
export declare class MailStore {
    private readonly kv;
    private readonly ns;
    /** One store per address, chain and mailbox contract (`context` from `mailContext`). */
    constructor(kv: KvBackend, address: string, context: Bytes);
    private get revKey();
    load(): Promise<MailState | null>;
    /** Creates the mailbox. Refused ("conflict") when one exists. */
    create(account: MailAccount, cursor: number): Promise<MailState>;
    /** Writes the changes on top of `prev`, all or nothing. Returns the new state. */
    commit(prev: MailState, change: Commit): Promise<MailState>;
    /** Display state per correspondent (requests, blocks, read marks). Not part of the key state. */
    contacts(): Promise<Record<string, Contact>>;
    setContact(peer: string, patch: Contact): Promise<Contact>;
    /** Small display facts (for example when the last backup was made). */
    note(name: string): Promise<string | null>;
    setNote(name: string, value: string): Promise<void>;
    messages(): Promise<StoredMessage[]>;
    message(id: string): Promise<StoredMessage | null>;
    /** Replaces the whole mailbox (restore from backup). */
    replace(state: Omit<MailState, "rev">, messages: StoredMessage[]): Promise<MailState>;
    /** Deletes the mailbox from this device. Keys and mail are gone for good. */
    wipe(): Promise<void>;
}
