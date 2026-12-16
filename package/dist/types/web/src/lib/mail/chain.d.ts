/**
 * ONS Mail, what the mail engine needs from the chain, as an interface. The engine never
 * talks to a node itself: the app supplies an implementation (indexer and relay behind it),
 * the tests a fake one.
 */
import type { Bytes } from "./primitives.js";
/** One `Mail(tag, data)` event of the mailbox. */
export interface MailLog {
    block: number;
    /** Position in the block (log index). */
    index: number;
    /** Block timestamp in seconds, when the source already knows it. */
    time?: number;
    tag: Bytes;
    data: Bytes;
}
/** One event of the key registry for an address. */
export interface KeyEvent {
    block: number;
    index: number;
    /** `KeysSet`: a new identity; `KeysCleared`: mail switched off. Prekey rotations do not matter here. */
    kind: "set" | "cleared";
    identityKey: Bytes | null;
}
/** An address's keys as the registry holds them now, the `ext` already checked against `extHash`. */
export interface RegistryKeys {
    identityKey: Bytes;
    signedPrekey: Bytes;
    kemPublicKey: Bytes;
    version: number;
    /** Block in which these keys (this identity) were published. */
    keysBlock: number;
}
export interface MailChain {
    /** Latest block number. */
    head(): Promise<number>;
    /** Every mailbox log in [from, to], in chain order. Must be complete or throw. */
    mailLogs(from: number, to: number): Promise<MailLog[]>;
    /**
     * Registry keys of `address` (null when it has none) as of the END of block `atBlock`, read
     * from that block's state: a node that does not have the block yet must fail, never answer
     * from an older state. Without `atBlock`: the latest state the node has.
     */
    currentKeys(address: string, atBlock?: number): Promise<RegistryKeys | null>;
    /**
     * Every identity change of `address` up to and including block `upTo`, in chain order.
     * Must be complete or throw (also when the source has not reached `upTo`).
     */
    keyEvents(address: string, upTo: number): Promise<KeyEvent[]>;
    /** Timestamp of a block, seconds. Asked only for blocks holding mail of this mailbox. */
    blockTime(block: number): Promise<number>;
}
/** The identity key the registry held for an address just before position (block, index). */
export declare function identityAt(events: KeyEvent[], block: number, index: number): Bytes | null;
