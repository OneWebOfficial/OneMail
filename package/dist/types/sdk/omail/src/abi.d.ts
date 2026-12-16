import { type Bytes } from "./lib.js";
export declare const SELECTOR: {
    readonly send: "4fdf7085";
    readonly fee: "ddca3f43";
    readonly maxFee: "bc063e1a";
    readonly maxData: "a0b0607f";
    readonly setKeys: "49713c67";
    readonly keysOf: "0e959b29";
    readonly maxExt: "b879d187";
};
export declare const TOPIC: {
    readonly mail: "58e247b30ba5ce52a01c5afd4a1271f60ce9e1de73153b8262a8546463625bfd";
    readonly keysSet: "845b8cba45988d6b4890320dafeca580b9bdc28add339a47fe62254b5854d761";
    readonly keysCleared: "53d6a5cecb0784270f7b88d9900b2a01483f955ca19895dcde7c77eb12c5b74a";
};
export declare function addressWord(address: string): Bytes;
/** `send(bytes32 tag, bytes data)` call data. */
export declare function encodeSend(tag: Bytes, data: Bytes): Bytes;
/** `setKeys(bytes32 identityKey, bytes32 signedPrekey, bytes ext)` call data. */
export declare function encodeSetKeys(identityKey: Bytes, signedPrekey: Bytes, ext: Bytes): Bytes;
export declare function encodeKeysOf(address: string): Bytes;
export declare function hexOf(bytes: Bytes): string;
/** Strict hex: `0x` + even number of hex digits. */
export declare function bytesFromRpc(value: unknown, what: string): Bytes;
/** `Mail(bytes32 indexed tag, bytes data)`: the log's data field is one ABI `bytes`. */
export declare function decodeMailData(data: Bytes): Bytes;
export interface KeysOfResult {
    identityKey: Bytes;
    signedPrekey: Bytes;
    extHash: Bytes;
    version: number;
    keysBlock: number;
}
/** `keysOf(address)`: seven static words. Null when no keys are registered. */
export declare function decodeKeysOf(result: Bytes): KeysOfResult | null;
/** `KeysSet(address indexed account, uint32 version, bytes32 identityKey, bytes32 signedPrekey, bytes ext)` log data. */
export declare function decodeKeysSetData(data: Bytes): {
    version: number;
    identityKey: Bytes;
    signedPrekey: Bytes;
    ext: Bytes;
};
export declare function decodeUint256(result: Bytes, what: string): bigint;
