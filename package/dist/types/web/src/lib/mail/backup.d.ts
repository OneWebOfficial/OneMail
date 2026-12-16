import { type Bytes, type Rng } from "./primitives.js";
/** scrypt cost used for new backups: N = 2^17 (about 128 MB of memory for a moment). */
export declare const BACKUP_LOG_N = 17;
export declare const MIN_PASSPHRASE = 8;
export declare function sealBackup(value: unknown, passphrase: string, opts?: {
    rng?: Rng;
    logN?: number;
}): Promise<Bytes>;
export declare function openBackup(file: Bytes, passphrase: string): Promise<unknown>;
