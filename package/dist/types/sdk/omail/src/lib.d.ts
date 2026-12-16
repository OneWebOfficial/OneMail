/**
 * The one place that names the shared mail library. These are the web app's own source files
 * (`web/src/lib/mail/`), never a copy: the build bundles them into `dist/`.
 */
export { INIT_TAG, acceptInit, afterRestore, createAccount, decodeExt, encryptTo, mailContext, openInit, publishedKeys, receive, withKeyVersion, } from "../../../web/src/lib/mail/account.js";
export { openBackup } from "../../../web/src/lib/mail/backup.js";
export type { KeyEvent, MailChain, MailLog, RegistryKeys } from "../../../web/src/lib/mail/chain.js";
export { accountOf, parse as parseStored } from "../../../web/src/lib/mail/codec.js";
export { decodeContent } from "../../../web/src/lib/mail/content.js";
export { MailEngine } from "../../../web/src/lib/mail/engine.js";
export type { Registration } from "../../../web/src/lib/mail/engine.js";
export { MailError } from "../../../web/src/lib/mail/errors.js";
export type { MailErrorCode } from "../../../web/src/lib/mail/errors.js";
export type { KvBackend, KvBatch } from "../../../web/src/lib/mail/kv.js";
export { fromHex, toHex, equal, systemRng } from "../../../web/src/lib/mail/primitives.js";
export type { Bytes, Rng } from "../../../web/src/lib/mail/primitives.js";
export { MailStore, messageOf, stateOf } from "../../../web/src/lib/mail/store.js";
export type { MailState, StoredMessage } from "../../../web/src/lib/mail/store.js";
