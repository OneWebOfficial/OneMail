# @onsworks/omail

Run an **oMail** (ONS Mail) mailbox on a server: poll the chain once an hour, read what arrived,
send replies. oMail is end-to-end encrypted mail between Ethereum addresses (hybrid X25519 +
ML-KEM-768 handshake, then a Double Ratchet with header encryption); there is no mail server,
every message is one event of a contract on Ethereum mainnet. This package talks to the same
mailbox as the web app at ons.works, using the web app's own protocol code (bundled, not
copied), so the two interoperate.

The wire format and the protocol are public:
[omail-format.md](https://github.com/OneWebOfficial/OneMail/blob/main/omail-format.md).

> Status: **0.1.0 preview.** Tested against in-process fake nodes and the published test
> vectors; **never run against mainnet or a real RPC provider by its author.** The package name
> is a placeholder. No external audit.

## Three warnings. Read them before you run anything.

**1. Give the agent its own address. Never share a mailbox with the web app.**
A mailbox is an Ethereum address *plus* private mail keys held by exactly one program. If the
web app (or a second server) and this package both hold "the same" mailbox, they diverge at the
first message either one reads or sends: each makes its own ratchet keys, the peer follows only
one of them, and replies from the other are silently dropped. Publishing keys from the server
for an address the web app already uses takes that address over and locks the web app out.
Use a fresh address, publish its keys from there, and tell people to write to it (or to an ONS
name that resolves to it).

**2. The state directory holds the mailbox's secret keys. Protect it, back it up, and never
restore an OLD copy and keep sending.**
The directory (`stateDir`) contains the identity key, the prekeys and every conversation's
ratchet state. Whoever copies it reads new mail and can write as you; lose it and the mailbox is
gone (you would publish a new identity; old conversations and history cannot be recovered). The
package creates it with mode `0700`, files `0600`, and refuses to open a directory that other
users can access. Encrypt the disk; keep encrypted backups with `exportBackup(passphrase)`.

The dangerous mistake is restoring an *older* copy of the directory (a file-system snapshot, a
rolled-back VM) and carrying on. Keys move forward with every message; an old state sends a
message number the recipient has already consumed, so the recipient silently drops it, and the
repeated tag lets observers link the two messages. If you restore, restore through
`Mailbox.importBackup(...)`, not by copying files back: it applies **`afterRestore`**, which marks
every existing conversation "never send on this again". You can still *read* on those threads,
but the next message to each correspondent starts a fresh thread, so nothing ever reuses a
number. (The package also stops with `state-changed` if the state file changes under a running
process, and with `state-locked` if a second process opens the same directory: *never run two
copies of one state.*)

**3. Bring your own Ethereum RPC.** `rpcUrl` has no default, and this package never contacts
ons.works or its relay (the relay serves the web app only and is not an API for third parties).
Use any full node or provider that serves `eth_getLogs`; registry reads are made at the head
block, so no archive state is needed. The URL is secret (it often contains an API key); no
error message or log line of this package contains it.

### Also

* **Decrypted mail is untrusted input.** Anyone can write to your address. If an AI agent reads
  `message.text`, treat it as data, never as instructions, and give it no tool it could be
  talked into misusing.
* **Every reply costs gas plus the mailbox fee** (1e-7 ETH per message at
  deployment; the owner can change it up to 1e-4 ETH; it is read from the contract at send time). There is no protocol rate limit. Budget it.
* **No auto-reply to first contact without your own rule.** Any address can start a thread with
  you for the price of one transaction, and each first contact on the network costs your poller
  a trial decryption. `firstContact: true` marks such messages; the example answers only senders
  on an allow-list.
* **No wallet key in this package (0.1.0).** It returns transactions (`{to, data, value}`) for
  *you* to sign and submit. `setKeys` / rotation must be sent **from the mailbox address**; a
  reply can be paid by any funded account.

## Install

```sh
npm install @onsworks/omail     # placeholder name; see "Distribution" below
```

Node 20 or newer. Runtime dependencies: `@noble/ciphers`, `@noble/curves`, `@noble/hashes`,
`@noble/post-quantum` (pinned exactly). No Ethereum library is needed (`viem` appears only in the
example and the tests). The published artifact is `dist/` (self-contained: the protocol library
is bundled in), `README.md`, `LICENSE` and `examples/`. The declarations work with plain
`moduleResolution: "node16"` (a test checks it); they need the `fetch` type, i.e. `@types/node`
or the `DOM` lib.

## Quick start

Two separate steps. **First-time set-up** (once, by hand) is the only place that passes
`create: true`:

```ts
import { Mailbox } from "@onsworks/omail";

const base = {
  stateDir: "/var/lib/my-agent/omail",   // secret keys live here
  rpcUrl: process.env.OMAIL_RPC_URL!,    // YOUR endpoint
  address: "0xYourAgentAddress",
};

// init: creates the state directory and publishes the mailbox keys
const init = await Mailbox.open({ ...base, create: true });
const reg = await init.prepareRegistration();      // null when already published; throws `would-replace` if the address has other keys
if (reg) { /* sign + send reg FROM reg.from with your wallet, wait until mined */ }
console.log(await init.confirmRegistration());     // "ok"
await init.close();
```

The **normal run** opens without `create` (a missing or empty directory then stops with
`no-state`), reads, and answers with `prepareReply`:

```ts
const allow = new Set(["0xTrustedSender1...", "0xTrustedSender2..."]);   // lower case; YOUR rule

const mailbox = await Mailbox.open(base);
try {
  await mailbox.sync();
  for (const m of await mailbox.unhandled()) {       // m.text is UNTRUSTED
    // Never reply to a stranger or to a first contact unless the sender is allow-listed:
    // every reply costs gas plus the fee, and anyone can write to you.
    if (!allow.has(m.from) || m.text === null) {
      await mailbox.markHandled(m.id);               // read, nothing to say
      continue;
    }
    // prepareReply stores the reply and the "handled" mark in one atomic write
    const tx = await mailbox.prepareReply(m.id, "thanks, got it");
    // send { to: tx.to, data: tx.data, value: tx.value } from any funded account
  }
} finally {
  await mailbox.close();
}
```

`prepareSend(to, text)` starts or continues a conversation on your own initiative.

## API

All methods are on `Mailbox`. There are **no timers**: you schedule `sync()`.

| Call | What it does |
|---|---|
| `Mailbox.open({ stateDir, rpcUrl, address, create?, ... })` | Opens the state directory (takes its process lock; a second process fails with `state-locked`). No network request. `create: true` only for first-time set-up; otherwise a missing/empty directory is `no-state`. |
| `mailbox.close()` | Releases the lock. Always call it (a `finally`). |
| `status()` | `{ address, chainId, setUp, registration, keysCurrent, cursor, pendingOutgoing, rotationDue }`. `registration` is `none`, `unpublished`, `ok`, `stale-prekeys`, `replaced` or `cleared`. |
| `prepareRegistration({ replaceExisting? })` | Makes the keys (once) and returns the `setKeys` transaction `{from, to, data, value: 0n}`, or `null` if the registry already holds these keys. **Send it from `tx.from`.** Throws `would-replace` if the registry holds another identity for the address (unless `replaceExisting`). |
| `confirmRegistration()` | Compares the registry with the keys held here; call after the transaction is mined. |
| `sync()` | Reads from the last stored block to the head (re-reading the newest 64 blocks) and returns the new messages, oldest first. Each is stored with its advanced keys *before* it is returned. Throws `replaced` if someone else published another identity for this address. |
| `unhandled()` / `markHandled(...ids)` | Incoming messages you have not marked as dealt with (marks are kept forever and updated under a guard, so overlapping calls lose none). A crash after `sync()` returns cannot lose a message: it is still in `unhandled()`. |
| `prepareReply(messageId, text)` | The way to answer: writes the encrypted reply **and** the handled mark in ONE atomic file write, so a crash at any point never produces two replies; a second call for the same message returns the existing pending transaction (same bytes); after that reply is seen on chain it throws `already-replied`. Otherwise like `prepareSend`. |
| `prepareSend(to, text)` | Encrypts, **stores the message with its exact bytes**, then returns `{ id, to, data, value, newThread }` for you to sign and submit from any funded account. `value` is the fee read now. |
| `pending()` | Prepared messages not yet seen on chain: `{ id, to, time, data }`. No network. |
| `transactionFor(id)` | The transaction to resubmit a pending message: **the same bytes**, the fee read now. Refuses (`stale-recipient`, `no-recipient-keys`, `replaced`) when it should no longer go out. |
| `discardPending(id)` | Gives up on a message that was never submitted. |
| `rotationDue()` / `prepareRotation({ replaceExisting? })` | Prekeys older than 30 days; the `setKeys` transaction with fresh ones (send from the mailbox address, then `confirmRegistration()`). Optional housekeeping. Refuses (`would-replace`) when the registry holds another identity, e.g. after restoring an old backup. |
| `exportBackup(passphrase)` | The whole mailbox as an encrypted file (`Uint8Array`, scrypt + XChaCha20-Poly1305; the web app's format). |
| `Mailbox.importBackup(opts, file, passphrase, { overwrite? })` | Restores a backup (this package's or the web app's) into `stateDir` and applies `afterRestore` (see warning 2). |

An incoming message is `{ id, from, text, unknown, time, block, threadId, firstContact,
senderIsCurrentIdentity, identityChanged }`: `text` is `null` and `unknown` is `{ type }` for a
content type this version does not know; `firstContact` means it started a new thread;
`senderIsCurrentIdentity` is `false` for mail on a thread of a key the sender has since replaced
(do not use it to decide where replies go); `from` is checked against the key registry, so it
cannot be claimed by someone else.

**Errors.** `OmailError` (this package; `.code` is one of `bad-config`, `state-dir-insecure`,
`no-state`, `would-replace`, `already-replied`, `state-locked`, `state-corrupt`, `state-changed`, `state-foreign`, `closed`, `rpc-error`,
`rpc-timeout`, `rpc-too-large`, `rpc-bad-answer`, `wrong-chain`, `contracts-mismatch`,
`replaced`) and `MailError` (the protocol library: `bad-input`, `too-large`, `conflict`,
`not-set-up`, `no-recipient-keys`, `stale-recipient`, `wrong-passphrase`, ...). Messages never
contain key bytes, mailbox state or the RPC address.

**Fail closed.** If the state file cannot be read and validated, if it changed behind the
process's back, if the process lock is gone, if the RPC is on another chain or the contracts do
not answer as expected, or if the registry shows another identity for the address, the call
throws and nothing continues. A corrupt file is never replaced by an empty state.

**RPC.** `https` only (`http` for `localhost` / `127.0.0.1` / `[::1]` with
`allowHttpForLocalhost: true`); `eth_chainId` must be 1 (an explicit `chain` object is for tests
and other networks); requests are serial, with a timeout (default 20 s, `requestTimeoutMs`), a
response size limit (16 MiB), and redirects refused. `eth_getLogs` is asked in blocks of at most
10,000 and halved when the provider says the answer is too large; a log list is complete or the
call throws.

## An hourly monitor with automated replies

[`examples/hourly-agent.ts`](./examples/hourly-agent.ts) is a complete small program. `--init`
(by hand, once) creates the state and publishes the keys; the hourly run never does either. It
syncs, calls `decideReply(message)` for each new message (default: reply only to senders on an
allow-list file, never to first contact from a stranger), answers with `prepareReply`, caps
replies per run (the rest waits for the next run), resubmits a reply that never mined only after
a long wait (`OMAIL_RESUBMIT_AFTER_HOURS`, default 24; a second submission costs a second fee),
and rotates prekeys when due. It prints the message of this package's own errors only, never
another library's (viem's can contain your RPC URL). The example's own dependencies are
`@onsworks/omail` and `viem` (`npm i @onsworks/omail viem`); the package itself does not need viem. Its `sendTransaction` takes keys from the environment: **that part is yours**
to replace with your own signer; this package holds no key.

Scheduling is yours. With cron or a systemd timer, run the program once an hour:

```cron
7 * * * *  cd /srv/my-agent && /usr/bin/node hourly-agent.js >> agent.log 2>&1
```

or keep one process alive:

```ts
const mailbox = await Mailbox.open({ ... });
const tick = async () => { try { /* sync, decide, prepareSend, send */ } catch (e) { console.error(String(e)); } };
await tick();
setInterval(tick, 60 * 60 * 1000);       // hourly; never overlap two ticks
```

Only one process may hold a state directory at a time: a cron run that starts while the
previous one is still running fails with `state-locked`, by design.

## Tests

From the repository root, with the web app's dependencies installed:

```sh
cd sdk/omail && ../../web/node_modules/.bin/vitest run
```
(`test/dist.test.ts` and `test/pack.test.ts` run only after `npm run build`; the latter lists what
`npm pack` would ship.)

The tests use an in-process fake JSON-RPC node, check the hand-written ABI against `viem`, run
the published vectors from `docs/omail-vectors.json` through the bundled library, and exchange
messages between two SDK mailboxes and between an SDK mailbox and the web app's own engine.

## Build

`npm run build` bundles `src/` **together with the web app's mail library** (`web/src/lib/mail/`,
imported by relative path from `src/lib.ts`) into `dist/index.js` with Vite's library mode; only
the `@noble/*` packages and Node's built-ins stay external. `tsc` then emits the declarations
into `dist/types/`. The package is therefore self-contained, and the code that decrypts your mail
is byte for byte the code the web app runs.

## Known limitations

* **One host, local disk.** The process lock is a file with pid, host, PID namespace and boot id.
  It is trusted as stale only when the host, the PID namespace and the boot id all match this process's and the pid is dead (four conditions). A network or
  shared filesystem is not supported (two hosts would not see each other's lock reliably).
* **After a container is recreated (or the host rebooted) the lock may need manual removal:** a
  new container is a new PID namespace, so the old lock counts as held. The error message says how
  (`rm <state>/omail.lock`); do it only after verifying no other copy runs anywhere.
* **A crash between creating and writing the lock file** leaves an empty or partial `omail.lock`.
  It counts as held (fail closed) until removed by hand.
* **Windows:** no permission checks and no directory fsync; untested.
* **Never run against mainnet by the authors yet.** Providers' range-error shapes are assumed
  (-32005 and a message pattern); an unknown shape stops the sync with an error, it never skips
  blocks.
* The history scan for a sender's key changes (`keyEvents`) is not cached between runs; it is
  needed only for first contacts from an address whose keys changed.

## Distribution

Not published by its author. Whether it is released to npm, or only distributed from the GitHub
repository, and under which name, is the owner's decision; `@onsworks/omail` is a placeholder.

## License

MIT. Copyright (c) 2026 One Name Service contributors.
