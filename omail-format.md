# ONS Mail (oMail) — protocol and format for third-party implementations

Status: describes the protocol as implemented on 2026-12-16 by the web app at ons.works
(`web/src/lib/mail/`) and the two deployed, immutable contracts (`mail/src/`). Written for
developers who want a program (for example a server-side agent) that owns its **own** oMail
mailbox: it polls for new mail, decrypts it and sends replies, interoperating with the web app.

Where the code and the design notes differ, this document follows the code and says so. Every
constant is traced to its source in the "Source map" at the end (§S). Values this document
could not verify are marked **not verified**; see "Gaps" (§G).

Conventions: all integers on the wire are **big-endian**. `||` is concatenation. `u32(x)` is 4
bytes big-endian, `u64(x)` 8 bytes big-endian. Strings are UTF-8 without terminator.
`H(x)` = SHA-256. `HMAC(k, m)` = HMAC-SHA-256. `HKDF(ikm, salt, info, L)` = HKDF-SHA-256
(RFC 5869, extract then expand). Addresses are the 20 raw bytes of the Ethereum address.
"Hex" in this document is lower-case without `0x` unless shown.

---

## 1. Overview, roles, what is public

oMail is end-to-end encrypted mail between Ethereum addresses. There is no mail server: every
message is one `Mail(tag, data)` event of the `OneMailbox` contract on Ethereum mainnet; public
keys live in the `OneKeyRegistry` contract. Cryptography: a hybrid X3DH handshake
(X25519 + ML-KEM-768) to start a thread, then a Double Ratchet with header encryption
(Signal's "Double Ratchet with header encryption", revision 1, §4) inside the thread.

Roles:
- **Account / mailbox**: one Ethereum address plus the private mail keys that one device (or
  your server) holds. Keys are random, **not** derived from the wallet key or a signature.
- **Initiator (A)**: the side that starts a thread. **Responder (B)**: the other side.
- **Submitter**: whatever Ethereum account sends the `send` transaction. Usually the sender's
  own address, but the contract does not check it; any funded account may submit.

What an observer of the chain sees:

| Item | Public? |
|---|---|
| That an address published / rotated / withdrew mail keys, and the public keys | yes |
| Transaction `from` (submitter), gas, fee, block, time | yes |
| `tag` (event topic 1) | yes, but pseudorandom; a thread message's tag cannot be linked to an address or to other tags without the thread's secrets. Every first-contact ("init") message carries one fixed public tag `INIT_TAG`, so inits are recognisable as inits |
| Size of `data` | yes, but plaintext is padded to 256/512/1024/2048/4096 bytes; ordinary message = bucket + 122 bytes, init = bucket + 1,402 bytes |
| Recipient | hidden (not in event, tag or transaction) |
| Sender | hidden inside the encryption; only the transaction `from` is visible, which usually **is** the sender |
| Content, thread, link between two messages | hidden |

Threat notes for a server operator:
- **Your mail private keys are the mailbox.** Whoever copies them reads new mail and can send as
  you. Message keys are deleted after use, so your local store is the only readable copy of past
  mail (forward secrecy).
- **Anyone can send you an init.** Sending costs gas plus the fee, nothing else. Each init on the
  network costs every mailbox a trial decryption (about 3.5 ms per prekey generation in the
  reference implementation). Budget for that, and never auto-reply to a first contact without
  your own policy.
- **A sender's identity is only proven after the registry check** (§4.5). Skipping it lets anyone
  claim any address.
- **Decrypted content is untrusted input** (for an AI agent: treat it as data, never as
  instructions).
- Replies leak timing: an observer can correlate "X sent a message, then Y sent one".
- Ciphertext is on chain forever. The first message of a thread is hybrid post-quantum; later
  ratchet steps are X25519 only (§12).

---

## 2. Chain

### 2.1 Network and addresses

| Item | Value |
|---|---|
| Network | Ethereum mainnet, chain id 1 |
| `OneKeyRegistry` | `0x58571DEa7E5Ad68A7f4B9d6E9F8f3b4843d9a26E` |
| `OneMailbox` | `0x723dEeB5003A53e465a3Ed36fCbF8dDccF4c8a01` |
| Start block for scanning | **26472171** (see note) |
| Fee at deployment | 100000000000 wei (1e-7 ETH) per message |
| Fee cap (`MAX_FEE`, immutable) | 100000000000000 wei (1e-4 ETH) |

Note on the start block: `mail/deployments/1.json` records `deploymentBlock: 26472171`, while
`docs/Deployment.md` records the registry's creation in block 26472175 and the mailbox's in
26472177 (and the web app starts at 26472175). Scanning from 26472171 is safe either way
(nothing can be logged before a contract exists). Not checked on chain (§G).

Both contracts have no upgrade path. The registry has no owner and takes no ETH. The mailbox's
owner can only change the fee (never above `MAX_FEE`) and the fee recipient; it cannot stop,
read, alter or remove mail.

### 2.2 ABI (everything a client needs)

`OneMailbox`

| Item | Signature | Selector / topic0 |
|---|---|---|
| function | `send(bytes32 tag, bytes data) payable` | `0x4fdf7085` |
| function | `sendMany(bytes32[] tags, bytes[] data) payable` | `0xdc608474` |
| function | `fee() view returns (uint256)` | `0xddca3f43` |
| function | `MAX_FEE() view returns (uint256)` | `0xbc063e1a` |
| function | `MAX_DATA() view returns (uint256)` (= 8192) | `0xa0b0607f` |
| event | `Mail(bytes32 indexed tag, bytes data)` | `0x58e247b30ba5ce52a01c5afd4a1271f60ce9e1de73153b8262a8546463625bfd` |
| event | `FeeSet(uint256 fee)` | `0x20461e09b8e557b77e107939f9ce6544698123aad0fc964ac5cc59b7df2e608f` |
| error | `WrongFee(uint256 expected)` | `0xab8333a5` |
| error | `DataTooLarge()` / `EmptyData()` | `0x54ef47ee` / `0x99d8fec9` |

`OneKeyRegistry`

| Item | Signature | Selector / topic0 |
|---|---|---|
| function | `setKeys(bytes32 identityKey, bytes32 signedPrekey, bytes ext)` | `0x49713c67` |
| function | `rotatePrekey(bytes32 signedPrekey)` | `0x439eff79` |
| function | `clearKeys()` | `0xb17405aa` |
| function | `keysOf(address) view returns (Keys)` | `0x0e959b29` |
| function | `MAX_EXT() view returns (uint256)` (= 4096) | `0xb879d187` |
| event | `KeysSet(address indexed account, uint32 version, bytes32 identityKey, bytes32 signedPrekey, bytes ext)` | `0x845b8cba45988d6b4890320dafeca580b9bdc28add339a47fe62254b5854d761` |
| event | `PrekeyRotated(address indexed account, uint32 version, bytes32 signedPrekey)` | `0xd1c37f22a2cdc991fc4cf97960238d6ff5a983ff47af1f7439a883967afc4032` |
| event | `KeysCleared(address indexed account, uint32 version)` | `0x53d6a5cecb0784270f7b88d9900b2a01483f955ca19895dcde7c77eb12c5b74a` |
| error | `ZeroKey()` / `ExtTooLarge()` / `NotRegistered()` | `0xfbd849c6` / `0x25cfca71` / `0xaba47339` |

`Keys` is a static tuple, returned as 7 ABI words in this order:
`(bytes32 identityKey, bytes32 signedPrekey, bytes32 extHash, uint32 version, uint64 keysBlock,
uint64 keysAt, uint64 prekeyAt)`. `identityKey == 0` means "no keys". `extHash = keccak256(ext)`;
`ext` itself is only in the `KeysSet` log of block `keysBlock`. `version` counts every `setKeys`
and `clearKeys` and is never reset. `rotatePrekey` changes `signedPrekey` and `prekeyAt` only
(same version, same `keysBlock`, same `ext`).

Selectors and topics above were computed locally from the Solidity signatures (`cast sig`,
`cast keccak`); the source is authoritative.

Sanity check the web app runs before using the contracts: `MAX_DATA() == 8192`,
`MAX_FEE() == 1e14`, `MAX_EXT() == 4096`.

### 2.3 Fee and gas

- `send` must carry `msg.value == fee()` exactly; `sendMany` exactly `fee() * n`. Anything else
  reverts with `WrongFee(expected)`. Units: wei. The submitter pays the fee and the gas. Read
  `fee()` right before each send; the owner may change it (event `FeeSet`), never above the cap.
- `data` must be 1..8192 bytes (`EmptyData`, `DataTooLarge`). `tag` is not checked.
- Gas, measured on a local chain on 2026-11-22 (whole transaction; mainnet not measured):
  publish keys 143,863; `setKeys` rotation 72,711; `rotatePrekey` 33,041; init up to 252 text
  bytes 89,280; ordinary message up to 252 bytes 38,320, 508 → 48,470, 1,020 → 69,010,
  2,044 → 109,790, 4,091 → 191,560.

---

## 3. Identity and keys

### 3.1 Key material of one mailbox

| Key | Type | Lifetime | Made how |
|---|---|---|---|
| Identity key IK | X25519 key pair | until the mailbox is replaced | private key = 32 random bytes |
| Signed prekey SPK | X25519 key pair | one "prekey generation" | 32 random bytes |
| KEM key | ML-KEM-768 (FIPS 203) key pair | same generation | `KeyGen` from a 64-byte random seed (d‖z) |

- Sizes: X25519 public/private 32; ML-KEM-768 public 1184, secret (expanded) 2400, ciphertext
  1088, shared secret 32.
- There are **no one-time prekeys**. Despite the name, the "signed prekey" carries **no
  signature**: the `setKeys` transaction sent by the address itself is the proof that the keys
  belong to it (so contract wallets work). Consequence: `setKeys` and `rotatePrekey` must be sent
  **from the mailbox address**; only that account can publish its keys.
- A mailbox keeps up to 3 prekey generations (newest first; the newest is the one to publish).
  The web app rotates both prekeys every 30 days (`setKeys` with the same identity, new SPK, new
  KEM key) and deletes a generation 30 days after its successor was first seen in the registry,
  never one the registry still publishes, and only after a sync reached the head. Rotation is
  optional for interoperability; it only limits how long an init stays decryptable by a stolen
  prekey. Prekeys are never "exhausted".
- X25519: RFC 7748. A DH whose output is 32 zero bytes (low-order point) is an error.

### 3.2 What is registered

`setKeys(identityKey, signedPrekey, ext)` with

| Field | Bytes |
|---|---|
| `identityKey` | IK public (32) |
| `signedPrekey` | SPK public (32) of the newest generation |
| `ext` | `0x01` ‖ ML-KEM-768 public key (1184) — 1185 bytes in total |

`0x01` is the only extension type defined (`EXT_TYPE_MLKEM768`). An `ext` of any other length
or type means "keys this client cannot write to" and is treated exactly like "no keys".

`clearKeys()` withdraws the keys (the address no longer accepts mail).

### 3.3 Looking up and verifying another address's keys

To get the current keys of address X (at block `N`; use your head block):
1. `eth_call keysOf(X)` at block `N`. If `identityKey == 0`: no keys, cannot write.
2. `eth_getLogs` on the registry, topic0 = `KeysSet`, topic1 = X (left-padded to 32 bytes),
   `fromBlock = toBlock = keysBlock`. Take the (last) log whose `version` equals `keysOf.version`.
   If none is found, fail (try again later).
3. Check `keccak256(ext) == extHash`. On mismatch, fail.
4. Decode `ext` as in §3.2. On a wrong type or length: treat as "no keys".

Result: `(identityKey, signedPrekey, kemPublicKey, version, keysBlock)`.

Always read registry state at an explicit block, so a node that is behind fails instead of
answering from the past.

### 3.4 Domain context

Every key derivation is bound to the chain and the mailbox contract:

`context = u64(chainId) ‖ mailboxAddress(20)` — 28 bytes. For mainnet:
`0000000000000001723deeb5003a53e465a3ed36fcbf8ddccf4c8a01`.

---

## 4. First contact (init)

### 4.1 Wire layout of `data`

All of `data` in one `Mail` event:

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | wire version = `0x01` |
| 1 | 1 | type: `0x01` init, `0x02` ordinary message |
| 2 | 32 | **init only:** EK′ — fresh X25519 public key, per message |
| 34 | 1088 | **init only:** ML-KEM-768 ciphertext to the recipient's KEM key |
| 1122 | 24 | **init only:** outer nonce |
| 1146 | 136 | **init only:** outer ciphertext (120 plaintext + 16 tag) |
| 1282 (init) / 2 (message) | 24 | header nonce |
| +24 | 56 | header ciphertext (40 plaintext + 16 tag) |
| +80 | 24 | body nonce |
| +104 | bucket + 16 | body ciphertext (padded plaintext + 16 tag) |

So: ordinary message = 2 + 120 + bucket bytes (378, 634, 1146, 2170, 4218); init = 1282 + 120 +
bucket bytes (1658 … 5498). Everything from "header nonce" on is the **ratchet message** (§5.4).

`tag` of every init is `INIT_TAG = SHA-256("ONS-Mail-v1 init tag")` =
`05a2ef1c3f46dba25fbeddc031c1016bf0e0927fdc690a2a2b1486208b0be4ad`.

### 4.2 Thread values (chosen once by A per thread)

- EK: a throwaway X25519 key pair for the thread.
- S: 32 random bytes (thread secret).
- `sessionId = hex(H("ONS-Mail-v1 session" ‖ EK_pub ‖ S)[0..16])` (32 hex chars). Local
  identifier; both sides compute the same value.

### 4.3 Outer layer (fresh for every init message)

Given B's current SPK_B (32), KEM_B public (1184) and `context`:

```
binding     = u32(len(context)) || context || SPK_B || H(KEM_B)
EK'         = fresh X25519 key pair
(ct, ss)    = ML-KEM-768.Encaps(KEM_B)            ; ct 1088, ss 32
T'          = H(EK'_pub || ct || binding)
outer_key   = HKDF(ikm = DH(EK'_priv, SPK_B) || ss,
                   salt = 32 zero bytes,
                   info = "ONS-Mail-v1 outer" || T',  L = 32)
outer_plain = addr_A(20) || IK_A_pub(32) || u32(A's registry key version) || EK_pub(32) || S(32)   ; 120 bytes
outer_nonce = 24 random bytes
outer_ct    = XChaCha20-Poly1305(outer_key, outer_nonce, outer_plain, aad = "ONS-Mail-v1 outer" || T')
```

Note: the header comment of `account.ts` writes `T' = SHA-256(len(context) || context || EK' ||
…)`. The code (and the independent reference test) hash **EK′ first**, as shown above. The same
applies to T in §4.4. The code is authoritative.

The key version inside is the sender's own claim, for display only; never use it to choose what
to verify against.

### 4.4 Thread keys (X3DH)

```
DH1 = DH(IK_A, SPK_B)       DH2 = DH(EK, IK_B)       DH3 = DH(EK, SPK_B)
T   = H(EK_pub || binding)                         ; binding as in 4.3
parties = addr_A(20) || addr_B(20) || IK_A_pub(32) || IK_B_pub(32)
okm = HKDF(ikm  = 0xFF*32 || DH1 || DH2 || DH3 || S,
           salt = 32 zero bytes,
           info = "ONS-Mail-v1 X3DH" || T || parties,  L = 96)
SK = okm[0..32]   HK_A = okm[32..64]   NHK_B = okm[64..96]
AD = "ONS-Mail-v1" || u32(len(context)) || context || parties
```

The responder computes the same with `DH1 = DH(SPK_B, IK_A)`, `DH2 = DH(IK_B, EK)`,
`DH3 = DH(SPK_B, EK)`. `parties` and `AD` always list the **initiator first**, whichever side is
sending. AD is fixed for the life of the thread.

Ratchet set-up: initiator = `initInitiator(SK, HK_A, NHK_B, SPK_B)`, responder =
`initResponder(SK, HK_A, NHK_B, (SPK_B pair))` (§5.1). The responder's first ratchet key pair
is its signed prekey.

### 4.5 Sending inits until the first reply

The initiator encrypts every message as an init (type `0x01`, `tag = INIT_TAG`) until it has
read **any** message from the responder on this thread. Each init has a fresh outer layer (new
EK′, new encapsulation, new nonce) but carries the same EK and S, followed by the next ratchet
message of the initiator's first sending chain (message numbers 0, 1, 2 …, header key HK_A).
A lost first transaction therefore never strands a thread, and two inits of one thread share no
bytes.

### 4.6 Recognising and accepting an init (recipient)

For each `Mail` log with `tag == INIT_TAG`:
1. Parse: `data[0] == 0x01`, `data[1] == 0x01`, `len(data) ≥ 1282`. Otherwise ignore.
2. **Trial decryption**: for each prekey generation you hold (newest first): compute
   `DH(SPK_priv, EK′)` (if it fails as low-order, ignore the log), `ss = Decaps(ct, KEM_sk)`
   (ML-KEM never fails; a wrong key just yields an unrelated secret), T′ with that generation's
   SPK and KEM public key, `outer_key`, and try to open `outer_ct`. The first generation that
   opens to exactly 120 bytes wins. If none: the init is not for you (the normal case).
3. Parse the outer plaintext: sender address, IK_A, claimed key version, EK, S. If the sender
   address equals your own address, ignore.
4. **Verify the sender in the registry** (mandatory): find the identity key the registry held
   for the sender **immediately before this log's position (block, logIndex)**:
   - read `keysOf(sender)` at your head block; if it has keys and `keysBlock < log.block`, that
     identity key is the answer;
   - otherwise, read the sender's full `KeysSet` and `KeysCleared` history (registry logs,
     topic1 = sender, from the start block to head), sort by (block, logIndex), and replay the
     events strictly before (log.block, log.logIndex): `KeysSet` sets the identity, `KeysCleared`
     sets none;
   - if no identity results and the log is within the newest 64 blocks, decide later (the
     registration may not be visible yet); if older, drop the init.
   The result must equal IK_A from the outer plaintext, else drop ("sender-mismatch"). Record
   whether it is also the sender's **current** identity; mail from a non-current identity is
   readable but must not change where replies go.
5. If you already have a thread with this sender and `sessionId`: this is a further init of the
   same thread; decrypt its ratchet message on that thread (§5.3). Its identity key must match
   the thread's.
6. Otherwise, if this `sessionId` was already accepted for this prekey generation: drop
   ("duplicate"). Else run §4.4 as responder, set up the ratchet, decrypt the ratchet message
   (§5.3). Only if that decrypts, store the thread and add `sessionId` to the generation's list of
   accepted inits.

---

## 5. Conversation messages (Double Ratchet with header encryption)

### 5.1 State

| Field | Meaning |
|---|---|
| `dhs` | own current ratchet key pair (X25519) |
| `dhr` | peer's current ratchet public key, or none |
| `rk` | root key (32) |
| `cks`, `ckr` | sending / receiving chain keys (32) or none |
| `ns`, `nr`, `pn` | message numbers (uint32): next to send, next expected, length of previous sending chain |
| `hks`, `hkr` | current sending / receiving header keys, or none |
| `nhks`, `nhkr` | next sending / receiving header keys |
| `skipped` | list of `(hk, n, mk)` for messages skipped over |

Initiator: `dhs = new pair`, `(rk, cks, nhks) = KDF_RK(SK, DH(dhs, SPK_B))`, `dhr = SPK_B`,
`hks = HK_A`, `nhkr = NHK_B`, `ckr = hkr = none`, counters 0.
Responder: `dhs = SPK_B pair`, `rk = SK`, `nhks = NHK_B`, `nhkr = HK_A`, everything else none/0.
A responder cannot send before it has received a message.

### 5.2 Key derivation

```
KDF_RK(rk, dh_out):   okm = HKDF(ikm = dh_out, salt = rk, info = "ONS-Mail-v1 ratchet", L = 96)
                      -> new rk = okm[0..32], chain key = okm[32..64], next header key = okm[64..96]
KDF_CK(ck):           mk = HMAC(ck, 0x01),  next ck = HMAC(ck, 0x02)
body key:             HKDF(ikm = mk, salt = 32 zero bytes, info = "ONS-Mail-v1 message", L = 32)
header cipher key:    HMAC(hk, "ONS-Mail-v1 header key")
tag(hk, n):           HMAC( HMAC(hk, "ONS-Mail-v1 tag key"), u32(n) )
```

### 5.3 Encrypt and decrypt

Encrypt (`plaintext` = padded content, §6.1):
```
(mk, cks') = KDF_CK(cks);  n = ns;  ns = ns + 1
header      = dhs_pub(32) || u32(pn) || u32(n)                      ; 40 bytes
header_nonce, body_nonce = 24 random bytes each
header_ct   = XChaCha20-Poly1305(headerKey(hks), header_nonce, header, aad = "ONS-Mail-v1 header")
body_ct     = XChaCha20-Poly1305(bodyKey(mk), body_nonce, plaintext, aad = AD || header_nonce || header_ct)
tag         = tag(hks, n)          ; for an ordinary message; an init uses INIT_TAG instead
```
Nonces are random (not counters) and travel in the message, so a state that was rolled back can
never repeat a (key, nonce) pair.

Decrypt (in this order; any failure leaves the stored state unchanged):
1. If `hkr` is set and the header opens with `hkr` (and is 40 bytes): if `n < nr`, use the
   skipped key `(hkr, n)` or fail "duplicate"; else skip forward to `n` (store skipped keys),
   derive `mk`, open the body, `nr = n + 1`.
2. Else for each distinct `hk` among skipped keys: if the header opens, use skipped key
   `(hk, n)` or fail "duplicate".
3. Else the header must open with `nhkr` (else "not-for-us"). DH ratchet step:
   skip the current receiving chain to `pn`; `pn = ns; ns = nr = 0; hks = nhks; hkr = nhkr;
   dhr = header.dh`; `(rk, ckr, nhkr) = KDF_RK(rk, DH(dhs, dhr))`; `dhs = new pair`;
   `(rk, cks, nhks) = KDF_RK(rk, DH(dhs, dhr))`; then skip to `n`, derive `mk`, open the body,
   `nr = n + 1`.
A body that does not open is "decrypt-failed" (state unchanged).

Limits: at most 256 keys skipped in one step (`MAX_SKIP`; more is refused "too-many-skipped");
at most 512 skipped keys stored per thread (oldest dropped first).

### 5.4 Ratchet message layout

`header_nonce(24) ‖ header_ct(56) ‖ body_nonce(24) ‖ body_ct(bucket + 16)`; overhead 120 bytes.
Ordinary message `data = 0x01 0x02 ‖ ratchet message`.

### 5.5 Tags to watch (what a poller filters on)

For every thread, the set of tags the next messages can carry:
- `tag(hk, n)` for every stored skipped key `(hk, n)`;
- if `hkr` is set: `tag(hkr, nr + i)` for `i = 0 … 63`;
- `tag(nhkr, i)` for `i = 0 … 63` (the peer's next chain).

`TAG_WINDOW = 64` is deliberately smaller than `MAX_SKIP = 256`: if more than 64 consecutive
messages of one chain never reach the chain, the rest of that chain stays unseen until the
peer's next chain. **Rebuild the set after every decrypted message**, also inside one batch of
logs. The first reply to a thread you started arrives with `tag(NHK_B, 0)`.

A tag is one-way: it holds no key and the following tags cannot be computed from it (the web app
hands such tag lists to One Browser for "N new messages" notices for this reason). A holder of a
tag list can recognise those messages and see the transaction `from`, never read them.

---

## 6. Content

### 6.1 Padding (inside the body ciphertext)

`padded = u32(len(content)) ‖ content ‖ zero bytes` up to the smallest bucket in
`[256, 512, 1024, 2048, 4096]` with `len(content) + 4 ≤ bucket`. Largest content: 4092 bytes.
On reading: the length must be a bucket, the declared length must fit, and every padding byte
must be zero; otherwise the message is malformed.

### 6.2 Content format

`content = type(1) ‖ body`.

| Type | Meaning |
|---|---|
| `0x01` | plain text, UTF-8, 1 … 4091 bytes; no HTML, no markup |
| anything else | unknown: kept and shown as "unknown type", never an error |

Empty content, and type `0x01` with invalid UTF-8, are shown as unknown. There is **no subject,
no reply reference, no timestamp, no attachment field and no version field** inside the
content. Threading is the ratchet thread itself; the time of a message is the block timestamp
of its log. Rule for new types: a reader must keep and ignore types it does not know.

---

## 7. Reading a mailbox (algorithm for an hourly poller)

### 7.1 Persistent state

`account` (keys, prekey generations, threads), `cursor` (last block fully handled), `recent`
(set of handled log keys in the newest blocks), stored messages. Log key:
`logKey = hex(H(tag ‖ data)[0..16])` — the same on sender and recipient side; it is also the
message id.

### 7.2 One run

```
head  = eth_blockNumber                       (optionally head - K for K confirmations)
first = max(startBlock, cursor - 64 + 1)      (re-read 64 blocks: reorganisations)
watch = tag set of all threads (5.5)
for from = first; from <= head; from = to + 1:
    to = min(head, from + CHUNK - 1)           (web app: 2,000; node limit up to 10,000; halve on "too many results")
    logs = eth_getLogs(address = OneMailbox, topics = [Mail topic0], fromBlock = from, toBlock = to)
    sort logs by (blockNumber, logIndex)
    for log in logs:
        k = logKey(tag, data); if k in recent: continue
        if k matches an own pending outgoing message: mark it on chain; add k to recent; commit; continue
        if tag == INIT_TAG:      result = handleInit(log)          (4.6)
        elif tag in watch:       result = decrypt on that thread   (5.3; try only the hinted thread)
        else:                    result = not ours
        if result == "later": continue                              (do NOT add to recent)
        add k to recent
        if result is a message:
            COMMIT ATOMICALLY { new account state, recent, the decrypted message }
            watch = rebuild (5.5)
    drop from recent the entries older than head - 128
    COMMIT { cursor = to, recent }
then: prekey pruning (3.1), at most once per run, only after reaching head
```

Use no topic1 filter: inits need every log, and a filter would hand your tag set to the RPC
provider. Decode the event's `data` as ABI `bytes` (offset word, length word, payload).
A protocol error on one log (any of the error codes in §10) means "drop this log, continue";
only chain or storage failures abort the run, which then restarts from the stored cursor.

Cost per hourly run: about 300 blocks, one `eth_getLogs` for the mailbox, plus a trial decryption
per init log, plus registry reads only for inits that open.

### 7.3 Crash safety (what must be written before what)

1. The new ratchet state and the message it produced are written in **one** atomic write. A torn
   write either loses the message for good (keys already advanced) or tries to reuse a key.
2. The cursor advances only after the chunk's messages are committed.
3. Act on a message (for example, queue a reply) only after its commit.
4. If storage is shared by several processes, guard every write with a revision check (the web
   app refuses a write whose base revision is stale) and run one poller at a time.

### 7.4 Reorganisations and confirmations

The web app reads up to the head and re-reads the newest 64 blocks at every run; `recent`
prevents double processing of the same log. A message decrypted from a block that is later
reorganised away stays decrypted (its keys are spent); if it is mined again, its `logKey` is the
same and it is skipped. An own sent message keeps its bytes until it is 64 blocks deep; if it
disappears from the re-read range it becomes "pending" again and can be resubmitted.
A server may instead process only up to `head - K` (for example K = 12); that is a local choice
and does not affect interoperability.

---

## 8. Sending a reply

1. Read your own registry keys at head: your identity key must still be the published one (else
   another device took over the address; stop sending).
2. Read the recipient's current keys at head (§3.3). None → cannot send.
3. Choose the thread: among your threads with this recipient whose peer identity equals the
   recipient's **current** identity key, that can send, and are not send-disabled, take the most
   recently used one. Start a new thread (§4) instead if there is none, or if that thread is
   still unanswered (you are its initiator and have read nothing on it) and the recipient's SPK
   or KEM key differs from those it was started with.
4. `content = 0x01 ‖ utf8(text)`; pad (§6.1); ratchet-encrypt (§5.3).
5. `data` = `0x01 0x02 ‖ ratchet message` with `tag = tag(hks, n)`, or, if the thread is still
   unanswered, `0x01 0x01 ‖ fresh outer layer ‖ ratchet message` with `tag = INIT_TAG`.
6. **Commit atomically** {new account state, outgoing message with status "pending", its `tag`
   and `data`} **before** submitting.
7. Read `fee()`. Submit `OneMailbox.send(tag, data)` with `value = fee`. Any funded account may
   submit; it becomes the publicly visible `from`.
8. On a later run the log is recognised by `logKey` and marked sent. If the transaction failed or
   never mined, submit the **same stored bytes** again (never re-encrypt from an older state).
   Before a late resubmission, repeat steps 1–2: if the recipient changed identity in between,
   discard the message and write it again.

A reply to an init you accepted is an ordinary message (`0x02`) on the responder side: its first
tag is `tag(NHK_B, 0)`.

Several messages may be submitted in one transaction with `sendMany(tags, data)` and
`value = fee * n`; the web app always uses `send`.

Threads per correspondent: at most 4 are kept, the least recently used dropped first. If both
sides start a thread at the same time, both threads stay readable and each side writes on the
one it last started or read on.

---

## 9. State, secrets, backup, and multi-device

### 9.1 What to persist

| Item | Secret? |
|---|---|
| IK private key | yes — losing it ends the mailbox; leaking it lets others impersonate you in new threads |
| Prekey generations (SPK private, KEM secret, `createdAt`, `publishedAt`, accepted init `sessionId`s) | yes — needed to read inits; a leak exposes inits sent to them |
| Every thread: id, role, peer address, peer identity key, AD, full ratchet state, pending-init values (EK, S, peer SPK, peer KEM key) | yes |
| Pinned peer identity per address (last confirmed current identity) | integrity-critical |
| `cursor`, `recent`, own `keyVersion` | no |
| Decrypted messages | as sensitive as the mail itself; the only readable copy |

Store at rest with your own disk or secret-store encryption; the web app relies on device disk
encryption only.

### 9.2 Loss and rollback

- **Lost state, no backup:** publish a new identity with `setKeys` (new IK, SPK, KEM). Old
  threads and history are gone; correspondents see an identity change and start new threads.
- **Restoring an OLD state** (a backup or snapshot older than the live one) breaks:
  - *Sending on existing threads:* `ns` goes back, so the next message reuses a message number
    (and message key and tag) the peer has already consumed. The peer drops it as "duplicate"
    (silently lost), and the repeated tag lets observers link the two messages. Random nonces
    prevent a (key, nonce) repeat, so it is not a confidentiality break, but the message is lost.
    Therefore after any restore, mark **every** thread "never send again" and let the next message
    start a new thread (the web app does exactly this on import).
  - *Reading:* messages received after the snapshot remain readable only while the old state's
    keys cover them; once the peer has ratcheted on a key pair that only the newer state held, its
    messages on that thread are unreadable ("not-for-us").
  - *Prekeys:* if prekeys were rotated after the snapshot, inits to the newer prekeys are
    unreadable until you publish fresh keys.
- Never run two copies of one state.

### 9.3 Backup file format (web app export)

```
file   = "ONS-MAIL-BACKUP-1\n"(18) || salt(16) || logN(1) || nonce(24) || ciphertext
key    = scrypt(utf8(NFKC(passphrase)), salt, N = 2^logN, r = 8, p = 1, dkLen = 32)
plain  = XChaCha20-Poly1305-Open(key, nonce, ciphertext, aad = the first 35 bytes (magic||salt||logN))
```
New backups use logN = 17; accepted logN 10…20; passphrase at least 8 characters after NFKC.
`plain` is UTF-8 JSON in which every byte string is `{"$b": "<hex>"}`:

```
{ "v": 1, "address": "0x…lower-case", "context": {"$b": …28 bytes…},
  "state": { "rev": int, "cursor": block, "recent": [ {"k": logKey, "b": block} ],
             "account": { "address", "context", "keyVersion",
                          "identity": {"privateKey", "publicKey"},
                          "prekeys": [ { "signed": {"privateKey","publicKey"},
                                         "kem": {"secretKey"(2400), "publicKey"(1184)},
                                         "createdAt", "publishedAt"?, "seenSessions": [sessionId] } ],
                          "sessions": [ { "id", "role": "initiator"|"responder", "peer", "peerIdentityKey",
                                          "ad", "ratchet": { "dhs": {…}, "dhr", "rk", "cks", "ckr",
                                          "ns", "nr", "pn", "hks", "hkr", "nhks", "nhkr",
                                          "skipped": [ {"hk","n","mk"} ] },
                                          "init": null | {"ek","secret","peerPrekey","peerKemPublicKey"},
                                          "seq", "createdAt", "lastReceivedAt", "sendDisabled"? } ],
                          "seq": int, "pinned": { "0xaddr": {"$b": identity key} } } },
  "messages": [ { "id", "peer", "direction": "in"|"out", "content", "time", "block"|null,
                  "status": "pending"|"onchain", "sessionId", "tag"?, "data"?, … } ] }
```
Absent keys may appear as `null`. Times are Unix seconds. X25519 private keys are stored as the
32 raw random bytes (clamping happens at use, as in RFC 7748). The ML-KEM secret key is the
FIPS 203 expanded decapsulation key (2400 bytes); the seed is not stored.

A server **can** import this file to **move** a mailbox from the web app to the server: decrypt,
check `address` and `context`, mark every session `sendDisabled`, clear every `init`, then delete
the mailbox from the web app ("Remove from device") so it is not used twice. Field shapes beyond
those read by the web app's validator are not specified (§G).

### 9.4 Same mailbox in the web app and a server at once: **not safe**

Two holders of one mailbox diverge at the first message either side reads or sends: each makes
its own random ratchet key pairs, so the peer follows only one of them; the other's replies are
dropped by the peer ("duplicate" or "decrypt-failed"), and the peer's later messages are
readable by only one holder. Both also accept the same inits and race on prekey pruning.
Publishing keys from the server (`setKeys` with a new identity) instead takes the address over:
the web app then refuses to send ("replaced") and new first contacts reach only the server.

**Recommendation:** give the agent its **own Ethereum address** and its own oMail keys
(published by `setKeys` from that address). Point people to that address or an ONS name
resolving to it.

---

## 10. Errors and limits

| Limit | Value |
|---|---|
| `data` per message | 1 … 8192 bytes (contract) |
| content | 4092 bytes; text 4091 UTF-8 bytes |
| `ext` | ≤ 4096 bytes (contract); the client accepts exactly 1185 |
| skip per step / stored skipped keys / tag window | 256 / 512 / 64 |
| prekey generations / threads per peer | 3 / 4 |
| fee | `fee()` exactly; ≤ 1e14 wei |

Protocol error codes of the reference library (useful names for your own): `bad-format`,
`bad-input`, `too-large`, `decrypt-failed`, `not-for-us`, `no-session`, `duplicate`,
`too-many-skipped`, `sender-mismatch`; storage/sync: `conflict`, `not-set-up`,
`no-recipient-keys`, `replaced`, `stale-recipient`, `wrong-passphrase`.

Rules:
- A malformed, foreign or undecryptable log is **dropped**; it must never crash the poller,
  change stored state, or stop the run. Unknown wire version or type: drop.
- A failed decryption never changes state. A message key is used once. An init is accepted once.
- Never auto-reply to something that did not decrypt, and decide by your own rule (allow-list,
  rate limit, budget) whether to answer a first contact: every reply costs gas and the fee.
- Rate: there is no protocol rate limit; one transaction per message.

---

## 11. Test vectors

### 11.1 Pinned by the repository's tests (literal values)

X25519 (RFC 7748 §6.1):
```
priv_a  77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
pub_a   8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
pub_b   de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
DH      4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
```
Also: `DH(x, 32 zero bytes)` and `DH(x, 01 00…00)` must fail; a 31-byte key must fail.

HKDF-SHA-256 (RFC 5869 test case 1): ikm `0b`×22, salt `000102030405060708090a0b0c`,
info `f0f1f2f3f4f5f6f7f8f9`, L 42 →
`3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865`.

XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha A.3.1): key `808182…9f` (bytes 0x80…0x9f), nonce
`404142434445464748494a4b4c4d4e4f5051525354555657`, aad `50515253c0c1c2c3c4c5c6c7`, plaintext
"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future,
sunscreen would be it." → ciphertext starts `bd6d179d3e83d43b`, tag (last 16 bytes)
`c0875924c1c7987947deafd8780acf49`. (Only these parts are pinned; the full vector is in the
draft.)

Byte helpers: `u32(1) ‖ u32(0xffffffff)` = `00000001ffffffff`.

Sizes: `RATCHET_OVERHEAD = 120`; init `data` length = 1282 + 120 + 256 for a short message;
ordinary message lengths across all buckets = bucket + 122; `MAX_CONTENT = 4092`; context
length 28; `ext` = 1185 bytes with first byte `0x01`. Padding boundaries: content lengths 0, 1,
251, 252 → 256; 253 → 512; 507, 508 → 512; 509 → 1024; 1020 → 1024; 1021 → 2048; 2044 → 2048;
2045 → 4096; 4091, 4092 → 4096; 4093 refused. A 256-byte buffer declaring length 253 is
rejected; a non-zero padding byte is rejected; a 100-byte buffer is rejected.

Garbage handling (must not crash): `openInit` returns "not for us" for empty data, `01 01 02 03`,
3000 zero bytes, and a full-length init whose EK′ is all zero (low-order). `receive` gives
`bad-format` for empty data, `09 02 00`, `01 07 00`, and `not-for-us` for `01 02 00`.

ML-KEM-768: no literal vector; the tests check round-trip, sizes and interoperability with
OpenSSL in both directions (key generation from the 64-byte seed d‖z gives the same public key
as OpenSSL's PKCS#8 seed).

Handshake and two ratchet steps: an **independent decryptor** in the test suite
(`web/tests/unit/mail/reference.test.ts`) re-implements §4.3–§5.3 with Node's own crypto and
checks, on deterministic inputs: two inits of one thread (same EK and S, different EK′), the
first message at `(pn, n) = (0, 0)` and the second at `n = 1` on chain key `KDF_CK` applied once,
the reply's tag equals `tag(NHK_B, 0)`, the reply decrypts after one `KDF_RK` step, and its
length is 2 + 120 + 256. **It pins no hex values** (§G).

### 11.2 Derived for this document (not pinned by a repo test)

Computed from the formulas above with Python's standard library (`hashlib`, `hmac`; the HKDF used
reproduces RFC 5869 test case 1) and then **pinned against the TypeScript implementation** by
`web/src/lib/mail/formatDoc.test.ts`: every value below equals what the library produces from
the same inputs (where an input such as `dh_out = 44×32` or `EK_pub = 55×32` cannot be an actual
X25519 value, the test checks the library's hash/HKDF on those exact inputs and the library's
wiring on real inputs). Use them to check your KDF wiring.

```
INIT_TAG = SHA-256("ONS-Mail-v1 init tag")
         = 05a2ef1c3f46dba25fbeddc031c1016bf0e0927fdc690a2a2b1486208b0be4ad
context(mainnet) = 0000000000000001723deeb5003a53e465a3ed36fcbf8ddccf4c8a01

hk = 11×32
  tag(hk, 0)        = 4ef344dba33af244f55f8cfc8d3d8e40839f91073a65a675ff339c189c1b916b
  tag(hk, 1)        = 91ae1d5bc6f9b62ef9e3ad77a5f817e5d6efc462862f15ad844c989a3f219801
  headerKey(hk)     = e2d6cc0a40e5fe08d715e967d624bf1f2d366576e425ee9c076f617fdf3a81fb
ck = 22×32
  mk = HMAC(ck,01)  = ea00790f3c60d49909b0fa0f8fba0b5756550b9c46647bac70f2390ec1b00b16
  ck' = HMAC(ck,02) = eb69a9e97be0ce70d753477ef556f9757529551de4f0780f802bfbfec042dfca
  bodyKey(mk)       = d87237c12846479c66b7d19691ada5dd412ef9e95a8e60990669c350256df87a
KDF_RK(rk = 33×32, dh_out = 44×32)
  rk  = 579b69be24ce999af0843234bc011b2d221bf4d8b7b61a318d27d7211cce77fe
  ck  = f18488f108a1a6fd0846d55b65a0ec850e976acaafb7202efe541e4757cc9f9f
  nhk = c90e1a89ae5382816783d3fd20ccc426516cf9b4448dccfc6978bc37ca85ff2e
sessionId(EK_pub = 55×32, S = 66×32) = 51a6137ac5b47711b10d9a31a68bf706
logKey(tag = 77×32, data = 010203)   = 269d31d42bb7c4e01fdb5b6a8bbd6343
```

### 11.3 Full vectors: `omail-vectors.json`

`omail-vectors.json` (next to this document) holds one complete thread on the mainnet
context, produced by the real implementation with the deterministic test RNG and cross-checked
by `web/src/lib/mail/formatVectors.test.ts`, which re-derives every stage with Node's `crypto`
from this document's formulas and fails if the file and the code ever differ. **All keys in it
are TEST KEYS (public seeds); never use them.** It contains:

- the RNG rule and seeds, and every random draw the library took (so you can feed your own
  implementation the same entropy);
- both parties' key material (X25519 identity and signed prekey, ML-KEM seed and public key) and
  the registry values (`identityKey`, `signedPrekey`, `ext`) of each;
- the thread values EK, S and `sessionId`;
- **init #1** (Alice to Bob): EK′ pair, ML-KEM encapsulation input `m`, ciphertext and shared
  secret, `binding`, T′, the outer DH, outer key, nonce, plaintext (120 bytes), AAD and
  ciphertext; T, DH1–DH3, `parties`, the 96-byte HKDF output split into SK, HK_A and NHK_B, AD;
  the initiator's first ratchet key and `KDF_RK`; header key, header plaintext, nonce and
  ciphertext; chain key, message key, next chain key, body key, padded plaintext, body nonce, AAD
  and ciphertext; the full `data` and `tag`;
- **the reply** (Bob, ordinary message): the responder's DH ratchet step with both `KDF_RK`
  calls (inputs and outputs), the header and body stages as above, the full `data`, and `tag` =
  `tag(NHK_B, 0)`;
- **a second message from Alice after she read the reply**: her own DH ratchet step (both
  `KDF_RK` calls), `pn = 1`, header key = the `nhk` of her first `KDF_RK`, full `data` and `tag`.

Not covered by any vector: the backup file (§9.3), skipped-message and out-of-order cases,
prekey rotation, and a second init of one thread (§4.5). The SHA-256 / HKDF / HMAC / X25519
primitives are standard and the first two vectors in §11.1 and §11.2 pin their wiring;
ML-KEM-768 and XChaCha20-Poly1305 are used through `@noble/post-quantum` and `@noble/ciphers`
(the vector file contains their outputs for these inputs, nothing more).

---

## 12. Versioning and stability

Fixed forever by the deployed contracts: addresses, event and function shapes, `MAX_DATA` 8192,
`MAX_EXT` 4096, the fee cap, "exact fee" rule, the registry's `version`/`keysBlock` semantics,
and that `ext` lives only in the `KeysSet` log.

Defined by the client and changeable without a new contract (but every client must follow):
everything inside `data` and `ext`. Signals:
- `data[0]` wire version (`0x01` today); `data[1]` message type (`0x01` init, `0x02` message).
  A reader drops unknown versions and types.
- `ext[0]` key extension type (`0x01` = ML-KEM-768). An unknown type means "cannot write to".
- All KDF labels carry `ONS-Mail-v1`.
- Content type byte (§6.2); unknown types are kept.
- Backup: magic `ONS-MAIL-BACKUP-1\n` and JSON `"v": 1`.
- The registry `version` counter shows every key replacement.

Post-quantum scope: only the init's outer layer (which carries S, an input to every thread key)
is hybrid. DH ratchet steps after it use X25519 only.

---

## 13. RPC guidance

Use **your own** Ethereum JSON-RPC provider (any full node; registry reads are made at the head
block, so no archive state is needed — only logs back to the start block). Needed methods:
`eth_blockNumber`, `eth_getLogs`, `eth_call`, `eth_getBlockByNumber` (timestamps), and for
sending `eth_sendRawTransaction` (plus the usual nonce, gas and fee methods). Keep requests
serial and paced; halve the block range when the provider says the result is too large.

The ons.works relay serves the web app only. It is rate-limited per IP, accepts an allow-listed
set of read methods with range and size caps, and is **not an API for third parties**; do not
point a server at it. The ons.works log indexer is not used for mail even by the web app (its
answers cannot be verified).

---

## G. Gaps (could not be verified or derived from the code)

1. **Start block:** 26472171 (`mail/deployments/1.json`) vs 26472175 / 26472177
   (`docs/Deployment.md`, web config). Use 26472171. Not checked on chain (no network).
2. **Current fee:** 1e11 wei at deployment; not read on chain. Always read `fee()`.
3. **Vectors:** `omail-vectors.json` (§11.3) covers the handshake, outer layer, full messages and
   ratchet steps of one thread; there is none for the backup file, skipped messages or rotation.
4. **XChaCha20-Poly1305** vector only partly pinned (first 8 ciphertext bytes and tag).
5. **ML-KEM-768:** the library is `@noble/post-quantum` 0.4.1; interop with OpenSSL is tested,
   but no literal FIPS 203 vector is pinned in the repo.
6. **Gas** figures were measured on a local chain, not on mainnet.
7. **Comment vs code:** the header comment of `account.ts` (and the notice-index design note
   quoting it) gives the transcript order as `len(context) ‖ context ‖ EK′ …`; the code hashes
   `EK′ ‖ ct ‖ len ‖ context ‖ …` (and `EK ‖ len ‖ context ‖ …` for T). The code and the
   independent reference test agree; this document follows them.
8. **Backup JSON:** the field list in §9.3 is what the web app's validator reads; optional
   display fields of stored messages, and any field order, are not specified.
9. **Low-level X25519 input handling** (non-canonical public keys, top bit) follows the
   `@noble/curves` 1.9.1 behaviour; not independently verified beyond RFC 7748 vectors.
10. **Review:** This protocol has had internal reviews; no external audit is claimed here.
11. **Selectors/topics** in §2.2 were computed locally from the source signatures, not compared
    with on-chain data.

---

## S. Source map (paths in the operator's repository, for the operator's maintenance; third parties do not need them)

Paths relative to the repository root. `lib` = `web/src/lib/mail/`.

| Topic | Source |
|---|---|
| Registry struct, `MAX_EXT`, errors, events | `mail/src/OneKeyRegistry.sol:12-37` |
| `setKeys` / `rotatePrekey` / `clearKeys` / `keysOf` | `mail/src/OneKeyRegistry.sol:42-55, 58-65, 68-75, 78-80` |
| Mailbox `MAX_FEE`, `MAX_DATA`, `fee`, errors, events | `mail/src/OneMailbox.sol:14-35` |
| `send`, `sendMany`, `setFee`, `_post` checks | `mail/src/OneMailbox.sol:48-51, 54-63, 65-69, 87-91` |
| Addresses, fee, deployment block | `mail/deployments/1.json`; `web/src/config/chains.ts:108-113`; `docs/Deployment.md:449-450` |
| Contract sanity values | `lib/runtime.ts:47, 56-71` |
| Primitive sizes (32/24/16/1184/2400/1088/64) | `lib/primitives.ts:24-30` |
| `u32` big-endian | `lib/primitives.ts:56-63` |
| X25519 key generation, DH, zero-output check | `lib/primitives.ts:108-111, 117-128` |
| ML-KEM keygen (64-byte seed), encaps (32-byte m), decaps | `lib/primitives.ts:137-158` |
| HKDF, HMAC, SHA-256, AEAD | `lib/primitives.ts:162-192` |
| Padding buckets, prefix, `MAX_CONTENT`, pad/unpad | `lib/padding.ts:7-41` |
| Content type byte, `MAX_TEXT_BYTES`, decode rules | `lib/content.ts:9-39` |
| `MAX_SKIP`, `MAX_SKIPPED_STORED`, `TAG_WINDOW` | `lib/ratchet.ts:41, 43, 50` |
| Header sizes, `RATCHET_OVERHEAD` | `lib/ratchet.ts:52-55` |
| Ratchet labels and zero salt | `lib/ratchet.ts:57-62` |
| `KDF_RK`, `KDF_CK`, body key, header key, `tagFor` | `lib/ratchet.ts:96-116` |
| Initiator / responder set-up | `lib/ratchet.ts:121-166` |
| Encrypt (header layout, random nonces, AAD) | `lib/ratchet.ts:187-205` |
| Decrypt order, skipping, DH step | `lib/ratchet.ts:215-329` |
| Watched tags | `lib/ratchet.ts:340-348` |
| Ratchet wire encode/decode | `lib/ratchet.ts:352-366` |
| Wire overview comment (see Gap 7) | `lib/account.ts:6-39` |
| `WIRE_VERSION`, types, `INIT_TAG`, ext type, lengths | `lib/account.ts:83-94` |
| Handshake labels, `0xFF`×32 prefix | `lib/account.ts:96-101` |
| Generations (3), sessions per peer (4) | `lib/account.ts:104, 106` |
| `mailContext` | `lib/account.ts:202-207` |
| `encodeExt` / `decodeExt` | `lib/account.ts:210-219` |
| Account creation, published keys | `lib/account.ts:227-249` |
| Rotation, `markPublished`, pruning, `afterRestore` | `lib/account.ts:263-302` |
| Binding, T′, T, outer key | `lib/account.ts:306-322` |
| X3DH output, AD | `lib/account.ts:331-351` |
| Session id | `lib/account.ts:353-355` |
| Thread choice, per-peer cap | `lib/account.ts:366-383` |
| Starting a thread | `lib/account.ts:398-432` |
| Outer layer per init | `lib/account.ts:435-449` |
| When a new thread is needed | `lib/account.ts:466-474` |
| `encryptTo` (init vs message, tag choice) | `lib/account.ts:493-517` |
| Envelope parse, deliver, `receive` | `lib/account.ts:537-598` |
| `openInit` (trial decryption) | `lib/account.ts:616-662` |
| `acceptInit` (registry match, duplicates) | `lib/account.ts:676-737` |
| `watchList` | `lib/account.ts:752-758` |
| `PREKEY_LIFETIME`, overlap 64, chunk 2,000 | `lib/engine.ts:47-50` |
| `logKey` | `lib/engine.ts:114-116` |
| Registration states | `lib/engine.ts:64-79, 169-184` |
| Rotation due / prepare | `lib/engine.ts:196-222` |
| Sync loop, commits, reorg handling, pruning | `lib/engine.ts:235-348` |
| Per-log handling, sender check, "later" | `lib/engine.ts:361-417` |
| Send preparation and checks | `lib/engine.ts:426-481` |
| Backup export / import rules | `lib/engine.ts:514-556` |
| `identityAt` (position rule) | `lib/chain.ts:59-66` |
| `MailChain` contract (complete-or-throw) | `lib/chain.ts:38-56` |
| getLogs span 10,000, halving, ordering | `lib/rpcChain.ts:28, 54-72` |
| Mail logs, registry read at block, ext check | `lib/rpcChain.ts:80-134` |
| Key history | `lib/rpcChain.ts:136-159` |
| Fee read | `lib/rpcChain.ts:174-176` |
| `send` transaction, value = fee | `lib/steps.ts:81-110` |
| On-chain size helper (bucket + 122) | `lib/steps.ts:113-115` |
| Stored state and message shapes, atomic commit | `lib/store.ts:22-49, 144-157` |
| JSON byte encoding, validators | `lib/codec.ts:13-47, 107-194` |
| Backup format, scrypt parameters | `lib/backup.ts:4-55` |
| Notice tag lists (detect-only) | `lib/notice.ts:1-64` |
| Error codes | `lib/errors.ts:6-22` |
| Pinned primitive vectors | `lib/primitives.test.ts:27-53, 102-114` |
| Padding boundaries | `lib/padding.test.ts:7-39` |
| Ratchet overhead 120 | `lib/ratchet.test.ts:201-202` |
| Init/message sizes, garbage handling | `lib/account.test.ts:32-33, 295-330` |
| Independent decryptor | `web/tests/unit/mail/reference.test.ts:93-195` |
| OpenSSL interop (HKDF, HMAC, ML-KEM) | `web/tests/unit/mail/interop.test.ts:15-43` |
| `testRng` | `lib/testing/helpers.ts:16-29` |
| Gas figures, threat summary | `docs/superpowers/specs/2026-11-22-ons-mail-design.md:251-272` |
| No server-side per-address count; notice watch set | `docs/superpowers/specs/2026-12-14-ons-mail-notice-index-design.md:9-62` |
