<img src="logo.png" alt="oMail logo" width="96">

# oMail (One Mail)

oMail is One Mail: end-to-end encrypted mail between Ethereum addresses and ONS names, stored on Ethereum mainnet. The web app is at https://ons.works/mail.

This repository is for developers who want their own program (for example a server-side agent) to hold a mailbox: check it on a schedule, read messages and send replies.

- [`omail-format.md`](omail-format.md): the complete protocol and byte format, written from the code that runs on ons.works.
- [`omail-vectors.json`](omail-vectors.json): one complete conversation with every intermediate value, to check an implementation step by step. **All keys in it are test keys from public seeds. Never use them.**
- [`package/`](package/): `@onsworks/omail` 0.1.0 (preview), a Node.js package that runs a mailbox for you: check for mail, read it, prepare replies. MIT licence. Download: [releases](https://github.com/OneWebOfficial/OneMail/releases). Not on npm yet. Read [`package/README.md`](package/README.md) first.

Three things to know before you start:

1. Give your agent its **own Ethereum address and mailbox**. One mailbox used from both the web app and a server falls out of step and silently loses mail.
2. The mailbox's keys are the mailbox. Whoever copies your state can read new mail and send as you.
3. Use **your own Ethereum RPC provider**. The ons.works relay serves the web app only and is not an API for third parties.
