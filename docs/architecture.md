# AirChat+ — Architecture

Status: **draft v0.1** (2026-11-14), stage 0. The design before code: what runs where, what each
part knows, the flows, and the stages, each released only past its gate. Requirements:
[requirements.md](requirements.md); threats: [threat-model.md](threat-model.md).

## 1. Principles

- **The server is a mailbox and a relay, not a party.** It stores what waits, passes on what flows,
  and is never needed for secrecy or authenticity (threat model §3).
- **The device decides.** Keys are made, kept and checked on the device; the server's answers about
  keys are checked against the transparency log and, best, against verification in person.
- **Reuse what is proven.** AirChat's protocol (`airchat-protocol`: identities, X-Wing, link
  handshake §6, envelopes §10.3, prekeys §10.7, groups §9) and its formal models carry over; the new
  parts are accounts, mailboxes, delivery proofs, the relay and key transparency.

## 2. Components

```
AirChatPlus/
├── rust/
│   ├── airchatplus-core/    Client: storage (SQLCipher), contacts, groups, sending and receiving
│   ├── airchatplus-server/  The server: accounts, mailboxes, relay, transparency log (AGPL)
│   ├── airchatplus-ffi/     UniFFI interface to Kotlin
│   └── fuzz/                Fuzz targets: every parser, client and server
├── app/                     Android client (Compose)
└── docs/
```

- `airchat-protocol` is a dependency, pinned to a tag of
  [kasimtmc/airchat-protocol](https://github.com/kasimtmc/airchat-protocol). New formats are written
  into its specification (a part of their own) and implemented there, so AirChat and AirChat+ share
  one audited crate.
- Much of AirChat's `airchat-core` (encrypted storage, contacts, groups, the key hierarchy) suits the
  client too. Stage 1 decides whether to move the shared part into a crate both use, or start
  `airchatplus-core` from a copy; a copy drifts, so a shared crate is preferred.
- The server: Rust, tokio, axum or hyper, rustls; **SQLite** (one file, easy to run anywhere,
  enough for a server of thousands). A setup guide and a container image make a private, log-free
  server the default.

## 3. What the server holds

| Table | Holds | Why |
|---|---|---|
| accounts | username, identity public key, auth salt and parameters, slow hash of the auth key, created | sign-in, lookup |
| sessions | hash of the session token, the device key it is bound to, last used day | staying signed in |
| static_keys | the account's newest static key, signed by its identity key | lookups, contact requests (protocol §14.1) |
| delivery_keys | the hash of the account's current delivery key (C-5) | refusing strangers' mail (§14.4) |
| group_delivery_keys | hashes of up to 64 more delivery keys, one per group the account is in | refusing mail from outside a group (§16.2) |
| mailbox | recipient, mail or contact request (padded ciphertext), arrived day | waiting until taken, ≤ 7 days (§14.5) |
| files, file_tokens | a file's sealed content, its owner, length and day, the hashes of its recipients' download tokens | waiting until every recipient took it, ≤ 7 days; ≤ 1 GiB per account (§18) |
| log | the transparency log's entries and signed heads | key transparency (F-4) |
| limits | counters per account and per source, in memory, short-lived | rate limits |

Not held, ever: IP addresses past the request, senders, contact lists, groups, delivered envelopes,
access logs. Times are kept to the day where a time is needed at all.

One-time prekeys are not held either: contacts hand them to each other inside mail (protocol §14.7),
so a server can neither hand one out twice nor count how fast they go.

## 4. Flows

### 4.1 Register and sign in (A-1 to A-7)

1. **Register.** The device makes its identity key and a random salt, derives
   `root = Argon2id(password, salt)` and `auth_key = HKDF(root, "AirChat+ v1 auth")`, and sends
   username, salt, parameters, `auth_key`, its identity public key, its signed static key and
   prekeys, all signed by the identity key. The server stores `Argon2id(auth_key, server salt)` (a
   slow hash on its side too, so a stolen table needs both costs per guess).
2. **Sign in.** `prelogin(username)` returns salt and parameters, or for an unknown name a fake salt
   (HMAC of the name under a server secret). The device derives `auth_key`, signs a fresh server
   challenge with its identity key, and gets a session token (random, 32 bytes; the server keeps its
   hash). On a new device the identity key is new: the server replaces the account's key (A-5),
   signs out the old device, and appends the change to the transparency log.
3. **Connect.** Each connection (TLS) proves the session token and signs a challenge with the
   identity key. Over it the server pushes "something waits" (N-1) and hands over the mailbox.

The password itself never leaves the device; `root` is used for nothing else, and the app lock (A-9)
is separate.

### 4.2 Add a contact (C-1 to C-3)

1. **By username:** the device asks `server/lookup(username)` over a connection not signed in, and
   checks the answer (identity key, signed static key) against the server's transparency log (F-4).
2. It leaves a **contact request** in the requests table: sealed to the static key, carrying its own
   username and keys, and the first message of an asynchronous pairing.
3. The other accepts; both derive a **pairing secret** (as AirChat §4.6, asynchronously, with
   X-Wing to each other's static keys and signatures by identity keys). From it come everything per
   contact: tag keys for envelopes (AirChat §10.3) and safety number for verification.
4. **In person or QR:** AirChat's pairing (§4.4, §4.5) over a server relay or locally, giving the
   same pairing secret and a verified contact at once.
5. On accepting, each sends the other its **delivery key** (C-5), inside the encrypted channel.

### 4.3 Send and receive (M-2 to M-5)

1. The sender seals the message as an AirChat envelope to a one-time prekey of the recipient (fetched
   from the recipient's server, anonymously, with the delivery key) or to its static key, with the
   tag only the recipient recognises; pads it (M-4).
2. It opens a connection **not signed in** to the recipient's server (also when it is its own) and
   deposits `(recipient username, delivery proof, envelope)`. The server checks the proof against
   the account's delivery key hash and stores the envelope. It learns the recipient, not the sender.
3. The recipient's device, connected (4.1), is told something waits, takes it, acknowledges; the
   server deletes it. The device opens it with the tag, prekey and pairing secret, and sends its
   acknowledgement back the same way, sealed.

### 4.4 Groups (M-6)

AirChat's groups (§9): epoch keys, admins, rosters, carried as mail (protocol §16). A group message
is sealed once under the epoch key, then wrapped for each member as *group mail* (a fresh tag, the
same sizes as contact mail) and deposited at the member's server with the member's delivery key for
that group. Updates go the same way to the members of the previous epoch, and in contact mail to a
member being added. Members answer with a signed *received*, so a sender sees who has its message.
Fan-out by the sender keeps servers ignorant of groups: a server sees that an account has several
delivery keys and which one a deposit shows, never which group or who sent it.

### 4.5 Calls (M-7)

The caller sends an invitation as a message; it names a relay session (random) on the caller's
server. Both connect to the relay, not signed in, with a proof derived from the invitation; the
relay pairs them and passes bytes. Over it they run AirChat's link handshake (§6) and its call
records (§8.5, §8.6). The relay sees two connections, their timing and volume, never content or
accounts; each end sees only the relay.

### 4.6 Federation (F-1 to F-5)

- `username@server` names an account; `server` is a domain whose `/.well-known/airchatplus` says
  where its API is. TLS reaches it; nothing depends on TLS for secrecy.
- Servers never talk to each other: every cross-server action is a device talking to the other
  server, not signed in (4.2, 4.3, 4.5).
- **Key transparency:** each server keeps an append-only Merkle log of `(username, identity key,
  time)` and signs its head. A client checks every key it is given against the log (inclusion
  proof), and checks that heads it sees are consistent with the heads its contacts saw (exchanged
  inside their encrypted conversations) and with a few independent witnesses. Details are stage 4's
  design.

## 5. Stages and gates

Each stage is released only past its gate. If a gate cannot be passed safely, the step is dropped or
changed (V-3).

| # | Work | Gate |
|---|---|---|
| 0 | These documents: requirements, threat model, architecture; open questions listed | No server learns content, senders, contacts or passwords in any flow above |
| 1 | Accounts: protocol additions written into `airchat-protocol`'s spec; server: register, prelogin, sign in, sessions, limits; client core and a minimal Android app that registers and signs in; shared-core decision (§2) | Tests: the password never leaves the device; unknown and known usernames get answers of one shape; limits hold; the server's database after sign-ins holds only §3 |
| 2 | One server, 1:1 messages: prekeys, delivery keys, contact requests, deposit, mailbox, acknowledgements, the persistent connection; Android chat | A Tamarin model of asynchronous pairing and sealed delivery (secrecy, authenticity, sender hidden from the server); the server's database after traffic holds only waiting ciphertext and public keys; fuzzing of every new parser |
| 3 | Groups, files, calls through the relay | Models and fuzzing for the relay and group delivery; a call through the relay shows neither end the other's IP address |
| 4 | Federation: domains, discovery, cross-server delivery, key transparency | A federation threat model and a formal model of key transparency; a test where a server lies about a key and the client notices. **If not passed: one official server (F-5).** |
| 5 | Hardening: long fuzzing, independent audit, reproducible builds, optional Tor, multi-device | The audit |

**Progress.** Stage 1, in progress: protocol §13 (accounts) is in `airchat-protocol`; the server
(`airchatplus-server`), the client core (`airchatplus-core`: register, sign in, sign out over a
transport the platform provides), its UniFFI interface (`airchatplus-ffi`) and a minimal Android app
(`app/`: register and sign-in screens, the identity seed and session token sealed with an Android
Keystore key) work against each other. Gate tests passing: the password never leaves the device;
unknown and known names get one answer shape; limits hold; the server's database holds only §3.
`airchat-protocol` was pinned to `v0.2.0` (now `v0.3.0`); CI checks format, clippy, tests, dependencies (cargo-deny)
and the app's build and lint.

Stage 2, in progress: protocol §14 (mail, with a Tamarin model) is in `airchat-protocol` v0.3.0; the
storage layer is shared with AirChat as `airchat-storage`; the server keeps static keys, delivery
key hashes and waiting mail, and serves the mailbox WebSocket; the client keeps everything in
SQLCipher behind the app PIN, adds contacts by request, and exchanges texts sealed to one-time
prekeys; the Android app (PIN lock, contacts, requests, chat, a foreground service for the
connection) talks to a contact end to end. Static keys are renewed weekly, blocking renews the
delivery key, and the new parsers were fuzzed for 10 minutes each without a crash. Stage 2 is done.

Stage 3, in progress:

- **Relay (protocol §15):** rooms in the server's memory, met with a token from an invite in mail.
- **Files (v0.6.0, §18):** the offer goes in mail. The content is sealed under a key of its own,
  uploaded once to the sender's server and taken by each recipient with its own token; the server
  deletes it once all took it, or after 7 days. Mail waits 7 days too.
- **Groups (v0.5.3, §16):** creating a group, adding and removing members, leaving (the last admin
  hands the group on), texts and signed receipts. Each group has its own delivery key, renewed when
  someone is removed. Admins can make others admins; two admins' changes to one epoch settle on one
  roster. An admin can delete a group for everyone.
- **Group files (§16.4):** uploaded once for the whole group, one token per member.

- **Calls (§17.1):** 1:1 voice calls. The invite goes in mail; the callee's device joins the room
  at once and rings; AirChat's call records run over the link unchanged, through the shared
  `airchat-media` (a submodule pinned to a tag, Rust and Android). An invite that never rings
  shows as a missed call.

- **Video calls (§8.6), group calls (§17.2):** one relay room per group call, which the server fans
  out; frames sealed under a key from the group's epoch key, with a fresh origin at each join. Up to
  four cameras in a group call. Calls ring in the background, full screen over the lock screen.
- **Dropped calls (§15.2, §17.1, §17.2):** the server drops a member silent for 15 s; both ends join
  the same room again for up to a minute, then the call ends as lost.
- **Call log:** outgoing, incoming and missed calls, kept on the device only.
- **Push-to-talk (§17.3):** a room of its own; heard live while the contact's conversation is open
  and its user takes push-to-talk (settings: off for a while, or outside chosen hours), else a voice
  message, which goes at the hearer 15 minutes after it was first played.

Verified in tests, on the emulator and on two phones against the dev server and host peers. Not yet:
members on other servers (stage 4).

**Toward a real server:** the server gets and renews its own certificate from Let's Encrypt
(TLS-ALPN-01 on port 443, `--acme`), and runs as a locked-down systemd service
(`deploy/airchatplus-server.service`); [deploy.md](deploy.md) says how to set one up.

`airchat-protocol` and `airchat-media` are submodules under `external/`, each pinned to a tag. A
`[patch]` points every user of the protocol (the storage and media crates included) at the one
copy, so a new protocol tag needs no new tags of the crates built on it.

## 6. Open questions (decided in the stage named)

1. Shared core crate with AirChat, or a copy (stage 1). *Decided:* the client starts from scratch in
   stage 1; stage 2 moves AirChat's storage layer into a crate both use.
2. Argon2id parameters on phones (memory, time) against sign-in delay (stage 1). *For now:* the least
   protocol §13.2 allows (64 MiB, 3 passes, 1 lane), as AirChat's PIN.
3. Delivery proofs: one key per account shared with all contacts, renewed on blocking, or per-contact
   proofs that do not reveal the number of contacts (stage 2; threat model §7.4).
4. Username rules and the quarantine after deletion (stage 1). *Decided:* protocol §13.1; a deleted
   account's name stays taken for 30 days (§13.4).
5. Key transparency: log structure, witnesses, what the client shows on a mismatch (stage 4).
6. The persistent connection's battery cost, and a power-saving mode (stage 2).
