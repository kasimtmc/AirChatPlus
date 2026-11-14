# AirChat+ — Requirements

Status: **draft v0.1** (2026-11-14), stage 0. AirChat+ is the internet sibling of
[AirChat](https://github.com/kasimtmc/AirChat): the same privacy and encryption, over the internet,
with an account that exists only so that messages find their recipient.

## 1. Vision

- **V-1** A messenger for 1:1 chat, groups, files, voice and video calls over the internet, whose
  first feature is privacy: servers carry ciphertext and know as little as delivery needs.
- **V-2** An account exists only to route messages to its owner. Nothing else about the user is
  collected, kept or derived: no phone number, e-mail, address book, profile, analytics or logs of
  who talks to whom.
- **V-3** The rule of every step: if end-to-end encryption or the user's data would be put at risk
  anywhere, that step is dropped or replaced by one that does not put it at risk. Among safe ways,
  the smoothest for the user wins, and for whoever runs a server.

## 2. Platforms

- **P-1** Android first (Kotlin, Compose), over a Rust core; later iOS and desktop over the same core.
- **P-2** The server in Rust, sharing the protocol crate `airchat-protocol` with the clients, so
  formats are parsed by the same, fuzzed code on both sides.

## 3. Accounts and sign-in

- **A-1** An account is a **username**, a **password** and a **key**: `username@server`
  (federation, F-1). Usernames are chosen by the user; nothing else is asked.
- **A-2** The password never leaves the device. The device derives an *auth key* from it with
  Argon2id and a per-account salt, and sends only that; the server stores a slow hash of the auth key
  and never sees the password (as in Ruminote's sign-in, with Argon2id in place of PBKDF2).
- **A-3** Before signing in, the device asks the server for the account's salt and parameters. For a
  username that does not exist the server answers with a salt derived from the name and a server
  secret, so the answer does not tell whether the account exists.
- **A-4** The account's **identity key** is made on the device and never leaves it. Registering
  proves possession of it; the server stores its public half.
- **A-5** Signing in on a new device makes a new identity key, which replaces the old one; the old
  device is signed out. Contacts are told the key changed and may verify it again (C-3). The server
  keeps no backup of any key, as a backup sealed by the password could be attacked offline by
  whoever holds the server's data. *(2026-11-14, user's choice.)*
- **A-6** Sessions: a random token bound to the device's identity key; every connection proves both.
  No JWTs. Signing out or a password change ends every other session.
- **A-7** Sign-in attempts are limited per account and per source; locking out never reveals whether
  an account exists.
- **A-8** Deleting the account deletes everything the server holds for it at once: credentials,
  keys, prekeys, waiting envelopes. The username becomes free after a quarantine period, so it
  cannot be taken over at once by someone else.
- **A-9** The app is locked on the device as AirChat is (PIN, biometrics; AirChat S-4); the password
  is for the server only.

## 4. Contacts

- **C-1** Contacts are added by username, by QR code, or in person (emoji comparison, as in AirChat).
  No address book is uploaded or matched, ever.
- **C-2** Adding by username sends a **contact request**; nothing reaches the user from someone who is
  not a contact until they accept. Requests are rate-limited and carry no content but the requester's
  name and key.
- **C-3** Every contact can be **verified** in person (QR or emoji) or by comparing a safety number;
  a contact whose key changes is marked and must be verified again to be shown as verified.
- **C-4** Blocking a contact stops their messages at the user's own server (C-5), not only in the app.
- **C-5** Only contacts can leave messages for a user: envelopes carry a delivery proof only contacts
  can make, so a server refuses others' without learning who sent them.

## 5. Messages and media

- **M-1** 1:1 and group text, files, voice messages; read receipts and typing optional and off by
  default for strangers (there are none: C-5).
- **M-2** Messages are end-to-end encrypted to the recipient's device, with forward secrecy (one-time
  prekeys) and post-compromise security (keys renewed as in AirChat §6.8, §6.9).
- **M-3** **Sealed sender:** a server sees to which of its accounts an envelope goes, never from whom.
- **M-4** Envelopes are padded to a few fixed sizes; files are cut into padded chunks.
- **M-5** A server keeps an envelope only until its recipient's device takes it, and at most
  **30 days**; then it is deleted and the sender is told nothing. The sender's device keeps the
  message as "sending" until acknowledged.
- **M-6** Groups as in AirChat (§9 of its protocol): epochs, admins, removal; the server sees only
  envelopes to its own users.
- **M-7** Voice and video calls go through a server **relay** that passes bytes between the two
  ends; the ends run AirChat's link handshake (§6) over it, so the relay sees only ciphertext and
  neither end learns the other's IP address.

## 6. Notifications

- **N-1** No Google or Apple push service. The app keeps one encrypted connection to the user's
  server (a foreground service on Android); the server sends "something waits" over it.
- **N-2** Notifications never show names or content (AirChat S-9).
- **N-3** Later, optional: UnifiedPush, with the same empty wake-up.

## 7. Federation

- **F-1** Anyone can run a server. Accounts are `username@server`; users of different servers talk to
  each other.
- **F-2** Servers do not talk to each other. A device leaves an envelope directly at the recipient's
  server, over a connection not tied to its own account; its own server learns nothing of it.
- **F-3** A server, honest or not, must not be able to read or forge anything, learn who sends to its
  users, or slip in a key for someone undetected (key transparency, F-4).
- **F-4** **Key transparency:** each server publishes an append-only, signed log of its accounts' keys;
  clients check that the key they were given is in the log and that the log they see is the one
  others see. A server showing different keys to different people is caught.
- **F-5** **Gate:** if F-2 to F-4 cannot be met with a design that survives its threat model and
  formal model, AirChat+ falls back to one official, open-source server (and anyone may still run
  their own, unconnected). *(2026-11-14, user's choice.)*

## 8. Security and privacy

- **S-1** Everything end-to-end encrypted, from device to device; servers handle ciphertext only.
- **S-2** Encrypted at rest on the device, as AirChat (S-2): plaintext is never written to disk.
- **S-3** Our own protocol, published, from AirChat's: `airchat-protocol` and its additions for
  accounts, mailboxes, delivery and federation. Primitives from a small vetted library, never
  hand-written. Hybrid post-quantum key exchange (X-Wing) as in AirChat.
- **S-4** **What a server may hold:** usernames, the slow hash of auth keys and their salts, public
  keys and prekeys, envelopes waiting (ciphertext), session tokens' hashes, and counters for rate
  limits. Nothing else, and none of it in logs.
- **S-5** **No logs of people:** servers keep no IP addresses, access logs or delivery records once a
  request ends; the official server's configuration and the setup guide make this the default.
- **S-6** The server's database leaking gives away no content, no contact lists, no password (only
  slow hashes of derived keys) and no history.
- **S-7** Assurance as AirChat (S-11): test vectors, fuzzing of every parser on client and server,
  formal models of every new protocol, and an independent audit before a stable release.
- **S-8** Open source: clients GPL-3.0-or-later, as AirChat; the server **AGPL-3.0-or-later**, so
  that whoever runs a modified server must publish its source (proposed, 2026-11-14).

## 9. Known limits

- A server sees which of its users receive envelopes, when, and how many; and the IP addresses that
  connect to it. Hiding addresses needs Tor or a relay in front (a later, optional step).
- A server can delay or drop envelopes. Acknowledgements make this visible; they cannot prevent it.
- The first time a user adds someone by username, they trust that server's answer for the key unless
  they verify in person or by safety number; key transparency (F-4) narrows this, verification closes
  it.
