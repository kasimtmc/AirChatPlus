# AirChat+ — Threat model

Status: **draft v0.1** (2026-11-14), stage 0. It says what AirChat+ protects, from whom, on what it
relies and where it knowingly falls short, before any of it is built: every later stage is checked
against it, and it changes with them. References: [requirements.md](requirements.md) (`A-2`,
`F-4`, …), [architecture.md](architecture.md) (`arch §`), AirChat's protocol (`AirChat §`), whose
handshakes, envelopes, groups and storage AirChat+ reuses.

## 1. The system in one paragraph

Phones run AirChat+ and hold an account at a server of their user's choice, `username@server`.
Contacts are added by username (a request the other accepts), QR code or in person, and verified
like AirChat contacts. A message is sealed on the sender's device to the recipient's device, with
one-time prekeys and AirChat's key schedule, put in a padded envelope that names no sender, and left
at the recipient's server over a connection that is not signed in; the recipient's device, connected
to its server, takes it and acknowledges it, and the server deletes it. Calls run AirChat's link
handshake through a relay on a server. Servers do not talk to each other, keep no logs of people,
and publish their accounts' keys in a transparency log. Everything on the phone is stored encrypted
as in AirChat.

## 2. What is protected

| Asset | Meaning |
|---|---|
| **Content** | Text, files, voice messages, calls, group traffic. |
| **Authenticity** | That a message, call or group change comes from who it claims, unchanged. |
| **Social graph** | Who is whose contact, who is in which group, who talks to whom, when, how much. |
| **Account** | That nobody but its owner signs in, takes its username, or receives its messages. |
| **Password** | Never known to any server; hard to guess from anything a server holds. |
| **Keys** | Identity key, static keys, prekeys, pairing secrets, group keys, session tokens. |
| **Network identity** | The IP addresses of a user, and their link to the account. |
| **Data at rest** | On the phone, as AirChat (database, files, caches, notifications). |

## 3. What AirChat+ relies on

- The cryptographic primitives and their library (as AirChat: libcrux X-Wing, ChaCha20-Poly1305,
  HKDF, Ed25519; Argon2id for the password).
- The phone's OS and secure hardware for the app lock (as AirChat).
- TLS and the web PKI only to reach a server and not be trivially observed; **never** for the
  secrecy or authenticity of content, which do not depend on the server or TLS at all.
- For a first contact added by username: the server's answer for the contact's key, unless the user
  verifies (C-3), and narrowed by key transparency (F-4).

## 4. Adversaries

### B1. Network observer (ISP, Wi-Fi owner, state)

- **Sees:** that a device talks to a server, when, how much (padded, M-4), and the server's address.
- **Cannot:** read or change anything (TLS outside, end-to-end encryption inside), or see to whom a
  message goes beyond "to someone at that server".
- **Weakness:** timing correlation between a send at one server and a receive at another, for an
  observer of both ends. No cover traffic. Tor (later) helps against a local observer, not a global one.

### B2. The user's own server, malicious or modified

- **Sees:** the user's username, public keys, that the user is online and from which IP address,
  how many envelopes arrive for the user and when, and their padded sizes.
- **Cannot:** read or forge any message, learn who sent an envelope (M-3), learn the user's contacts
  or groups (nothing about them is ever sent to it), learn the password (A-2), or sign in as the user
  with what it stores (the stored hash is of the auth key, and sign-in also needs the identity key, A-6).
- **Can:** delay, drop or reorder envelopes (made visible by acknowledgements, not prevented); refuse
  service; register a fake device key for the user and show it to the user's contacts (caught by
  key transparency, F-4, and by verified contacts, C-3); keep logs against S-5 (the code cannot stop an
  operator lying; AGPL, S-8, only obliges publishing changes).
- **Weakness:** traffic analysis of its own users' receiving. Deposits come over connections not
  signed in (F-2), but the depositor's IP address and timing are seen; a user on the same server as
  their contact can be linked to sending by IP address and time unless they use Tor.

### B3. A contact's server (federation)

- Like B2 for its own users; for this user it sees envelopes deposited from the user's IP address
  (F-2), when and how many, but not from which account.
- **Can** answer a username lookup with a key of its own (a man in the middle for unverified
  contacts): caught by key transparency (F-4) if the user's client checks the log as others see it,
  and closed by verification (C-3).

### B4. Someone holding a server's data (breach, seizure, a disk thrown away)

- **Gets:** usernames, public keys, prekeys, waiting envelopes (ciphertext, at most 30 days, M-5),
  salts and slow hashes of auth keys, hashed session tokens.
- **Cannot:** read envelopes, sign in (needs the identity key too), or learn contact lists.
- **Can:** try to guess passwords offline: each guess costs Argon2id on the client side and the slow
  hash on the server side. A weak password is still guessable; the password is then only good for
  signing in on a new device (A-5), which contacts see as a key change.

### B5. Malicious contact

- As AirChat A5: can read and keep what was sent to them, and send unwanted messages until blocked
  (C-4). Cannot forge others' messages or groups.

### B6. Stranger who knows a username

- Can send a contact request (rate-limited, C-2), and learn that the username exists at that server
  (by asking to add it; unavoidable for adding by name). Cannot send messages (C-5), see presence, or
  learn whether the user is online.

### B7. Account thief (knows or guesses the password)

- Can sign in on a new device (A-5): the real device is signed out and contacts are told the key
  changed. The thief gets no history (none is on the server) and no messages already delivered.
- **Weakness:** messages sent to the new key before contacts notice. Mitigations: verified contacts
  are warned strongly; a key change is shown in every conversation; optional later: a second factor
  that is the old device's approval.

### B8. Thief of the phone, malware, compromised OS

- As AirChat A8, A9.

### B9. Future quantum adversary

- As AirChat A10: hybrid X-Wing for every key agreement; recorded traffic stays safe if either half
  holds. Signatures (Ed25519) are classical: forging later does not open recorded traffic.

### B10. Supply chain, modified clients

- As AirChat A11, A12. A modified client can spam (rate limits, C-5) or misuse a relay (limits per
  account and per call).

## 5. Properties at a glance

| Property | Against |
|---|---|
| Content secrecy and authenticity | everyone but the two ends |
| Sender hidden from servers | B2, B3 (not from timing at one server) |
| Contact list hidden | B1–B4 |
| Password hidden | B2–B4 (offline guessing in B4 remains) |
| No history to seize | B4, B7 |
| Key substitution detected | B2, B3 (key transparency, F-4; verification, C-3) |
| IP address hidden from contacts | B5 (calls through a relay, M-7) |
| IP address hidden from servers | not until Tor or a relay is added |

## 6. Out of scope

- A global observer correlating traffic of all servers.
- Denial of service by a server against its own users (they can move to another server).
- The phone's OS and hardware being compromised.

## 7. Known weaknesses and open questions

1. Usernames are public within their server: anyone can test whether one exists by trying to add it.
2. One device per account at first; multi-device needs its own design (each device a key, the
   account's key list in the transparency log).
3. Key transparency design (F-4): which log structure, how clients compare what they see (gossip
   among contacts, or a few independent witnesses), and what a client does when they differ. This is
   the federation gate's core (F-5).
4. Delivery proofs (C-5) without telling the server which contact sent: a key all contacts share is
   simple but must change when one is blocked; per-contact proofs need care not to reveal the count of
   contacts.
5. Deposits from a user's IP address link sender and recipient for a server that hosts both, at a
   given time. A delay or batching on the client helps a little; Tor helps more.
6. 30 days of waiting envelopes is a compromise between offline phones and holding less (M-5).
