# AirChat+

AirChat+ is the internet sibling of [AirChat](https://github.com/kasimtmc/AirChat): the same
end-to-end encryption and the same care for privacy, over the internet. An account exists only so
that messages find their recipient: a username, a password that never leaves the phone, and a key.
No phone number, no e-mail, no address book, no logs of who talks to whom.

**Status:** stage 3 of 5. One server works end to end: accounts, contacts, messages, files, groups,
voice and video calls (also in groups), push-to-talk and voice messages, with an Android app. Not yet
audited; federation (stage 4) is not built.

- [Requirements](docs/requirements.md): what AirChat+ does and promises.
- [Threat model](docs/threat-model.md): what it protects, from whom, and where it falls short.
- [Architecture](docs/architecture.md): how it works, what each server holds, and the stages, each
  released only past its security gate.
- [Running a server](docs/deploy.md): putting one on the internet, with its own certificate.

## In short

- Messages, files and calls are end-to-end encrypted with AirChat's protocol
  ([airchat-protocol](https://github.com/kasimtmc/airchat-protocol)), post-quantum hybrid included.
- Servers see to which of their users an envelope goes, never from whom; they keep it until it is
  taken (at most 7 days) and keep no logs of people.
- Anyone can run a server (`username@server`); servers do not talk to each other, and a key
  transparency log catches a server that lies about someone's key. If federation cannot be made safe
  enough, AirChat+ runs one official server instead.
- No Google or Apple push: the app keeps its own encrypted connection.

## License

Clients: GPL-3.0-or-later ([LICENSE](LICENSE)). The server: AGPL-3.0-or-later.
