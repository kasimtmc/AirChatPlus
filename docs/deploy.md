# Running an AirChat+ server

How to put `airchatplus-server` on the internet for real: one machine, one domain, a certificate it
gets by itself. What the server holds and what it never sees is in [architecture.md](architecture.md)
§3 and the [threat model](threat-model.md); read those first.

Federation (stage 4) is not built yet: a server serves its own users, and they talk only to each
other.

## What it needs

- A Linux machine that is always on, with a public IPv4 address (and IPv6 if it has one): a small
  VPS is plenty to start with (1 vCPU, 1 GB of memory, a few GB of disk). The disk holds the
  database: accounts, public keys, and what waits to be taken, sealed end to end, for at most 7 days
  (files up to 1 GB per account).
- A domain name for it, say `chat.example.org`. Users' addresses end in it (`ayla@chat.example.org`),
  so pick it for good: it cannot change later without everyone starting again.
- Port **443** reachable from the internet, and no other service on it. The server answers clients
  and Let's Encrypt's checks there; nothing else needs to be open.

Run it directly on the machine, not behind a proxy or a CDN: its rate limits work on the source
addresses it sees, and a proxy in front would also see everything the server does. It writes no logs
about requests (requirement S-5), only that it started and how its certificate fares.

## 1. DNS

Point the domain at the machine: an `A` record with its IPv4 address and, if it has one, an `AAAA`
record with its IPv6 address. Wait until `dig +short chat.example.org` answers with them.

## 2. Build

On the machine itself (so the binary matches its system), as an ordinary user:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
git clone --recurse-submodules https://github.com/kasimtmc/airchat-plus.git
cd airchat-plus/rust
cargo build --release --locked -p airchatplus-server
sudo install -m 0755 target/release/airchatplus-server /usr/local/bin/
```

A C compiler and CMake are needed for the TLS library (`sudo apt install build-essential cmake` on
Debian and Ubuntu).

## 3. Configure

```bash
sudo tee /etc/airchatplus.env >/dev/null <<'EOF'
AIRCHATPLUS_DOMAIN=chat.example.org
AIRCHATPLUS_CONTACT=admin@example.org
EOF
sudo install -m 0644 ../deploy/airchatplus-server.service /etc/systemd/system/
```

The contact address goes to Let's Encrypt only, which writes to it if the certificate cannot be
renewed.

## 4. First start, against Let's Encrypt's staging CA

Let's Encrypt limits how many certificates a domain gets per week, so try the staging CA first:

```bash
sudo systemctl edit airchatplus-server
```

and add:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/airchatplus-server --server ${AIRCHATPLUS_DOMAIN} --acme ${AIRCHATPLUS_CONTACT} --acme-staging --acme-cache /var/lib/airchatplus/acme-staging --db /var/lib/airchatplus/airchatplus.db
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now airchatplus-server
journalctl -u airchatplus-server -f
```

Within a minute the log should say the certificate was deployed. `curl -k -sI
https://chat.example.org/v1/account` must answer (a 405 is right: the endpoint takes POST only).
Then take the staging line out (`sudo systemctl revert airchatplus-server`), restart, and check
again without `-k`.

## 5. The app

The Android app is built for one server. Build the release with its name and address:

```bash
./gradlew assembleRelease -Pairchatplus.serverName=chat.example.org -Pairchatplus.serverUrl=https://chat.example.org/v1/account
```

A release build speaks HTTPS only and trusts the system's certificate authorities, never the user's.

## Running it

- **Updates:** `git pull --recurse-submodules`, build again, install the binary, `sudo systemctl
  restart airchatplus-server`. Calls under way drop and come back within a minute; mail waits.
- **Certificate:** renewed by the server itself well before it runs out. If renewal fails, the log
  says why and Let's Encrypt writes to the contact address.
- **Backups:** the database is `/var/lib/airchatplus/airchatplus.db` (with `-wal` and `-shm` next to
  it while running). It holds no message in clear, but it does hold who has an account and the
  hashes their sign-in rests on, so a backup is as sensitive as the server. Without one, a lost disk
  means every user registers again and adds their contacts again; nothing they wrote is lost, since
  that lives on their phones. Whether to back up is yours to weigh; if you do, encrypt the copy and
  keep it no longer than 7 days, as the server keeps mail.
- **Firewall:** allow 443 (TCP) in, and SSH for yourself; nothing else.
