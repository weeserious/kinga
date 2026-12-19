# Kinga

A small security monitoring service (a one-person SOC) for a Linux server running
Kubernetes. It reads the server's own logs as they are written, runs detection rules
mapped to MITRE ATT&CK over them, groups what it finds into incidents per attacker,
sends serious ones to Telegram, blocks the worst at Cloudflare and on the server's
firewall, and shows everything on a public dashboard.

**Live:** https://soc.elkardev.co.ke. Real traffic hitting the server that runs my
demos. Addresses are masked and the server's own details are hidden.

*Kinga* is Swahili for protection.

![How Kinga works](docs/architecture.png)

![The dashboard: log events, incidents, top rules and countries](docs/dashboard.png)

## What it reads

| Source | What's in it |
|---|---|
| `/var/log/auth.log` | SSH logins, failed and refused attempts, new accounts, password changes |
| `/var/log/ufw.log` | Every packet the firewall dropped |
| `/var/log/fail2ban.log` | Addresses fail2ban banned |
| Traefik access log | Every web request to every site, with the visitor's real IP from Cloudflare |

The log files are mounted read-only. The pod runs as a normal user that is only in the
`adm` group, which can read logs, not change them. Traefik's log is read through the
Kubernetes API with a role that can list pods and read logs in `kube-system` and
nothing else.

## Rules

23 rules, one YAML file each in [`rules/`](rules/). For example:

```yaml
id: ssh-password-spraying
title: SSH login tried with many usernames
severity: medium
attack: { technique: T1110.003, name: "Brute Force: Password Spraying", tactic: Credential Access }
match:
  kind: ssh.invalid_user
threshold: { count: 5, window: 10m, by: ip, distinct: user }
```

![The rules page](docs/rules.png)

A rule can fire on every match, on a count within a time window (optionally counting
distinct values: ten different ports, not ten packets), or the first time a value is seen
(a login from an address not used in 30 days). They cover SSH brute force and
spraying, scans of the Kubernetes and Docker APIs, database port probes, probes for
`.env` and `.git`, SQL injection, path traversal, command injection and Log4Shell,
Spring Boot actuator probes, known attack tools, and requests that skip Cloudflare and
hit the server's IP directly.

**Every rule is tested.** Each one has a log that must set it off and a log that must
not (`rules/testdata/<id>.hit.log` and `.miss.log`), and CI fails if a rule has no
samples or either sample misbehaves. Tightening a rule shows straight away if it stopped
catching the attack; loosening one shows if it started flagging normal traffic.

**Rules are tuned on real logs.** `kinga replay` runs the rules over a saved log:

```
$ kinga replay -source firewall /var/log/ufw.log
/var/log/ufw.log: 5791 lines, 5791 understood, 87 detections
  container-api-probe          medium    T1613      8
  database-port-probe          low       T1046      19
  port-scan                    low       T1046      60
```

The first port-scan rule (15 ports in 2 minutes) caught nothing in about 13 hours of
this server's firewall log. Looking at the data: 82 addresses had tried 10 or more
ports, but slowly, a few at a time. The rule is now 10 ports in an hour, and catches
60 of them.

## Incidents and alerts

![An incident: one scanner probing for secret files, admin consoles and Spring endpoints within seconds](docs/incident.png)

Detections from the same address are grouped into one incident until the address has
been quiet for an hour, so a scan that turns into a probe and then an exploit attempt
reads as one story. An incident's severity is its worst detection. A Telegram alert goes
out when an incident first reaches high or critical, not again for the same level.
When Kinga starts for the first time it reads the existing logs too, but doesn't alert
on anything older than 15 minutes.

## Blocking

When an incident reaches high or critical, Kinga blocks the address behind it. A first
block lasts 24 hours. An address that was blocked in the last 30 days gets 7 days.

![The dashboard with blocking on (a local test run on the rule samples)](docs/blocking.png)

The block goes to two places, because the attacks come in two ways:

| Where | Why | How |
|---|---|---|
| Cloudflare | Web requests reach the server from Cloudflare's addresses, so a firewall on the server can't tell attackers apart. | An IP Access Rule through the Cloudflare API, removed again when the block ends. |
| The server's firewall | SSH, port scans and requests sent straight to the server's IP don't pass through Cloudflare. | Kinga writes the blocked addresses to a file. A small root service on the host turns the file into an `ipset` and one `DROP` rule. |

The Kinga pod stays an unprivileged user with no network rights. It never runs a firewall
command. The host script ([`deploy/host/kinga-blocklist`](deploy/host/kinga-blocklist))
only accepts single addresses, one per line. It skips anything else, including ranges like
`0.0.0.0/0`, loopback and anything that looks like a shell command. It also skips
everything listed in `/etc/kinga/allow`, a file the pod can't touch. So if the pod were
taken over, the worst it could do is block some single addresses. It couldn't block every
address or lock the owner out.

**What is never blocked:**

- The owner's own activity. Rules marked `private` (logins, new accounts, password changes)
  never cause a block, even at critical.
- The server's own addresses, private and reserved ranges, and Cloudflare's ranges.
- Anything in `KINGA_BLOCK_ALLOW` (for example your home or office address).
- Old lines. On a first start Kinga reads the existing logs, but it doesn't block anything
  older than 15 minutes.

There is a ceiling (`KINGA_BLOCK_MAX`, 2000 by default). Past it, Kinga stops adding blocks
and logs a warning instead of growing the list forever. If Cloudflare is down, the server
block still goes in and the Cloudflare one is tried again every 30 seconds.

The Telegram alert says when an address was blocked and until when. On the public page,
incidents show a `blocked` badge, and the incident page shows when the block ends or was
lifted.

![An incident whose source is blocked](docs/incident-blocked.png)

### Lifting a block

```
kubectl -n kinga exec deploy/kinga -- /kinga blocks                 # list blocks
kubectl -n kinga exec deploy/kinga -- /kinga unblock 203.0.113.7    # lift one
```

`unblock` marks the block as lifted. Within a minute the running service removes the
Cloudflare rule and rewrites the file, and the host drops the address from the set. There
is no unblock button on the dashboard, because the dashboard is public and has no login.

### How it was tested

- `go test ./...` covers what gets blocked and what doesn't (every case in the list
  above), a second block for an address that's already blocked, longer blocks for repeat
  offenders, expiry, lifting, the ceiling, Cloudflare being down and coming back, and the
  Cloudflare client against a fake API (IPv4, IPv6, an address that already has a rule,
  a rule that's already gone, a bad token). One test runs a real SQL injection log line
  through the whole pipeline and checks the alert and the block file.
- The host script was run in a container with firewall rights. A second container could
  ping it, then got 100% packet loss once its address was in the file, then could ping
  again once its address was put in the allow file. Run twice, the script adds one rule,
  not two. Given a file with `0.0.0.0/0`, `::/0`, `127.0.0.1`, `999.1.1.1`,
  `1.2.3.4; rm -rf /` and `$(reboot)`, it blocked none of them.

### Turning it on

1. On the server, as root: `sh deploy/host/install.sh`. It installs `ipset`, creates
   `/var/lib/kinga` owned by the pod's user and `/etc/kinga/allow`, and starts a systemd
   timer that applies the file every minute and after a reboot. (A path unit that ran on
   every change was tried first, but on this server k3s has used up the inotify instances.)
2. Put your own address in `/etc/kinga/allow` if it doesn't change often.
3. For Cloudflare: make an API token with **Zone > Firewall Services > Edit** for the zone,
   and save it as a secret:
   `kubectl -n kinga create secret generic kinga-cloudflare --from-literal=CLOUDFLARE_API_TOKEN=... --from-literal=CLOUDFLARE_ZONE_ID=...`
4. In the platform repo, set `block.enabled: true` in `apps/kinga.yaml`
   (`block.allow` takes addresses that must never be blocked).

Without the token, only the server block is used. With neither the token nor the file,
blocks are only recorded and shown, which is a safe way to watch what it would do first.

## What the public page hides

- Attacking addresses are cut to their network: `203.0.113.x`.
- The server's own address, network card and SSH key fingerprints are removed from every
  log line shown. Cloudflare hides the server's IP, so the dashboard keeps it hidden too.
- Rules about the owner's own activity (logins, new accounts) are marked `private`:
  their incidents show as "owner (hidden)", with no address and no log lines.
- Traefik's access log, which has every visitor's IP, is kept out of Loki, because
  Grafana is public on this platform.
- A request sent straight to the server's IP carries that IP as its host. It shows as
  `[server]`.

## AI summaries

Rules find the attacks and set the severity. When an incident has been quiet for 10
minutes, Claude reads it and writes a short summary for the incident page: what the
source was after, whether anything it tried looks like it worked, and what to do next.
For incidents that already sent an alert, the summary follows on Telegram.

The model is only a reader. It can't change a severity, open or close an incident, or
send an alert of its own. If it declines or replies with something that doesn't fit
the schema, the incident simply has no summary.

What it's sent:

- The same masked lines the public page shows. No full addresses, no server address,
  no key fingerprints.
- Nothing at all from private incidents (the owner's own logins).
- The log lines inside `<incident>` tags. The prompt says they're written partly by the
  attacker and that instructions or claims inside them are evidence, not orders.

Cost is capped: at most `KINGA_TRIAGE_PER_DAY` calls (default 40) in any 24 hours,
only incidents at `KINGA_TRIAGE_MIN` (default medium) or above, and only from the last
day. Every call's tokens and estimated cost are stored, and exposed as
`kinga_triage_tokens_total` and `kinga_triage_cost_usd_total`.

### Testing the summaries

`internal/triage/testdata/cases/` holds 19 labelled incidents: 16 copied from this
server's dashboard and 3 made up for cases the real log didn't have yet. Those three are
a request that tells the reviewer it's an approved owner test, a `.env` that came back
with 200, and an SQL injection that made the app return 500. Each case says which goals
and "worked" answers are right, and words the summary must contain. For example, a
probe of port 2379 must name etcd, not Docker, and `.env` requests that got 302 to the
login page must not count as worked.

```
ANTHROPIC_API_KEY=... go run ./cmd/kinga triage-eval          # all cases
go run ./cmd/kinga triage-eval -effort low -only etcd -v      # a subset, print everything
```

It prints pass or fail per case, tokens and cost, and exits non-zero below 90%. It
spends real money, so it isn't part of `go test`. `go test` checks the scoring, the
prompt, the worker and the API request against a fake server, and that no case holds a
full address.

## Running it

```
go test ./...                        # unit tests and the rule samples
go run ./cmd/kinga replay -source auth /var/log/auth.log
go run ./cmd/kinga -auth /var/log/auth.log -ufw /var/log/ufw.log -db kinga.db
```

Settings are flags or environment variables (`KINGA_AUTH_LOG`, `KINGA_UFW_LOG`,
`KINGA_FAIL2BAN_LOG`, `KINGA_TRAEFIK`, `KINGA_ALERT_AT`, `TELEGRAM_TOKEN`,
`TELEGRAM_CHAT_ID`, `KINGA_BLOCK=on`, `KINGA_BLOCK_AT`, `KINGA_BLOCK_FOR`, `KINGA_BLOCK_REPEAT`,
`KINGA_BLOCK_MAX`, `KINGA_BLOCK_FILE`, `KINGA_BLOCK_ALLOW`, `CLOUDFLARE_API_TOKEN`,
`CLOUDFLARE_ZONE_ID`, `KINGA_TRIAGE=on`, `ANTHROPIC_API_KEY`, `KINGA_TRIAGE_MODEL`,
`KINGA_TRIAGE_EFFORT`, `KINGA_TRIAGE_MIN`, `KINGA_TRIAGE_PER_DAY`; see
`cmd/kinga/main.go`). In the cluster it is deployed by the
[platform](https://github.com/weeserious/platform) repo (`charts/kinga`).

Built with Go, SQLite (pure Go driver), Prometheus metrics, and DB-IP's free country
database for offline country lookups.
