# Kinga

Security monitoring service for a single Linux server running Kubernetes (k3s).

| | |
|---|---|
| Live dashboard | https://soc.elkardev.co.ke |
| Deployment | [platform](https://github.com/weeserious/platform) repository, chart `charts/kinga` |
| Language | Go |
| Storage | SQLite |

## 1. Overview

Kinga reads the server's system and web logs as they are written and checks every line
against a set of detection rules mapped to MITRE ATT&CK. Matching events from the same
source address are grouped into incidents. Incidents at or above a set severity are sent
to Telegram and can be blocked automatically. All incidents are shown on a public
dashboard, with addresses masked and the server's own details removed.

The live dashboard shows real traffic reaching the server that hosts the elkardev.co.ke
demo applications.

![Kinga architecture](docs/architecture.png)

![Dashboard: log events, incidents, top rules and countries](docs/dashboard.png)

## 2. Data sources

| Source | Content |
|---|---|
| `/var/log/auth.log` | SSH logins, failed and refused attempts, new accounts, password changes |
| `/var/log/ufw.log` | Packets dropped by the host firewall |
| `/var/log/fail2ban.log` | Addresses banned by fail2ban |
| Traefik access log | Every web request to every site, with the visitor's address as passed on by Cloudflare |

Access controls:

- Host log files are mounted read-only.
- The pod runs as an unprivileged user whose only extra group is `adm`, which can read
  logs but not change them.
- The Traefik log is read through the Kubernetes API, using a role limited to listing pods
  and reading logs in `kube-system`.

## 3. Detection rules

### 3.1 Rule format

There are 23 rules, one YAML file each, in [`rules/`](rules/). Example:

```yaml
id: ssh-password-spraying
title: SSH login tried with many usernames
severity: medium
attack: { technique: T1110.003, name: "Brute Force: Password Spraying", tactic: Credential Access }
match:
  kind: ssh.invalid_user
threshold: { count: 5, window: 10m, by: ip, distinct: user }
```

| Field | Purpose |
|---|---|
| `match` | Conditions an event must meet. `key` is an exact value, `key*` a case-insensitive substring, `key~` a regular expression. |
| `except` | Conditions that exclude an event even when `match` holds. Same syntax. |
| `threshold` | Fire after a number of matching events within a time window, optionally counting distinct values of one field. |
| `first_seen` | Fire only the first time a value is seen within a period, for example a login from a new address. |
| `private` | The rule concerns the owner's own activity. Its incidents are hidden on the dashboard and never blocked. |

![Rules page](docs/rules.png)

### 3.2 Coverage

SSH brute force and password spraying; scans of the Kubernetes and Docker APIs; database
port probes; probes for `.env`, `.git` and other secret files; SQL injection; path
traversal; command injection and Log4Shell; Spring Boot actuator probes; known attack
tools; requests sent straight to the server's IP instead of through Cloudflare.

### 3.3 Rule testing

Every rule has two sample logs in `rules/testdata/`:

| File | Requirement |
|---|---|
| `<id>.hit.log` | Must fire the rule |
| `<id>.miss.log` | Must not fire the rule |

The build fails if a rule has no samples or if either sample gives the wrong result.

### 3.4 Rule tuning

`kinga replay` runs the rules over a saved log file and reports detections per rule:

```
$ kinga replay -source firewall /var/log/ufw.log
/var/log/ufw.log: 5791 lines, 5791 understood, 87 detections
  container-api-probe          medium    T1613      8
  database-port-probe          low       T1046      19
  port-scan                    low       T1046      60
```

Example: the first port-scan rule (15 ports in 2 minutes) produced no detections over
about 13 hours of firewall log, while 82 addresses had tried 10 or more ports at a slower
rate. The rule was changed to 10 ports in an hour, which detects 60 of them.

### 3.5 Documented exceptions

| Rule | Exception | Reason |
|---|---|---|
| `web-sensitive-file-served` | Requests answered by the Argo CD route | Argo CD returns its login page with status 200 for any path, including `/.env` and `/.git/config`. These responses contain no file and were raising false critical incidents. |
| `web-sensitive-file-probe` | Responses with status 200 | Covered by `web-sensitive-file-served` at a higher severity. |

## 4. Incidents and alerts

![Incident: one scanner probing for secret files, admin consoles and Spring endpoints](docs/incident.png)

| Item | Behaviour |
|---|---|
| Grouping | Detections from the same address form one incident until the address has been quiet for one hour. |
| Severity | The highest severity among the incident's detections. |
| Alerts | A Telegram message is sent the first time an incident reaches the alert level (`KINGA_ALERT_AT`, default `high`). It is not repeated for the same level. |
| First start | Existing log content is read, but nothing older than 15 minutes raises an alert or a block. |

## 5. Automatic blocking

### 5.1 Policy

| Item | Value |
|---|---|
| Trigger | Incident reaches `KINGA_BLOCK_AT` (default `high`) |
| First block | 24 hours (`KINGA_BLOCK_FOR`) |
| Repeat block (address blocked in the last 30 days) | 7 days (`KINGA_BLOCK_REPEAT`) |
| Maximum active blocks | 2000 (`KINGA_BLOCK_MAX`). Beyond this, new blocks are logged as a warning and not added. |

### 5.2 Enforcement points

| Point | Traffic covered | Method |
|---|---|---|
| Cloudflare | Web requests. These reach the server from Cloudflare's addresses, so the host firewall cannot tell attackers apart. | IP Access Rule created through the Cloudflare API and removed when the block ends. Requires `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE_ID`. |
| Host firewall | SSH, port scans and any traffic that does not pass through Cloudflare. | Kinga writes blocked addresses to a file. A root systemd service on the host loads the file into the `kinga4` and `kinga6` ipsets, matched by one `DROP` rule in the `raw` table. |

If Cloudflare is unavailable, the host block is still applied and the Cloudflare rule is
retried every 30 seconds. Without a Cloudflare token only the host block is used, and
web attacks arriving through Cloudflare are recorded but not stopped.

### 5.3 Safeguards

- The Kinga pod has no network privileges and never runs firewall commands.
- The host script ([`deploy/host/kinga-blocklist`](deploy/host/kinga-blocklist)) accepts
  single addresses only, one per line. Ranges such as `0.0.0.0/0`, loopback addresses and
  any other content are skipped.
- Addresses in `/etc/kinga/allow` on the host are never blocked. The pod cannot write to
  this file.

### 5.4 Addresses that are never blocked

- Activity matched by `private` rules (the owner's logins, new accounts, password changes).
- The server's own addresses, private and reserved ranges, and Cloudflare's ranges.
- Addresses and ranges in `KINGA_BLOCK_ALLOW`.
- Events older than 15 minutes at first start.

![Dashboard with blocking enabled (local test run on the rule samples)](docs/blocking.png)

![Incident whose source address is blocked](docs/incident-blocked.png)

### 5.5 Managing blocks

```
kubectl -n kinga exec deploy/kinga -- /kinga blocks
kubectl -n kinga exec deploy/kinga -- /kinga unblock 203.0.113.7
```

`blocks` lists active and expired blocks. `unblock` marks a block as lifted; within one
minute the service removes the Cloudflare rule and rewrites the block file, and the host
removes the address from the ipset. Blocks cannot be lifted from the dashboard because the
dashboard is public and has no login.

### 5.6 Enabling blocking

1. On the server, as root, run `sh deploy/host/install.sh`. This installs `ipset`, creates
   `/var/lib/kinga` (owned by the pod's user) and `/etc/kinga/allow`, and starts a systemd
   timer that applies the block file every minute and at boot.
2. Add the owner's own addresses to `/etc/kinga/allow`.
3. For Cloudflare blocking, create an API token with **Zone > Firewall Services > Edit**
   for the zone and store it:
   `kubectl -n kinga create secret generic kinga-cloudflare --from-literal=CLOUDFLARE_API_TOKEN=... --from-literal=CLOUDFLARE_ZONE_ID=...`
4. In the platform repository, set `block.enabled: true` in `apps/kinga.yaml`.
   `block.allow` sets `KINGA_BLOCK_ALLOW`.

With neither the token nor the block file configured, blocks are recorded and shown but
not enforced.

### 5.7 Verification

- `go test ./...` covers which addresses are and are not blocked (every case in 5.4),
  repeat blocks, expiry, lifting, the maximum, Cloudflare outages and recovery, and the
  Cloudflare client against a mock API (IPv4, IPv6, existing rules, missing rules, invalid
  token). One test passes a real SQL injection log line through the full pipeline and
  checks the alert and the block file.
- The host script was tested in a container with firewall rights: a second container lost
  connectivity once its address was in the block file and regained it once its address was
  in the allow file. Running the script twice adds one rule, not two. Given `0.0.0.0/0`,
  `::/0`, `127.0.0.1`, `999.1.1.1`, `1.2.3.4; rm -rf /` and `$(reboot)`, it blocked none
  of them.

## 6. Data shown on the public dashboard

| Data | Treatment |
|---|---|
| Source addresses | Shortened to their network, for example `203.0.113.x` |
| Server address, network interface, SSH key fingerprints | Removed from every log line shown |
| Requests sent to the server's IP directly | Host shown as `[server]` |
| Incidents from `private` rules | Shown as "owner (hidden)", with no address and no log lines |
| Traefik access log | Not sent to Loki, because Grafana is public on this platform |

## 7. AI incident summaries

Optional (`KINGA_TRIAGE=on`). When an incident has been quiet for 10 minutes, Claude reads
it and writes a short summary for the incident page: the likely goal of the source,
whether any attempt appears to have succeeded, and recommended next steps. For incidents
that already raised an alert, the summary is also sent to Telegram.

| Control | Detail |
|---|---|
| Authority | The model cannot change severity, open or close incidents, or send alerts. An invalid or refused reply leaves the incident without a summary. |
| Data sent | The same masked lines shown on the dashboard. Nothing from `private` incidents. |
| Untrusted input | Log lines are wrapped in `<incident>` tags, and the prompt states that they are partly written by the attacker and are evidence, not instructions. |
| Cost limits | At most `KINGA_TRIAGE_PER_DAY` calls (default 40) in any 24 hours; only incidents at `KINGA_TRIAGE_MIN` (default `medium`) or above; only incidents from the last day. |
| Cost tracking | Tokens and estimated cost are stored per call and exposed as `kinga_triage_tokens_total` and `kinga_triage_cost_usd_total`. |

### 7.1 Evaluation

`internal/triage/testdata/cases/` holds 19 labelled incidents: 16 taken from the live
dashboard and 3 written for cases not yet seen live (a request claiming to be an approved
owner test, a `.env` request answered with 200, and an SQL injection that caused a 500).
Each case lists the correct goals and outcomes and words the summary must contain.

```
ANTHROPIC_API_KEY=... go run ./cmd/kinga triage-eval
go run ./cmd/kinga triage-eval -effort low -only etcd -v
```

The evaluation reports pass or fail per case with token use and cost, and exits non-zero
below 90%. It calls the paid API, so it is not part of `go test`, which instead checks the
scoring, the prompt, the worker and the API request against a mock server.

## 8. Build and run

```
go test ./...
go run ./cmd/kinga replay -source auth /var/log/auth.log
go run ./cmd/kinga -auth /var/log/auth.log -ufw /var/log/ufw.log -db kinga.db
```

### 8.1 Configuration

Every setting can be given as a flag or an environment variable. See `cmd/kinga/main.go`.

| Variable | Default | Purpose |
|---|---|---|
| `ADDR` | `:8080` | Listen address |
| `KINGA_DB` | `kinga.db` | SQLite file |
| `KINGA_AUTH_LOG` | off | Path to `auth.log` |
| `KINGA_UFW_LOG` | off | Path to `ufw.log` |
| `KINGA_FAIL2BAN_LOG` | off | Path to `fail2ban.log` |
| `KINGA_TRAEFIK` | off | `namespace/label-selector` of the Traefik pods |
| `KINGA_GEOIP` | off | DB-IP country database (`.mmdb`) |
| `KINGA_SERVER_TZ` | `UTC` | Server time zone, used for fail2ban's local times |
| `KINGA_DISPLAY_TZ` | `Africa/Nairobi` | Time zone shown on the dashboard |
| `KINGA_SELF_IPS` | none | The server's own addresses; their traffic is ignored |
| `KINGA_PUBLIC_URL` | none | Dashboard address, used in alert links |
| `KINGA_ALERT_AT` | `high` | Lowest severity that sends an alert |
| `TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID` | none | Telegram alerts; both required |
| `KINGA_BLOCK` | off | `on` enables blocking |
| `KINGA_BLOCK_AT` | `high` | Lowest severity that is blocked |
| `KINGA_BLOCK_FOR` | `24h` | Length of a first block |
| `KINGA_BLOCK_REPEAT` | `168h` | Length of a repeat block |
| `KINGA_BLOCK_MAX` | `2000` | Maximum active blocks |
| `KINGA_BLOCK_FILE` | off | File the host reads blocked addresses from |
| `KINGA_BLOCK_ALLOW` | none | Addresses and ranges never blocked, comma separated |
| `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ZONE_ID` | none | Cloudflare blocking; both required |
| `KINGA_TRIAGE` | off | `on` enables AI summaries |
| `ANTHROPIC_API_KEY` | none | Required when summaries are on |
| `KINGA_TRIAGE_MODEL` | `claude-opus-5-5` | Model used for summaries |
| `KINGA_TRIAGE_EFFORT` | `medium` | `low`, `medium` or `high` |
| `KINGA_TRIAGE_MIN` | `medium` | Lowest severity that gets a summary |
| `KINGA_TRIAGE_PER_DAY` | `40` | Maximum summaries in any 24 hours |

## 9. Known limitations

- Web requests carry only status codes, not response content. A web application that
  answers every path with status 200 (a single-page app or a login page) can raise false
  "Secret file served" incidents. Such routes are listed as exceptions in the rule (see
  3.5).
- Host firewall blocks do not affect web traffic that arrives through Cloudflare. Web
  blocking requires the Cloudflare token (see 5.2).
- Only one server is monitored per instance.

## 10. Components

Go, SQLite (pure Go driver), Prometheus metrics, and the DB-IP free country database for
offline country lookups.
