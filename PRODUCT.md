# Security Signals product contract

## Owner and outcome

**Owner** `bookchaowalit`, the platform operator who triages signals and decides how to respond.

Security Signals gives the operator one place to notice unusual traffic, identity failures, and
gaps in monitoring. The jobs Worker dispatches a GitHub Actions batch every 15 minutes. Each batch
reads new telemetry, evaluates rules and delivers changes to the operator's Telegram chat and the
security audit API. Response actions such as changing WAF rules stay with the operator.

## Coverage

| Input | Signals | Recorded rollout |
| --- | --- | --- |
| Cloudflare firewall, gateway HTTP and Access data | WAF surges or newly blocked hosts, repeated gateway authentication or rate-limit failures, successful Access logins from an unfamiliar country or device | `fw`, `http` and `access` are listed as enabled |
| Cloudflare HTTP data for proxied site hosts | Unusually high HTML page traffic per address | `site` is listed as enabled since 2026-11-29. Coverage follows `SIGNALS_SITE_HOSTS` or its four defaults |
| Railway gateway and identity logs | Per-system authentication spikes and identity token issuance failures | Collectors are implemented. Project credentials for `gw` and `idp` are pending in the rollout record |
| Collector runs and recent history | Provider errors, unexpected silence and collection capacity limits | Evaluated for configured sources. An unconfigured source is reported as `off` |
| Origin assertion telemetry | Direct-to-origin activity (`SIG-05`) | Rule implemented. A production collector is pending |

The first run establishes a baseline and can report a collector issue. Subsequent runs generate one
new notification for the set of opened and resolved signals, plus retries of pending notifications.
A failed pull keeps that source's open signals and raises a collector signal while other sources
continue. Partial buckets can open signals and cannot resolve them. Catch-up covers at most 24 hours.
Site coverage is limited to proxied hosts and Cloudflare's returned rows. Capacity alerts mark
incomplete counts. DNS-only sites remain outside collection.

## Integration and data boundaries

| Boundary | Contract |
| --- | --- |
| Cloudflare and Railway | Read-only Cloudflare analytics and Access audit permissions. Railway gateway and identity logs use separate project tokens when configured. The code supports an account-token fallback, subject to the owner decision in SPEC-001 |
| GitHub Actions and R2 | The public workflow emits aggregate counts, source and rule status, and exit information. The job uses bucket-scoped R2 credentials. Private `bronze/` keeps aggregated telemetry for 90 days according to the recorded lifecycle. R2 `state/state.json` holds cursors, baselines and retry queues, and advances after bronze uploads succeed |
| Address handling | The owner selected hashes-only storage. `SIGNALS_KEEP_RAW_IP` stays unset. A first delivery may include an available raw IP for eligible SIG-02/SIG-04 notices, with access governed by the Telegram chat. Stored retry messages omit raw addresses |
| Audit and uptime | The `security-signals` identity service client uses `client_credentials` with a private-key assertion, audience `security-api` and scope `audit:write`. It sends `signal.opened` and `signal.resolved` audit events through the gateway with stable idempotency keys. An authenticated heartbeat reports failures and sends successful status hourly |

External deliveries and R2 writes are separate operations. Telegram can receive a duplicate if the
workflow sends successfully and then loses the state write. Retry queues are bounded and report
dropped entries when capacity is exceeded.

Sentry waiver: The scheduled standard-library collector uses counts-only Actions summaries and the uptime Worker heartbeat for operational failures.

## Verification and open acceptance

Run `python -m unittest discover -s tests -t . -v` with synthetic inputs. Coverage includes rule
windows, self-traffic filtering, failed and partial pulls, counts-only public output, audit replay
keys and delivery retries. The workflow and README record the rollout. SPEC-001 AC11 remains open
for controlled live acceptance, AC12 requires seven days of healthy heartbeats with at most one
false alert per day, and AC13 includes separate live site-signal acceptance.

[Approved SPEC-001](docs/specs/001-security-signals.md) · [Rollout and configuration](README.md) · [Workflow](.github/workflows/signals.yml) · [Collector tests](tests/test_run.py) · [Rule tests](tests/test_rules.py) · [Audit tests](tests/test_audit.py) · [Public summary tests](tests/test_report.py)
