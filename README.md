# Mundbyrd

Your own attack model, in front of your app.

Mundbyrd is a self-hosted reverse proxy with a trained attack-detection model. It scores every request before your app sees it. In `monitor` mode it changes nothing and shows you exactly what would have been blocked, and what needs attention. Flip one environment variable to enforce.

Status: **research preview**. Self-hosted; no traffic leaves your infrastructure.

*Mundbyrd is Old English for protection and guardianship.*

## Quickstart

```bash
git clone https://github.com/shobhit26-09/mundbyrd.git
cd mundbyrd
pip install -r requirements.txt   # Python 3.10+, scikit-learn 1.7.2

export SHIELD_UPSTREAM=https://your-app.internal
export SHIELD_MODE=monitor        # observe only; 'enforce' to block
python mundbyrd.py                # listens on :8780
```

Open `http://localhost:8780/__shield/dashboard` and watch it score your traffic.

## What you get

- **Reverse proxy** that inspects path, query, body (form and JSON), and headers on every request.
- **Our own model** (gradient-boosted, trained on real attack and benign traffic), ~0.5 ms median added latency. Not a hosted API, not a regex list.
- **A rule layer beside the model**: path traversal, command injection, SSRF/internal targets, JNDI/expression injection, template injection, XXE, known scanner agents, per-IP rate limiting.
- **What needs attention**: raw events grouped into a short issue list (campaigns, sweeps, probes) with evidence, at `/__attention`; multiple hostile behaviors from one client merge into a single card.
- **Continual learning that survives restarts**: correct it once via `POST /__shield/feedback` and the model adjusts, weighted 5x toward your call, persisted to disk and reloaded on boot. Automatic self-learning is deliberately conservative (deep-benign score only, clean IP history, 50/day cap).
- **Alerting**: POST JSON to any webhook (Slack/Discord/generic) on blocked attacks and possible data leaks, throttled per kind.

## Endpoints

| Path | Returns |
|---|---|
| `/__shield/dashboard` | Live request feed: score, decision, reason |
| `/__shield/api` | Same data as JSON |
| `/__attention` | Issue list ("what needs attention") |
| `/__attention/api` | Issue list as JSON |
| `/__shield/learn` | Continual-learning counters |
| `POST /__shield/feedback` | Your verdict on a decision; teaches the model |

## Measured results

- 99.5% attack recall on a held-out set of 4,510 SQL-injection payloads (99.65% before learning, 99.49% after), scored per payload.
- 0 false positives on 200,000 held-out real NASA web-server request lines after owner corrections on the flagged lines (3,713 flagged before).
- 18/18 rejections of a slow poisoning drip against the learning loop.
- ~0.5 ms median added latency; clean to ~200 rps on a 2-CPU sandbox.

These are benchmarks, not guarantees about your traffic. Run it in `monitor` against your own logs first.

### Operating point

The proxy flags a request when any decoded value scores >= `SHIELD_TH` (default 0.6). Measured on the shipped model, before owner learning:

| threshold | SQLi recall (4,510 payloads) | NASA benign FP rate (200k lines) | CSIC web-app recall | CSIC FP rate |
|---|---|---|---|---|
| 0.5 | 99.65% | 1.81% | 62.1% | 5.48% |
| 0.6 (default) | 99.47% | 0.16% | 55.1% | 0.19% |
| 0.7 | 99.09% | 0.04% | 52.4% | 0.06% |

0.6 is the knee: it cuts the NASA false-positive rate ~12x for 0.2 points of recall. CSIC-style web-app traffic is harder than the injection benchmark for any single-model approach; the owner-feedback loop is how a deployment closes that gap on its own traffic.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SHIELD_UPSTREAM` | required | Where good traffic goes |
| `SHIELD_MODE` | `block` | `monitor` observes only; `block` returns 403 |
| `SHIELD_DASH_TOKEN` | unset | When set, all `/__shield` and `/__attention` endpoints require `?token=` or `Authorization: Bearer` |
| `SHIELD_ALERT_WEBHOOK` | unset | URL that receives alert JSON |
| `SHIELD_ALERT_MIN_INTERVAL` | `300` | Seconds between alerts of the same kind |
| `SHIELD_TH` | `0.6` | Score at which a request is flagged; see Operating point |
| `SHIELD_MAX_BODY` | `1048576` | Max request body bytes read for scoring |
| `SHIELD_TLS_CERT` / `SHIELD_TLS_KEY` | unset | Serve HTTPS directly (or terminate TLS at your edge) |
| `PORT` / `HOST` | `8780` / `127.0.0.1` | Listen address |

## Tests

```bash
python tests/run_tests.py
```

10 checks: a 242-case evasion corpus (encoding, case, SQL comment chunking, null bytes, full-width unicode, whitespace variants, backslash escapes), benign false-positive guard, learning-loop correction, persistence, auth, rate limiting, live boot. Current: 10/10.

## Known limits

- Bodies larger than `SHIELD_MAX_BODY` are scored on the first 1 MB only.
- The model can still be wrong on inputs unlike its training data; the feedback loop exists for exactly that.
- One layer of defense, not a compliance program.

## License

MIT
