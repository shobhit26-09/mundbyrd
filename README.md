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

## Architecture

| module | role |
|---|---|
| `mundbyrd.py` | HTTP reverse proxy + dashboard/attention endpoints |
| `config.py` | every runtime knob, one file, env-var driven |
| `feats.py` | input normalization (double URL-decode, request parsing) |
| `shield_rules.py` | deterministic rule layer beside the model |
| `monitor.py` | raw events -> ranked "what needs attention" issues |
| `tests/` | unit/integration suite, evasion corpus, load benchmark |

The proxy speaks full HTTP: every method carries its body, hop-by-hop and spoofable identity headers are stripped in both directions, and upstream response headers (including `Set-Cookie`) are forwarded. Learning state (`model_adapted.pkl`, `adapt_state.json`, `events.jsonl`) is runtime-only and gitignored; tests run on isolated temp copies.

## Measured results

Model v7 (shipped), measured on the stated harness - full details and history on the [research page](https://shobhit26-09.github.io/mundbyrd/research.html):

- 92.99% recall on the mixed CSIC 2010 web-attack test set (7,356 attacks) at a 0.0% false-positive rate, up from 72.77% in v6 - a separate path-only channel now sees LFI/RFI scans that carry no query/body payload.
- 99.47% attack recall at the 0.6 operating point on a held-out set of 4,510 SQL-injection payloads; 0.1% false-positive rate on the same harness.
- 24 flagged values on a 1.89M-line NASA web-server log replay (parse_qsl per-value, threshold 0.5), down from 26 pre-v6.
- 396/396 evasion variants detected: 22 base attacks (SQLi, XSS, traversal, command injection, SSRF, JNDI, SSTI, XXE) x 16 transforms (encoding, case, comment chunking, versioned comments, null bytes, full-width unicode, overlong UTF-8, CRLF, nested JNDI, whitespace variants, backslash escapes) plus form/JSON body placement.
- 18/18 rejections of a slow poisoning drip against the learning loop.
- End-to-end through the proxy against a local echo upstream: p50 1.1 ms, p95 2.0 ms, ~190 req/s at 10 threads on a shared sandbox CPU; blocked-attack p50 1.3 ms.

These are benchmarks, not guarantees about your traffic. Run it in `monitor` against your own logs first.

### Operating point

The proxy flags a request when any decoded value scores >= `SHIELD_TH` (default 0.6) or the decoded path scores >= `SHIELD_PATH_TH` (default 0.9, higher because benign path evidence is thinner). Measured on the shipped model, before owner learning:

| values threshold | SQLi recall (4,510 payloads) | NASA benign FP rate (first 200k lines, 46k values) | CSIC web-app recall | CSIC FP rate |
|---|---|---|---|---|
| 0.5 | 99.60% | 0.05% | 94.33% | 0.09% |
| 0.6 (default) | 99.47% | 0.03% | 92.99% | 0.00% |
| 0.7 | 99.05% | 0.03% | 90.63% | 0.00% |

0.6 remains the operating point: near-zero false alarms with the strongest recall. The remaining ~7% of CSIC misses are payloads that look benign even decoded - they need semantic detection, and the owner-feedback loop is how a deployment closes that gap on its own traffic.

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
| `MODEL_PATH` | `./model.pkl` | Shipped base model |
| `MODEL_ADAPTED` | `./model_adapted.pkl` | Runtime learning state (overrides the base model when present) |
| `SHIELD_EVENTS` | `./events.jsonl` | Event log path |
| `SHIELD_ADAPT_STATE` | `./adapt_state.json` | Learning-loop bookkeeping |

## Tests

```bash
python tests/run_tests.py   # 15 checks: evasion gate, FP guard, learning loop, auth, rate limiting,
                            # full-method proxying, header forwarding, Set-Cookie passthrough, live boot
python tests/evasion_eval.py  # 396-case evasion corpus, per-transform rates
python tests/bench.py         # throughput/latency benchmark
```

GitHub Actions runs the full suite on every push (`.github/workflows/tests.yml`). Current: 15/15, evasion 396/396.

## Known limits

- Bodies larger than `SHIELD_MAX_BODY` are scored on the first 1 MB only.
- The model can still be wrong on inputs unlike its training data; the feedback loop exists for exactly that.
- One layer of defense, not a compliance program.

## License

MIT
