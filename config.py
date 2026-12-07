"""Central configuration: every knob is an environment variable with a safe default.
Modules import from here instead of reading os.environ themselves, so the
whole runtime surface is documented in one place."""
import os
D = os.path.dirname(os.path.abspath(__file__))

# model
MODEL_PATH = os.environ.get("MODEL_PATH", D + "/model.pkl")                # shipped base model
ADAPTED_MODEL = os.environ.get("MODEL_ADAPTED", D + "/model_adapted.pkl")  # runtime learning state (gitignored)
ADAPT_STATE = os.environ.get("SHIELD_ADAPT_STATE", D + "/adapt_state.json")
EVENTS_PATH = os.environ.get("SHIELD_EVENTS", os.path.join(D, "events.jsonl"))

# proxy
UPSTREAM = os.environ.get("SHIELD_UPSTREAM", "http://127.0.0.1:8781")
MODE = os.environ.get("SHIELD_MODE", "block")          # block | monitor
MAX_BODY = int(os.environ.get("SHIELD_MAX_BODY", "1048576"))  # bodies past 1 MB are truncated for scoring
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8780"))
UPSTREAM_SECRET = os.environ.get("SHIELD_UPSTREAM_SECRET", "")  # sent as X-Shield-Origin so the upstream can accept proxy-only traffic
TLS_CERT = os.environ.get("SHIELD_TLS_CERT", "")
TLS_KEY = os.environ.get("SHIELD_TLS_KEY", "")

# detection threshold: 0.6 is the knee of the measured recall/FPR tradeoff (see README "Operating point")
TH = float(os.environ.get("SHIELD_TH", "0.6"))
PATH_TH = float(os.environ.get("SHIELD_PATH_TH", "0.9"))  # higher bar for the path-only channel: benign paths have thinner evidence

# dashboard + alerting
DASH_TOKEN = os.environ.get("SHIELD_DASH_TOKEN", "")   # when set, /__shield and /__attention require ?token= or Bearer
ALERT_WEBHOOK = os.environ.get("SHIELD_ALERT_WEBHOOK", "")  # POST JSON on blocked attacks and leaks (throttled)
ALERT_MIN = float(os.environ.get("SHIELD_ALERT_MIN_INTERVAL", "300"))
