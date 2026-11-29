"""VOUCH: Know-Your-Agent scoring for banking sessions (Python stdlib only).

    from vouch import Vouch
    v = Vouch.load()                      # model.json + data/profiles.json
    v.score_session(events)               # -> dict (see score_session)

Pipeline:  events -> behaviour features -> agent class (human/bot/llm_agent)
           -> mandate + history checks -> P(malicious) -> Trust Score
           -> cost-optimal action under the bank's cost matrix -> reason codes
"""
import hashlib, hmac, json, math, os, statistics, time

HERE = os.path.dirname(os.path.abspath(__file__))
ISSUER_KEY = b"vouch-demo-issuer-key"
CLASSES = ["human", "bot", "llm_agent"]
ACTIONS = ["allow", "step_up", "hold", "block"]
COST_LEGIT = [0, 20, 150, 500]            # Rs per session, legitimate actor
COST_FRAUD = [1.0, 0.30, 0.10, 0.0]       # share of amount lost, fraudulent actor


# ---------------------------------------------------------------- features
def _cv(xs):
    if len(xs) < 2:
        return 0.0
    m = statistics.fmean(xs)
    return statistics.pstdev(xs) / m if m > 0 else 0.0


def _med(xs, default=0.0):
    return statistics.median(xs) if xs else default


def behaviour_features(events):
    """Features that describe HOW the session was driven (no money fields)."""
    ts = [e["ts"] for e in events]
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    dev = events[0].get("device", {}) if events else {}
    keys = [e for e in events if e["type"] == "keystroke"]
    chars = [e for e in keys if not e.get("paste")]
    pastes = [e for e in keys if e.get("paste")]
    clicks = [e for e in events if e["type"] == "click"]
    apis = [e for e in events if e["type"] == "api_call"]
    pages = [e for e in events if e["type"] == "page_view"]
    flights, prev = [], None
    for e in events:
        if e["type"] == "keystroke" and not e.get("paste"):
            if prev is not None and prev.get("field") == e.get("field"):
                flights.append(e["ts"] - prev["ts"])
            prev = e
        elif e["type"] != "keystroke":
            prev = None
    dwells = [e.get("dwell_ms", 0) for e in chars]
    # time spent on each page before the first action on it
    page_dwell = []
    for i, e in enumerate(events[:-1]):
        if e["type"] in ("page_view", "api_call"):
            page_dwell.append(events[i + 1]["ts"] - e["ts"])
    n = max(1, len(events))
    dur = (ts[-1] - ts[0]) / 1000 if len(ts) > 1 else 0
    return {
        "log_events": math.log1p(len(events)),
        "log_duration_s": math.log1p(dur),
        "gap_cv": _cv(gaps),
        "log_median_gap": math.log1p(_med(gaps)),
        "keystroke_frac": len(keys) / n,
        "dwell_mean": statistics.fmean(dwells) / 100 if dwells else 0.0,
        "dwell_cv": _cv(dwells),
        "flight_cv": _cv(flights),
        "log_flight_median": math.log1p(_med(flights)),
        "paste_frac": len(pastes) / max(1, len(pastes) + len({e.get("field") for e in chars})),
        "backspace_rate": sum(e.get("key") == "backspace" for e in chars) / max(1, len(chars)),
        "click_frac": len(clicks) / n,
        "teleport_frac": sum(e.get("path_points", 0) <= 1 for e in clicks) / len(clicks) if clicks else 0.0,
        "path_curvature": statistics.fmean(e.get("path_ratio", 1) - 1 for e in clicks) if clicks else 0.0,
        "log_path_points": math.log1p(statistics.fmean(e.get("path_points", 0) for e in clicks)) if clicks else 0.0,
        "api_frac": len(apis) / n,
        "no_ui": 1.0 if not pages else 0.0,
        "log_page_dwell": math.log1p(_med(page_dwell)),
        "page_dwell_cv": _cv(page_dwell),
        "webdriver": float(bool(dev.get("webdriver"))),
        "headless": float(bool(dev.get("headless"))),
        "datacenter_ip": float(dev.get("ip_type") == "datacenter"),
        "agent_header": float(bool(dev.get("agent_header"))),
        "linux": float(dev.get("platform") == "linux"),
        "failed_logins": float(sum(e.get("status") == 401 for e in events)),
    }


def verify_mandate(m, txns):
    """Check a signed mandate token against the session's transactions."""
    out = {"present": 0.0, "sig_invalid": 0.0, "expired": 0.0, "over_amount": 0.0,
           "merchant_out": 0.0, "payee_out": 0.0, "over_frequency": 0.0}
    if not m:
        return out
    out["present"] = 1.0
    p = m.get("payload", {})
    good = hmac.new(ISSUER_KEY, json.dumps(p, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    out["sig_invalid"] = float(not hmac.compare_digest(good, m.get("sig", "")))
    out["expired"] = float(p.get("expiry_day", 0) < 0)
    for t in txns:
        out["over_amount"] = max(out["over_amount"], float(t["amount"] > p.get("max_amount", 0)))
        out["merchant_out"] = max(out["merchant_out"], float(t.get("merchant_category") not in p.get("merchants", [])))
        out["payee_out"] = max(out["payee_out"], float(t.get("payee") not in p.get("payees", [])))
    out["over_frequency"] = float(len(txns) > p.get("max_txn_per_session", 1))
    return out


def risk_features(events, profiles, beh, probs):
    txns = [e for e in events if e["type"] == "transaction"]
    pid = events[0].get("principal_id") if events else None
    prof = profiles.get(pid, {})
    med = prof.get("median_amount", 2500)
    known = set(prof.get("known_payees", []))
    dev = events[0].get("device", {}) if events else {}
    mand = verify_mandate(next((t.get("mandate") for t in txns if t.get("mandate")), None), txns)
    amts = [t["amount"] for t in txns] or [0]
    f = {
        "p_bot": probs["bot"], "p_llm": probs["llm_agent"],
        "mandate_present": mand["present"],
        "agent_without_mandate": (1 - probs["human"]) * (1 - mand["present"]),
        "mandate_sig_invalid": mand["sig_invalid"], "mandate_expired": mand["expired"],
        "mandate_over_amount": mand["over_amount"], "mandate_merchant_out": mand["merchant_out"],
        "mandate_payee_out": mand["payee_out"], "mandate_over_frequency": mand["over_frequency"],
        "log_n_txns": math.log1p(len(txns)),
        "new_payee_frac": sum(t.get("new_payee") for t in txns) / max(1, len(txns)),
        "unknown_payee_frac": sum(t.get("payee") not in known for t in txns) / max(1, len(txns)),
        "log_amount_vs_usual": math.log(max(1, max(amts)) / max(1, med)),
        "n_payees_added": float(sum(e["type"] == "form_submit" and e.get("form") == "add_payee" for e in events)
                                + sum(e["type"] == "api_call" and e.get("endpoint") == "add_payee" for e in events)),
        "failed_logins": beh["failed_logins"],
        "tz_mismatch": float(bool(prof) and dev.get("tz") != prof.get("usual_tz")),
        "platform_mismatch": float(bool(prof) and dev.get("platform") != prof.get("usual_platform")),
        "datacenter_ip": beh["datacenter_ip"], "agent_header": beh["agent_header"],
    }
    return f, sum(amts)


# ---------------------------------------------------------------- tiny logistic models
def _softmax(zs):
    m = max(zs)
    ex = [math.exp(z - m) for z in zs]
    s = sum(ex)
    return [e / s for e in ex]


def fit_logreg(X, y, n_classes, l2=1e-3, epochs=400, lr=0.5):
    """Full-batch gradient descent on standardised features. y: int labels."""
    d = len(X[0])
    mu = [statistics.fmean(r[j] for r in X) for j in range(d)]
    sd = [statistics.pstdev([r[j] for r in X]) or 1.0 for j in range(d)]
    Z = [[(r[j] - mu[j]) / sd[j] for j in range(d)] for r in X]
    K = n_classes if n_classes > 2 else 1
    W = [[0.0] * (d + 1) for _ in range(K)]
    n = len(Z)
    for _ in range(epochs):
        G = [[0.0] * (d + 1) for _ in range(K)]
        for z, t in zip(Z, y):
            if K == 1:
                s = W[0][d] + sum(w * v for w, v in zip(W[0], z))
                err = [1 / (1 + math.exp(-max(-30, min(30, s)))) - t]
            else:
                p = _softmax([W[k][d] + sum(w * v for w, v in zip(W[k], z)) for k in range(K)])
                err = [p[k] - (t == k) for k in range(K)]
            for k in range(K):
                e = err[k]
                if e:
                    g = G[k]
                    for j in range(d):
                        g[j] += e * z[j]
                    g[d] += e
        for k in range(K):
            for j in range(d + 1):
                W[k][j] -= lr * (G[k][j] / n + (l2 * W[k][j] if j < d else 0))
    return {"mu": mu, "sd": sd, "W": W}


def _z(m, x):
    return [(v - a) / b for v, a, b in zip(x, m["mu"], m["sd"])]


# ---------------------------------------------------------------- reason codes
REASONS = {
    # behaviour
    "teleport_frac": ("Mouse jumps straight onto buttons with no movement in between", "Mouse movement looks hand-driven"),
    "path_curvature": ("Mouse paths curve like a hand-held mouse", "Mouse paths are perfectly straight"),
    "dwell_cv": ("Key-press lengths vary like a person typing", "Every key press is the same length"),
    "flight_cv": ("Typing rhythm is uneven, like a person", "Typing rhythm is machine-regular"),
    "log_flight_median": ("Gaps between key presses are human-sized", "Keys are entered faster than a person can type"),
    "backspace_rate": ("Typos were corrected with backspace", "No typing corrections at all"),
    "log_page_dwell": ("Long pause before every action (model thinking time)", "Acts within milliseconds of each page loading"),
    "page_dwell_cv": ("Reading time varies from page to page", "Reading time is identical on every page"),
    "no_ui": ("Talks to the API directly, with no web pages loaded", "Uses the normal web pages"),
    "api_frac": ("Mostly raw API calls", "Few raw API calls"),
    "paste_frac": ("Fields are filled in one shot (pasted/injected)", "Fields are typed character by character"),
    "webdriver": ("Browser reports automation control (webdriver)", "No automation flag in the browser"),
    "headless": ("Headless browser (no visible window)", "Normal visible browser"),
    "agent_header": ("Agent declared itself in its client header", "No agent self-declaration"),
    "datacenter_ip": ("Connection comes from a data-centre IP", "Residential / mobile connection"),
    "linux": ("Linux server platform", "Consumer device platform"),
    "failed_logins": ("Several failed logins before success", "Clean login"),
    # risk
    "p_bot": ("Session behaves like a script", "Session does not behave like a script"),
    "p_llm": ("Session behaves like an AI agent", "Session does not behave like an AI agent"),
    "mandate_present": ("A signed mandate from the account holder is attached", "No mandate attached"),
    "agent_without_mandate": ("Automated session with no mandate from the account holder", "Looks human-driven or carries a mandate"),
    "mandate_sig_invalid": ("Mandate signature does not verify (forged or tampered)", "Mandate signature verifies"),
    "mandate_expired": ("Mandate has expired", "Mandate is in date"),
    "mandate_over_amount": ("Amount exceeds the mandate's limit", "Amount is within the mandate's limit"),
    "mandate_merchant_out": ("Merchant category is outside the mandate", "Merchant category is allowed by the mandate"),
    "mandate_payee_out": ("Payee is not on the mandate's allowed list", "Payee is on the mandate's allowed list"),
    "mandate_over_frequency": ("More payments than the mandate allows per session", "Payment count within the mandate"),
    "log_n_txns": ("Unusually many payments in one session", "Normal number of payments"),
    "new_payee_frac": ("Paying a payee added just now", "Paying an existing payee"),
    "unknown_payee_frac": ("Payee never used by this account holder before", "Payee is in the account holder's history"),
    "log_amount_vs_usual": ("Amount is far above this customer's usual payment", "Amount is in line with this customer's history"),
    "n_payees_added": ("Several new payees added in one session", "No burst of new payees"),
    "tz_mismatch": ("Device time zone differs from the customer's usual one", "Device time zone matches the customer's history"),
    "platform_mismatch": ("Device type differs from the customer's usual one", "Usual device type"),
}


def reasons_from(model, names, x, k_cls=None, top=3, sign=+1):
    """Rank features by contribution to the chosen output. sign=+1: pushing up."""
    z = _z(model, x)
    W = model["W"][k_cls if k_cls is not None else 0]
    contrib = sorted(((sign * W[j] * z[j], names[j], z[j]) for j in range(len(names))), reverse=True)
    out = []
    for c, name, zz in contrib[:top]:
        if c <= 0.05:
            break
        hi, lo = REASONS.get(name, (name + " high", name + " low"))
        out.append({"code": name.upper(), "text": hi if zz > 0 else lo, "weight": round(c, 2)})
    return out


# ---------------------------------------------------------------- the scorer
def choose_action(p_mal, amount):
    exp = [(1 - p_mal) * COST_LEGIT[a] + p_mal * COST_FRAUD[a] * amount for a in range(4)]
    a = min(range(4), key=lambda i: exp[i])
    return ACTIONS[a], exp


class Vouch:
    def __init__(self, model, profiles):
        self.m, self.profiles = model, profiles

    @classmethod
    def load(cls, model_path=None, profiles_path=None):
        with open(model_path or os.path.join(HERE, "model.json")) as f:
            m = json.load(f)
        with open(profiles_path or os.path.join(HERE, "data", "profiles.json")) as f:
            p = json.load(f)
        return cls(m, p)

    def class_probs(self, beh):
        d = self.m["detector"]
        x = [beh[n] for n in self.m["beh_names"]]
        z = _z(d, x)
        p = _softmax([w[-1] + sum(a * b for a, b in zip(w, z)) for w in d["W"]])
        return dict(zip(CLASSES, p)), x

    def p_malicious(self, rf):
        r = self.m["risk"]
        x = [rf[n] for n in self.m["risk_names"]]
        z = _z(r, x)
        s = r["W"][0][-1] + sum(a * b for a, b in zip(r["W"][0], z))
        return 1 / (1 + math.exp(-max(-30, min(30, s)))), x

    def score_session(self, events):
        """events: time-ordered list of event dicts for ONE session.
        Returns agent_class, class_probs, trust_score (0-100, higher = safer),
        action, reasons (ranked, plain language), expected_cost, latency_ms."""
        t0 = time.perf_counter()
        beh = behaviour_features(events)
        probs, xb = self.class_probs(beh)
        cls = max(probs, key=probs.get)
        rf, amount = risk_features(events, self.profiles, beh, probs)
        p, xr = self.p_malicious(rf)
        action, exp = choose_action(p, amount)
        trust = round(100 * (1 - p))
        risky = action != "allow"
        reasons = reasons_from(self.m["risk"], self.m["risk_names"], xr, sign=+1 if risky else -1)
        why_cls = reasons_from(self.m["detector"], self.m["beh_names"], xb, k_cls=CLASSES.index(cls), top=2)
        if not reasons:
            reasons = [{"code": "LOW_RISK_OVERALL" if not risky else "HIGH_RISK_OVERALL",
                        "text": "No single strong signal; combined risk is %s" % ("low" if not risky else "high"), "weight": 0}]
        return {
            "session_id": events[0].get("session_id") if events else None,
            "agent_class": cls,
            "class_probs": {k: round(v, 3) for k, v in probs.items()},
            "p_malicious": round(p, 4),
            "trust_score": trust,
            "action": action,
            "reasons": reasons,
            "class_reasons": why_cls,
            "amount_at_risk": amount,
            "expected_cost": {a: round(c, 1) for a, c in zip(ACTIONS, exp)},
            "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
        }
