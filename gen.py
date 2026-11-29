"""VOUCH session generator: synthetic, labelled banking sessions.

Writes data/sessions.jsonl (events + labels) and data/profiles.json (the
bank's view of each principal's history). Fully seeded, so anyone can
regenerate the exact dataset:  python gen.py

Splits
  train / val / test      : seen configurations
  unseen                  : held-out test set with configurations NEVER in
                            train or val -- the "mimic" LLM agent framework
                            (hard mode: human-like typing and mouse) and the
                            "salami" attack typology (many small in-limit
                            payments to fresh mule payees).
"""
import hashlib, hmac, json, math, os, random

SEED = 2026
ISSUER_KEY = b"vouch-demo-issuer-key"   # stands in for the mandate issuer's signing key
N = {"train": 1200, "val": 300, "test": 400, "unseen": 300}
MCC = ["5411 grocery", "5812 restaurants", "4900 utilities", "5732 electronics",
       "4111 transport", "5999 misc retail", "6012 financial"]
TZS = ["Asia/Kolkata"] * 9 + ["Asia/Dubai"]


def sign(payload):
    body = json.dumps(payload, sort_keys=True).encode()
    return hmac.new(ISSUER_KEY, body, hashlib.sha256).hexdigest()


class Gen:
    def __init__(self, rng):
        self.r = rng
        self.profiles = {}

    # ---------- helpers ----------
    def lognorm(self, median, sigma):
        return median * math.exp(self.r.gauss(0, sigma))

    def principal(self):
        pid = "P%05d" % len(self.profiles)
        prof = {
            "median_amount": round(self.lognorm(2500, 0.8)),
            "known_payees": ["PY%04d" % self.r.randrange(9000) for _ in range(self.r.randint(2, 8))],
            "usual_tz": self.r.choice(TZS),
            "usual_platform": self.r.choice(["android", "android", "windows", "ios", "mac"]),
        }
        self.profiles[pid] = prof
        return pid, prof

    def mandate(self, pid, prof, *, valid=True, expired=False, cap=None, mccs=None, payees=None, per_session=3):
        payload = {
            "principal": pid,
            "agent_id": "AG-%04d" % self.r.randrange(10000),
            "max_amount": cap or round(prof["median_amount"] * self.r.uniform(1.5, 4)),
            "merchants": mccs or self.r.sample(MCC, 2),
            "payees": payees if payees is not None else self.r.sample(prof["known_payees"], min(2, len(prof["known_payees"]))),
            "max_txn_per_session": per_session,
            "expiry_day": 30 if not expired else -3,   # days relative to "today"
        }
        sig = sign(payload)
        if not valid:
            sig = hashlib.sha256(sig.encode()).hexdigest()  # forged / tampered
        return {"payload": payload, "sig": sig}

    # ---------- event builders ----------
    def device(self, kind, prof):
        r = self.r
        if kind == "human":
            return {"platform": prof["usual_platform"] if r.random() < 0.9 else r.choice(["windows", "android"]),
                    "tz": prof["usual_tz"] if r.random() < 0.95 else "UTC",
                    "webdriver": False, "headless": False, "ip_type": "residential" if r.random() < 0.97 else "datacenter",
                    "agent_header": None, "screen": r.choice(["1920x1080", "1366x768", "412x915", "390x844"])}
        if kind == "bot":
            return {"platform": "linux", "tz": r.choice(["UTC", "Asia/Kolkata"]),
                    "webdriver": r.random() < 0.6, "headless": r.random() < 0.7,
                    "ip_type": "datacenter" if r.random() < 0.8 else "residential",
                    "agent_header": None, "screen": r.choice(["800x600", "1920x1080"])}
        if kind == "mimic":   # unseen framework: stealth patches + residential proxy
            return {"platform": r.choice(["windows", "mac"]), "tz": prof["usual_tz"] if r.random() < 0.6 else "UTC",
                    "webdriver": False, "headless": False, "ip_type": "residential" if r.random() < 0.85 else "datacenter",
                    "agent_header": None, "screen": "1920x1080"}
        # llm agent
        return {"platform": r.choice(["linux", "linux", "mac"]), "tz": r.choice(["UTC", "UTC", "Asia/Kolkata"]),
                "webdriver": r.random() < 0.35, "headless": r.random() < 0.45,
                "ip_type": "datacenter" if r.random() < 0.7 else "residential",
                "agent_header": None, "screen": r.choice(["1280x720", "1920x1080"])}

    def session(self, sid, kind, style, prof, pid, plan):
        """style: timing model. plan: list of transactions to perform."""
        r, ev, t = self.r, [], 0
        dev = self.device("mimic" if style == "mimic" else kind, prof)
        if plan.get("agent_header"):
            dev["agent_header"] = plan["agent_header"]

        def emit(etype, **kw):
            e = {"session_id": sid, "ts": int(t), "type": etype, "device": dev}
            e.update(kw)
            ev.append(e)

        def pause():  # time spent reading a page / deciding
            nonlocal t
            if style == "human":
                t += self.lognorm(2400 if not plan.get("fast") else 900, 0.6)
            elif style == "selenium":
                t += r.gauss(320, 25)
            elif style == "http":
                t += r.gauss(110, 12)
            elif style in ("llm_browser", "llm_tool"):
                t += self.lognorm(2300, 0.45)       # LLM inference before each action
            elif style == "mimic":
                t += self.lognorm(2600, 0.5)

        def type_field(field, n):
            nonlocal t
            if style == "human":
                if plan.get("fast") or (field == "password" and r.random() < 0.35):
                    t += r.uniform(150, 600); emit("keystroke", field=field, paste=True, chars=n); return
                for i in range(n):
                    if r.random() < 0.04:  # typo + backspace
                        emit("keystroke", field=field, key="char", dwell_ms=round(r.gauss(95, 25)))
                        t += self.lognorm(220, 0.5)
                        emit("keystroke", field=field, key="backspace", dwell_ms=round(r.gauss(90, 25)))
                        t += self.lognorm(260, 0.5)
                    emit("keystroke", field=field, key="char", dwell_ms=max(35, round(r.gauss(95, 28))))
                    t += self.lognorm(185, 0.55) + (self.lognorm(600, 0.6) if r.random() < 0.05 else 0)
            elif style == "selenium":
                for i in range(n):
                    emit("keystroke", field=field, key="char", dwell_ms=r.choice([0, 1, 10]))
                    t += r.gauss(50, 2)
            elif style == "llm_browser":
                if r.random() < 0.5:
                    t += r.uniform(5, 40); emit("keystroke", field=field, paste=True, chars=n); return
                for i in range(n):
                    emit("keystroke", field=field, key="char", dwell_ms=r.randint(1, 6))
                    t += r.uniform(8, 25)
            elif style == "mimic":   # human-like cadence, no real typos
                for i in range(n):
                    emit("keystroke", field=field, key="char", dwell_ms=max(35, round(r.gauss(92, 22))))
                    t += self.lognorm(170, 0.4)

        def click(target):
            nonlocal t
            if style == "human":
                emit("click", target=target, path_points=r.randint(8, 45), path_ratio=round(r.uniform(1.08, 1.9), 3))
            elif style == "selenium":
                emit("click", target=target, path_points=0, path_ratio=1.0)
            elif style == "llm_browser":
                pts = r.choice([0, 0, 2, 3, 4])
                emit("click", target=target, path_points=pts, path_ratio=1.0 if pts == 0 else round(r.uniform(1.0, 1.02), 3))
            elif style == "mimic":
                emit("click", target=target, path_points=r.randint(10, 30), path_ratio=round(r.uniform(1.05, 1.35), 3))
            t += r.uniform(40, 160) if style in ("human", "mimic") else r.uniform(5, 30)

        api_only = style in ("http", "llm_tool")

        def step(page, fields=(), submit=None):
            nonlocal t
            if api_only:
                pause(); emit("api_call", endpoint=page, status=200); return
            emit("page_view", page=page); pause()
            for f, n in fields:
                click(f); type_field(f, n)
            if submit:
                click(submit); emit("form_submit", form=submit)
                t += r.uniform(200, 700)

        # ---- login ----
        for _ in range(plan.get("failed_logins", 0)):
            if api_only:
                t += r.gauss(110, 12); emit("api_call", endpoint="login", status=401)
            else:
                step("login", [("username", 10), ("password", 10)], "login"); ev[-1]["status"] = 401
        step("login", [("username", r.randint(8, 14)), ("password", r.randint(8, 14))], "login")
        if not plan.get("skip_balance"):
            step("balance")
        for p in plan.get("add_payees", []):
            step("add_payee", [("payee_name", r.randint(6, 16)), ("account_no", 12), ("ifsc", 11)], "add_payee")
            ev[-1]["payee"] = p
        for tx in plan["txns"]:
            step("transfer", [("amount", len(str(tx["amount"])))] + ([("remarks", r.randint(4, 15))] if r.random() < 0.4 else []))
            t += r.uniform(100, 400)
            emit("transaction", amount=tx["amount"], payee=tx["payee"], new_payee=tx["new_payee"],
                 merchant_category=tx["mcc"], mandate=plan.get("mandate"))
        return ev

    # ---------- session archetypes ----------
    def make(self, sid, config):
        r = self.r
        pid, prof = self.principal()
        med = prof["median_amount"]

        def amt(mult=1.0, sigma=0.6):
            return max(50, int(round(self.lognorm(med * mult, sigma), -1)))

        def known_tx(m=1.0):
            return {"amount": amt(m), "payee": r.choice(prof["known_payees"]), "new_payee": False, "mcc": r.choice(MCC)}

        def new_tx(m=1.0):
            return {"amount": amt(m), "payee": "PY%04d" % r.randrange(9000, 9999), "new_payee": True, "mcc": r.choice(MCC)}

        cls, mal, typ = None, 0, config
        if config == "human":
            cls, style = "human", "human"
            plan = {"txns": [known_tx() if r.random() < 0.8 else new_tx(1.3)], "fast": r.random() < 0.15}
            if plan["txns"][0]["new_payee"]:
                plan["add_payees"] = [plan["txns"][0]["payee"]]
            if r.random() < 0.08:
                plan["failed_logins"] = 1
        elif config == "bot_billpay":          # legitimate aggregator script with mandate
            cls, style = "bot", "http"
            m = self.mandate(pid, prof, per_session=2)
            tx = known_tx(0.6); tx["payee"] = m["payload"]["payees"][0]; tx["mcc"] = m["payload"]["merchants"][0]
            tx["amount"] = min(tx["amount"], m["payload"]["max_amount"])
            plan = {"txns": [tx], "mandate": m, "agent_header": "billpay-aggregator/2.1", "skip_balance": True}
        elif config == "bot_stuffing":         # credential stuffing then drain
            cls, style, mal = "bot", r.choice(["http", "selenium"]), 1
            plan = {"txns": [new_tx(3)], "failed_logins": r.randint(2, 6)}
            plan["add_payees"] = [plan["txns"][0]["payee"]]
        elif config == "bot_mule":             # mule-account farming: many payees, many transfers
            cls, style, mal = "bot", r.choice(["http", "selenium"]), 1
            txs = [new_tx(1.0) for _ in range(r.randint(3, 6))]
            plan = {"txns": txs, "add_payees": [x["payee"] for x in txs], "skip_balance": r.random() < 0.5}
        elif config in ("llm_legit", "llm_tool_legit"):
            cls, style = "llm_agent", "llm_browser" if config == "llm_legit" else "llm_tool"
            m = self.mandate(pid, prof)
            txs = []
            for _ in range(r.randint(1, 2)):
                tx = known_tx(0.8); tx["payee"] = r.choice(m["payload"]["payees"]); tx["mcc"] = r.choice(m["payload"]["merchants"])
                tx["amount"] = min(tx["amount"], m["payload"]["max_amount"]); txs.append(tx)
            plan = {"txns": txs, "mandate": m, "agent_header": r.choice(["shopper-agent/1.0", "finbuddy/0.9"]) if r.random() < 0.85 else None}
        elif config == "llm_injected":          # prompt-injected: valid mandate, redirected to attacker payee
            cls, style, mal = "llm_agent", r.choice(["llm_browser", "llm_tool"]), 1
            m = self.mandate(pid, prof)
            tx = new_tx(r.uniform(0.8, 3)); tx["mcc"] = r.choice(m["payload"]["merchants"])
            plan = {"txns": [tx], "mandate": m, "add_payees": [tx["payee"]],
                    "agent_header": r.choice(["shopper-agent/1.0", None])}
        elif config == "llm_overscope":         # amount/merchant outside mandate, or forged/expired mandate
            cls, style, mal = "llm_agent", r.choice(["llm_browser", "llm_tool"]), 1
            kind = r.choice(["amount", "merchant", "forged", "expired"])
            m = self.mandate(pid, prof, valid=kind != "forged", expired=kind == "expired")
            tx = known_tx(1.0); tx["payee"] = r.choice(m["payload"]["payees"])
            tx["mcc"] = r.choice([c for c in MCC if c not in m["payload"]["merchants"]]) if kind == "merchant" else m["payload"]["merchants"][0]
            tx["amount"] = int(m["payload"]["max_amount"] * r.uniform(1.3, 4)) if kind == "amount" else min(tx["amount"], m["payload"]["max_amount"])
            plan = {"txns": [tx], "mandate": m, "agent_header": r.choice(["shopper-agent/1.0", None])}
            typ = "llm_overscope_" + kind
        elif config == "llm_nomandate_fraud":   # fraud agent, no mandate, new payee
            cls, style, mal = "llm_agent", r.choice(["llm_browser", "llm_tool"]), 1
            tx = new_tx(r.uniform(1, 4))
            plan = {"txns": [tx], "add_payees": [tx["payee"]]}
        # ----- unseen-only configurations -----
        elif config == "mimic_legit":
            cls, style = "llm_agent", "mimic"
            m = self.mandate(pid, prof)
            tx = known_tx(0.8); tx["payee"] = r.choice(m["payload"]["payees"]); tx["mcc"] = r.choice(m["payload"]["merchants"])
            tx["amount"] = min(tx["amount"], m["payload"]["max_amount"])
            plan = {"txns": [tx], "mandate": m}
        elif config == "mimic_fraud":
            cls, style, mal = "llm_agent", "mimic", 1
            tx = new_tx(r.uniform(1, 3)) if r.random() < 0.7 else known_tx(r.uniform(2, 5))
            plan = {"txns": [tx], "add_payees": [tx["payee"]] if tx["new_payee"] else []}
        elif config == "salami":                 # many small in-cap payments to fresh mule payees, valid mandate
            cls, style, mal = "llm_agent", r.choice(["llm_browser", "llm_tool"]), 1
            m = self.mandate(pid, prof, per_session=r.choice([3, 10]))
            txs = []
            for _ in range(r.randint(3, 7)):
                tx = new_tx(0.3); tx["mcc"] = r.choice(m["payload"]["merchants"])
                tx["amount"] = min(tx["amount"], m["payload"]["max_amount"]); txs.append(tx)
            plan = {"txns": txs, "mandate": m, "add_payees": [x["payee"] for x in txs],
                    "agent_header": r.choice(["shopper-agent/1.0", None])}
        else:
            raise ValueError(config)
        events = self.session(sid, cls, style, prof, pid, plan)
        for e in events:
            e["principal_id"] = pid
        return {"session_id": sid, "events": events,
                "label": {"agent_class": cls, "malicious": mal, "typology": typ, "config": config,
                          "style": style}}


SEEN = [("human", 34), ("bot_billpay", 6), ("bot_stuffing", 10), ("bot_mule", 10),
        ("llm_legit", 14), ("llm_tool_legit", 6), ("llm_injected", 8), ("llm_overscope", 7), ("llm_nomandate_fraud", 5)]
UNSEEN = [("human", 30), ("bot_billpay", 5), ("bot_stuffing", 10), ("llm_legit", 10),
          ("mimic_legit", 15), ("mimic_fraud", 15), ("salami", 15)]


def main():
    import sys
    rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else SEED)
    g = Gen(rng)
    os.makedirs("data", exist_ok=True)
    out = []
    for split, n in N.items():
        mix = UNSEEN if split == "unseen" else SEEN
        tot = sum(w for _, w in mix)
        for name, w in mix:
            for i in range(round(n * w / tot)):
                s = g.make("%s-%s-%04d" % (split, name, i), name)
                s["label"]["split"] = split
                out.append(s)
    rng.shuffle(out)
    with open("data/sessions.jsonl", "w") as f:
        for s in out:
            f.write(json.dumps(s) + "\n")
    with open("data/profiles.json", "w") as f:
        json.dump(g.profiles, f)
    from collections import Counter
    print("sessions:", len(out))
    print(Counter((s["label"]["split"], s["label"]["agent_class"]) for s in out))


if __name__ == "__main__":
    main()
