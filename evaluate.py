"""Train on train, pick L2 on val, report every success metric on test and unseen.

    python gen.py && python evaluate.py
Writes model.json, outputs/results.json, outputs/test_outputs.jsonl.
"""
import json, math, os, random, statistics
import vouch as V

HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    rows = [json.loads(l) for l in open(os.path.join(HERE, "data", "sessions.jsonl"))]
    by = {}
    for r in rows:
        by.setdefault(r["label"]["split"], []).append(r)
    return by, json.load(open(os.path.join(HERE, "data", "profiles.json")))


# ---------------- metrics
def macro_f1(y, p, classes):
    f1s, rec = [], {}
    for c in [c for c in classes if c in y]:   # only classes present in this set
        tp = sum(a == c and b == c for a, b in zip(y, p))
        fp = sum(a != c and b == c for a, b in zip(y, p))
        fn = sum(a == c and b != c for a, b in zip(y, p))
        pr = tp / (tp + fp) if tp + fp else 0
        rc = tp / (tp + fn) if tp + fn else 0
        rec[c] = round(rc, 3)
        f1s.append(2 * pr * rc / (pr + rc) if pr + rc else 0)
    return round(statistics.fmean(f1s), 3), rec


def roc_auc(y, s):
    pos = [b for a, b in zip(y, s) if a]
    neg = [b for a, b in zip(y, s) if not a]
    if not pos or not neg:
        return None
    wins = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return round(wins / (len(pos) * len(neg)), 3)


def pr_auc(y, s):  # average precision
    order = sorted(zip(s, y), key=lambda t: -t[0])
    tp, ap, P = 0, 0.0, sum(y)
    for i, (_, lab) in enumerate(order, 1):
        if lab:
            tp += 1
            ap += tp / i
    return round(ap / P, 3) if P else None


def session_cost(action, malicious, amount):
    a = V.ACTIONS.index(action)
    return V.COST_FRAUD[a] * amount if malicious else V.COST_LEGIT[a]


# ---------------- baselines
def rule_class(beh):
    if beh["webdriver"] or beh["no_ui"] and not beh["agent_header"] or beh["failed_logins"] >= 2:
        return "bot"
    if beh["agent_header"] or beh["headless"]:
        return "llm_agent"
    return "human"


def rule_action(events, beh, rf, amount):
    if beh["failed_logins"] >= 2 or beh["webdriver"]:
        return "block"
    if rf["new_payee_frac"] > 0 and amount > 10000:
        return "hold"
    if rf["new_payee_frac"] > 0:
        return "step_up"
    return "allow"


def rule_score(beh, rf):  # simple additive risk for ROC baseline
    return (2 * beh["webdriver"] + beh["headless"] + beh["datacenter_ip"] + rf["new_payee_frac"]
            + (beh["failed_logins"] >= 2) + (rf["log_amount_vs_usual"] > 1))


# ---------------- training
def featurise(sessions, profiles, model=None):
    out = []
    for s in sessions:
        ev = s["events"]
        beh = V.behaviour_features(ev)
        out.append((s, beh))
    return out


def train(by, profiles, l2_grid=(1e-4, 1e-3, 1e-2, 3e-2)):
    tr = [(s, V.behaviour_features(s["events"])) for s in by["train"]]
    va = [(s, V.behaviour_features(s["events"])) for s in by["val"]]
    names = list(tr[0][1].keys())
    best = None
    for l2 in l2_grid:   # detector: pick L2 on validation macro-F1
        det = V.fit_logreg([[b[n] for n in names] for _, b in tr],
                           [V.CLASSES.index(s["label"]["agent_class"]) for s, _ in tr], 3, l2=l2)
        v = V.Vouch({"detector": det, "beh_names": names}, profiles)
        pred = [max(v.class_probs(b)[0].items(), key=lambda kv: kv[1])[0] for _, b in va]
        f1, _ = macro_f1([s["label"]["agent_class"] for s, _ in va], pred, V.CLASSES)
        if not best or f1 > best[0]:
            best = (f1, l2, det)
    det_f1, det_l2, det = best
    v = V.Vouch({"detector": det, "beh_names": names}, profiles)

    def rfs(rows):
        out = []
        for s, b in rows:
            probs, _ = v.class_probs(b)
            rf, amt = V.risk_features(s["events"], profiles, b, probs)
            out.append((s, b, rf, amt))
        return out
    trr, var = rfs(tr), rfs(va)
    rnames = list(trr[0][2].keys())
    best = None
    for l2 in l2_grid:   # risk: pick L2 on validation expected cost
        risk = V.fit_logreg([[r[n] for n in rnames] for _, _, r, _ in trr],
                            [s["label"]["malicious"] for s, _, _, _ in trr], 2, l2=l2)
        m = {"detector": det, "beh_names": names, "risk": risk, "risk_names": rnames}
        vv = V.Vouch(m, profiles)
        cost = sum(session_cost(V.choose_action(vv.p_malicious(r)[0], a)[0], s["label"]["malicious"], a)
                   for s, _, r, a in var)
        if not best or cost < best[0]:
            best = (cost, l2, m)
    m = best[2]
    m["meta"] = {"detector_l2": det_l2, "risk_l2": best[1], "val_macro_f1": det_f1,
                 "val_cost_per_1000": round(1000 * best[0] / len(var), 1)}
    return m


# ---------------- evaluation
def evaluate(sessions, v, profiles, tag, log=None):
    y_cls, p_cls, r_cls, y_mal, s_mal, s_rule = [], [], [], [], [], []
    cost = {"vouch": 0.0, "allow_all": 0.0, "rule_based": 0.0}
    lat, with_reasons, actions = [], 0, {}
    for s in sessions:
        ev, lab = s["events"], s["label"]
        out = v.score_session(ev)
        lat.append(out["latency_ms"])
        beh = V.behaviour_features(ev)
        probs, _ = v.class_probs(beh)
        rf, amt = V.risk_features(ev, profiles, beh, probs)
        y_cls.append(lab["agent_class"]); p_cls.append(out["agent_class"]); r_cls.append(rule_class(beh))
        y_mal.append(lab["malicious"]); s_mal.append(out["p_malicious"]); s_rule.append(rule_score(beh, rf))
        cost["vouch"] += session_cost(out["action"], lab["malicious"], amt)
        cost["allow_all"] += session_cost("allow", lab["malicious"], amt)
        cost["rule_based"] += session_cost(rule_action(ev, beh, rf, amt), lab["malicious"], amt)
        with_reasons += bool(out["reasons"])
        actions[(lab["malicious"], out["action"])] = actions.get((lab["malicious"], out["action"]), 0) + 1
        if log is not None:
            log.append({"split": tag, "label": lab, **out})
    n = len(sessions)
    f1, rec = macro_f1(y_cls, p_cls, V.CLASSES)
    bf1, brec = macro_f1(y_cls, r_cls, V.CLASSES)
    lat.sort()
    return {
        "n": n, "n_human": y_cls.count("human"), "malicious_rate": round(sum(y_mal) / n, 3),
        "macro_f1": f1, "recall": rec, "baseline_rule_macro_f1": bf1, "baseline_rule_recall": brec,
        "roc_auc": roc_auc(y_mal, s_mal), "pr_auc": pr_auc(y_mal, s_mal),
        "baseline_rule_roc_auc": roc_auc(y_mal, s_rule), "baseline_rule_pr_auc": pr_auc(y_mal, s_rule),
        "cost_per_1000": {k: round(1000 * c / n) for k, c in cost.items()},
        "latency_ms_p50": lat[n // 2], "latency_ms_p95": lat[int(n * 0.95)],
        "reason_code_share": round(with_reasons / n, 3),
        "actions": {"%s->%s" % ("fraud" if k[0] else "legit", k[1]): c for k, c in sorted(actions.items())},
    }


def main():
    by, profiles = load()
    m = train(by, profiles)
    json.dump(m, open(os.path.join(HERE, "model.json"), "w"))
    v = V.Vouch(m, profiles)
    log, res = [], {"meta": m["meta"]}
    for split in ("test", "unseen"):
        res[split] = evaluate(by[split], v, profiles, split, log)
    hard = [s for s in by["unseen"] if s["label"]["style"] == "mimic" or s["label"]["agent_class"] == "human"]
    res["hard_mode_mimic_vs_human"] = evaluate(hard, v, profiles, "hard")
    os.makedirs(os.path.join(HERE, "outputs"), exist_ok=True)
    json.dump(res, open(os.path.join(HERE, "outputs", "results.json"), "w"), indent=1)
    with open(os.path.join(HERE, "outputs", "test_outputs.jsonl"), "w") as f:
        for r in log:
            f.write(json.dumps(r) + "\n")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
