"""Composition set: draft-yossif-psea-03 evidence inside a decision receipt
(draft-gruszka-audit-decision-receipts-05).

Every vector states two expected results BEFORE the run: what the reference
PSEA Verifier alone decides (psea_verifier), and what the composition with the
approval record decides (composition).  run.py only reads the committed
fixtures; gen.py produced them.

DR-C8 to DR-C11 present one proof at more than one enforcement point; see
run_points().  DR-C9 is recorded as FAIL with a NON_CONFORMANT deployment on
purpose: it is the layout Section 6.5 forbids.  DR-C12 and DR-C13 submit the
proof to two points at the same moment; see run_concurrent().  DR-C13 is
recorded as FAIL for the same reason as DR-C9.

  python3 run.py --group enforcement-points [--check]
                            only DR-C8 to DR-C13

  python3 run.py            print the result JSON
  python3 run.py --check    also compare it with results/dr-results.json
"""
import base64, hashlib, json, os, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
from cryptography.hazmat.primitives.asymmetric import ec
from jcs import canonicalize
from psea import Enrollment, Verifier, Refusal, b64u_dec

RESULTS = os.path.join(HERE, "results", "dr-results.json")


def load(rel):
    with open(os.path.join(HERE, rel), encoding="utf-8") as fh:
        return json.load(fh)


def load_bytes(rel):
    with open(os.path.join(HERE, rel), "rb") as fh:
        return fh.read()


def public_key(jwk):
    x = int.from_bytes(b64u_dec(jwk["x"]), "big")
    y = int.from_bytes(b64u_dec(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def build_enrollment(rec):
    """Map the fixture onto the reference Enrollment.

    The reference Enrollment takes a kid, a public key, a UV-enforcement flag,
    a principal and the Section 3.14 lifecycle state.  The fixture conveys no
    UV-enforcement property, so uv_enforced is None (anchoring "asserted"),
    with the Verifier's default high_assurance=False.
    """
    e = Enrollment()
    e.enroll(rec["kid"], public_key(rec["public_jwk"]), uv_enforced=None,
             principal=rec["subject"], state=rec["state"])
    return e


def psea_verify(verifier, token, action, ctx):
    try:
        verifier.verify(token, action=action, op=ctx["op"], tier=ctx["tier"],
                        now=ctx["now"])
        return "ACCEPT", "VERIFIED"
    except Refusal as e:
        return "REFUSE", e.code


def token_claims(token):
    return json.loads(b64u_dec(token.split(".")[1]))


def compose(psea_observed, enrollment, approval, action_bytes, token):
    """The composition decision, and only this.

    Accept only if the PSEA Verifier accepted the proof and all four hold:
      1. enrollment state is active
      2. enrollment subject == approval approver (principal.id)
      3. SHA-256(action bytes) == approval actionDigest == decoded psea_payload_hash
      4. proof jti == approvalId (correlation agreed with the decision-receipts side)
    At-most-once is not checked here.  Replay is refused by the PSEA Verifier's
    own state, and that refusal reaches this column through psea_observed.
    """
    failed = []
    if psea_observed != "ACCEPT":
        failed.append("psea_verifier_refused")
    if enrollment["state"] != "active":
        failed.append(f"enrollment_state={enrollment['state']}")
    if enrollment["subject"] != approval["approver"]:
        failed.append("subject!=approver")
    claims = token_claims(token)
    action_hex = hashlib.sha256(action_bytes).hexdigest()
    proof_hex = base64.b64decode(claims["psea_payload_hash"]).hex()
    if not (action_hex == approval["actionDigest"]["sha256"] == proof_hex):
        failed.append("action_digest_mismatch")
    if claims["jti"] != approval["approvalId"]:
        failed.append("jti!=approvalId")
    return ("REFUSE", ",".join(failed)) if failed else ("ACCEPT", "all_checks_hold")


def verdict(expected, observed):
    if observed == "NOT_REPRESENTABLE":
        return "NOT_APPLICABLE"
    return "PASS" if expected == observed else "FAIL"


def cell(expected, observed, detail):
    return {"expected": expected, "observed": observed, "detail": detail,
            "verdict": verdict(expected, observed)}


def run_points(vec, ctx, action, approval, action_bytes):
    """One proof presented once at each enforcement point, in order.

    Every point is a separate reference Verifier built from the same
    enrollment record.  An "index" is that Verifier's own replay state and
    nothing else: its finalized-jti set and its per-key counter high-water
    mark (Section 3.10).  Points that name the same index hold the same two
    objects; points that name different indexes each keep their own.  No rule
    is added to the Verifier, and compose() is unchanged.

    The presentations are sequential.  Nothing here exercises concurrent
    submissions, and nothing here can show that a real deployment's nodes
    share a store.

    "expected" is what draft-yossif-psea-03 requires.  Where the vector has
    more than one point, "deployment" counts the acceptances of the one jti
    across them: Sections 3.10 and 6.5 require at most one.
    """
    enrollment = load(vec["enrollment"])
    token = load(vec["proof"])["token"]
    indexes = {}
    points = []
    for p in vec["enforcement_points"]:
        iss, aud = p.get("iss", ctx["iss"]), p.get("aud", ctx["aud"])
        verifier = Verifier(build_enrollment(enrollment), iss, aud)
        if p["index"] in indexes:
            verifier.seen_jti, verifier.last_counter = indexes[p["index"]]
        else:
            indexes[p["index"]] = (verifier.seen_jti, verifier.last_counter)
        p_obs, p_detail = psea_verify(verifier, token, action, ctx)
        c_obs, c_detail = compose(p_obs, enrollment, approval, action_bytes, token)
        points.append({
            "point": p["point"], "iss": iss, "aud": aud, "index": p["index"],
            "psea_verifier": cell(p["expected"]["psea_verifier"], p_obs, p_detail),
            "composition": cell(p["expected"]["composition"], c_obs, c_detail),
        })
    last, exp = points[-1], vec["expected"]
    row = {
        "id": vec["id"],
        "differs": vec["differs"],
        "sections": vec["sections"],
        "psea_verifier": cell(exp["psea_verifier"], last["psea_verifier"]["observed"],
                              last["psea_verifier"]["detail"]),
        "composition": cell(exp["composition"], last["composition"]["observed"],
                            last["composition"]["detail"]),
        "enforcement_points": points,
    }
    if len(points) > 1:
        accepts = sum(1 for p in points if p["psea_verifier"]["observed"] == "ACCEPT")
        row["deployment"] = {
            "requirement": "at most one acceptance of a jti across the enforcement "
                           "points of one deployment (Sections 3.10 and 6.5)",
            "accepts": accepts,
            "result": "CONFORMANT" if accepts <= 1 else "NON_CONFORMANT",
        }
    row["independent_run"] = "none"
    return row


def run_concurrent(vec, ctx, action, approval, action_bytes):
    """One proof submitted to every enforcement point at the same moment.

    Each point runs in its own thread.  A barrier releases the threads
    together, so no thread starts verifying before all are ready.

    An index here is the same replay state as in run_points(), plus one lock.
    A submission holds the lock of its point's index for the whole of
    verify().  That lock is the serializing authority of Section 6.5: the
    reference Verifier's own check of the jti and its recording of the jti are
    separate statements with no transaction around them, so the atomicity that
    Section 3.10 requires is supplied here by the index, not by the Verifier.
    Points that share an index share its state and its lock; points with
    independent indexes share neither.

    Which point wins a shared index is not determined and is not recorded.
    Each round's results are sorted, admissions first, and compared with
    expected_outcomes position by position.  The vector runs "rounds" times on
    fresh state; the row records one round and whether every round gave the
    same sorted result.
    """
    enrollment = load(vec["enrollment"])
    token = load(vec["proof"])["token"]
    specs = vec["enforcement_points"]

    def one_round():
        indexes, verifiers = {}, []
        for p in specs:
            v = Verifier(build_enrollment(enrollment), p.get("iss", ctx["iss"]),
                         p.get("aud", ctx["aud"]))
            if p["index"] in indexes:
                v.seen_jti, v.last_counter, lock = indexes[p["index"]]
            else:
                lock = threading.Lock()
                indexes[p["index"]] = (v.seen_jti, v.last_counter, lock)
            verifiers.append((v, lock))
        barrier = threading.Barrier(len(verifiers))
        results = [None] * len(verifiers)

        def submit(i, v, lock):
            barrier.wait()
            with lock:
                results[i] = psea_verify(v, token, action, ctx)

        threads = [threading.Thread(target=submit, args=(i, v, lock))
                   for i, (v, lock) in enumerate(verifiers)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        return tuple(sorted(results, key=lambda r: (r[0] != "ACCEPT", r[1])))

    rounds = [one_round() for _ in range(vec["rounds"])]
    first = rounds[0]
    outcomes = []
    for (p_obs, p_detail), exp in zip(first, vec["expected_outcomes"]):
        c_obs, c_detail = compose(p_obs, enrollment, approval, action_bytes, token)
        outcomes.append({
            "psea_verifier": cell(exp["psea_verifier"], p_obs, p_detail),
            "composition": cell(exp["composition"], c_obs, c_detail),
        })
    last, exp = outcomes[-1], vec["expected"]
    accepts = sum(1 for o in outcomes if o["psea_verifier"]["observed"] == "ACCEPT")
    return {
        "id": vec["id"],
        "differs": vec["differs"],
        "sections": vec["sections"],
        "psea_verifier": cell(exp["psea_verifier"], last["psea_verifier"]["observed"],
                              last["psea_verifier"]["detail"]),
        "composition": cell(exp["composition"], last["composition"]["observed"],
                            last["composition"]["detail"]),
        "presentation": "concurrent",
        "enforcement_points": [
            {"point": p["point"], "iss": p.get("iss", ctx["iss"]),
             "aud": p.get("aud", ctx["aud"]), "index": p["index"]} for p in specs],
        "outcomes": outcomes,
        "rounds": {"count": len(rounds),
                   "all_identical": all(r == first for r in rounds)},
        "deployment": {
            "requirement": "at most one acceptance of a jti across the enforcement "
                           "points of one deployment (Sections 3.10 and 6.5)",
            "accepts": accepts,
            "result": "CONFORMANT" if accepts <= 1 else "NON_CONFORMANT",
        },
        "independent_run": "none",
    }


def main():
    spec = load("vectors.json")
    ctx = spec["context"]
    action_bytes = load_bytes(ctx["action"])
    action = json.loads(action_bytes)
    if canonicalize(action) != action_bytes:
        sys.exit("action bytes are not RFC 8785 canonical")
    approval_bytes = load_bytes(ctx["approval"])
    approval = json.loads(approval_bytes)
    if canonicalize(approval) != approval_bytes:
        sys.exit("approval record bytes are not RFC 8785 canonical: "
                 + ctx["approval"])

    args = sys.argv[1:]
    group = args[args.index("--group") + 1] if "--group" in args else None
    if group and not any(v.get("group") == group for v in spec["vectors"]):
        sys.exit("no vector in group " + group)

    rows = []
    for vec in spec["vectors"]:
        if group and vec.get("group") != group:
            continue
        if vec.get("presentation") == "concurrent":
            rows.append(run_concurrent(vec, ctx, action, approval, action_bytes))
            continue
        if "enforcement_points" in vec:
            rows.append(run_points(vec, ctx, action, approval, action_bytes))
            continue
        enrollment = load(vec["enrollment"])
        verifier = Verifier(build_enrollment(enrollment), ctx["iss"], ctx["aud"])
        for rel in vec["presentations"]:
            token = load(rel)["token"]
            p_obs, p_detail = psea_verify(verifier, token, action, ctx)
        c_obs, c_detail = compose(p_obs, enrollment, approval, action_bytes, token)
        exp = vec["expected"]
        row = {
            "id": vec["id"],
            "differs": vec["differs"],
            "psea_verifier": {"expected": exp["psea_verifier"], "observed": p_obs,
                              "detail": p_detail,
                              "verdict": verdict(exp["psea_verifier"], p_obs)},
            "composition": {"expected": exp["composition"], "observed": c_obs,
                            "detail": c_detail,
                            "verdict": verdict(exp["composition"], c_obs)},
        }
        rows.append(row)

    out = json.dumps({
        "set": spec["set"],
        "profile": "draft-yossif-psea-03",
        "counterpart": "draft-gruszka-audit-decision-receipts-05",
        "correlation": "jti -> approvalId (agreed with the decision-receipts side)",
        "status": "ONE_INDEPENDENT_CROSS_RUN_RECORDED (README.md, Independent runs)",
        "rows": rows,
    }, indent=1) + "\n"
    sys.stdout.write(out)

    if "--check" in args and group:
        with open(RESULTS, encoding="utf-8") as fh:
            recorded = [r for r in json.load(fh)["rows"]
                        if r["id"] in {x["id"] for x in rows}]
        if recorded != rows:
            sys.exit("group result differs from results/dr-results.json")
        sys.stderr.write("%d rows of group %s identical to results/dr-results.json\n"
                         % (len(rows), group))
    elif "--check" in args:
        with open(RESULTS, encoding="utf-8") as fh:
            if fh.read() != out:
                sys.exit("result differs from results/dr-results.json")
        sys.stderr.write("result identical to results/dr-results.json\n")


if __name__ == "__main__":
    main()
