"""PSEA side of the PSEA -> decision receipt integration test.

Writes, from the committed fixtures and nothing else:

  action/action-other-serialization.json
      the DR-V1 action with its members in another order: same JSON value,
      different bytes, not RFC 8785 canonical (input of DR-C17)
  approval/approval-B-other-serialization.json
      approval-A with actionDigest taken over those other bytes, written as
      its RFC 8785 serialization (input of DR-C17)
  integration/tokens/*.jws
      the exact compact JWS bytes of every proof the integration uses: ASCII,
      no trailing newline.  These are the bytes an inputSnapshot entry for
      the PSEA token is a digest of.
  integration/handoff.json
      per case: which fixture files to use, the SHA-256 of their exact bytes,
      and the result the PSEA side recorded in results/dr-results.json

No key is used and nothing is signed, so every output is deterministic.

  python3 integration.py           write the files
  python3 integration.py --check   recompute and compare; write nothing
"""
import base64, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
from jcs import canonicalize

OTHER_ACTION = "action/action-other-serialization.json"
APPROVAL_B = "approval/approval-B-other-serialization.json"
HANDOFF = "integration/handoff.json"

# The cases Kayode Elekula listed on rats@ on 10 November 2026, which the
# PSEA author accepted as the boundary of the test the same day.  "psea_side"
# names the vectors of this set that exercise the case; "receipt_side" is
# what the decision-receipt side is asked to show with the same inputs.  It is
# a proposal until that side confirms it.
CASES = [
    {"case": 1, "name": "valid binding",
     "vectors": ["DR-V1"],
     "receipt_side": "one decision that allows the action, citing approval-A "
                     "and the DR-V1 token in inputSnapshot; one outcome "
                     "receipt that references that decision"},
    {"case": 2, "name": "subject mismatch",
     "vectors": ["DR-C1"],
     "receipt_side": "no decision that allows the action. The PSEA Verifier "
                     "accepts the proof; the refusal has to come from the "
                     "enrollment record (subject bob) against approver alice"},
    {"case": 3, "name": "enrollment substitution or lifecycle failure",
     "vectors": ["DR-C2", "DR-C3", "DR-C4"],
     "receipt_side": "no decision that allows the action"},
    {"case": 4, "name": "approval-event mismatch",
     "vectors": ["DR-C5"],
     "receipt_side": "no decision that allows the action: the proof's jti "
                     "is not the approvalId of the record it is cited with"},
    {"case": 5, "name": "action-representation mismatch",
     "vectors": ["DR-C6", "DR-C17"],
     "receipt_side": "no decision that allows the action"},
    {"case": 6, "name": "replay or duplicate consumption",
     "vectors": ["DR-C7", "DR-C8", "DR-C9", "DR-C12", "DR-C13"],
     "receipt_side": "at most one decision that allows the action for "
                     "approval-A. In DR-C9 and DR-C13 the PSEA side admits the "
                     "proof twice (a layout -03 Section 6.5 forbids); the "
                     "receipt side's consumption check is the only control "
                     "left, and the test is whether it refuses the second use"},
    {"case": 7, "name": "outcome-binding failure",
     "vectors": [],
     "receipt_side": "an outcome receipt that names another decision, another "
                     "requested action or another executor fails the receipt "
                     "checks. Receipt side only; the PSEA side supplies the "
                     "DR-V1 inputs and nothing else"},
]


def read(rel):
    with open(os.path.join(HERE, rel), "rb") as fh:
        return fh.read()


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def outputs():
    """Every file this script owns, as {relative path: bytes}."""
    out = {}
    action_bytes = read("action/action.json")
    action = json.loads(action_bytes)
    other = json.dumps({k: action[k] for k in sorted(action, reverse=True)},
                       separators=(",", ":")).encode()
    assert json.loads(other) == action and other != canonicalize(action)
    out[OTHER_ACTION] = other

    approval_a = read("approval/approval-A.json")
    b = json.loads(approval_a)
    b["actionDigest"] = {"sha256": sha256_hex(other)}
    out[APPROVAL_B] = canonicalize(b)

    spec = json.loads(read("vectors.json"))
    results = {r["id"]: r for r in json.loads(read("results/dr-results.json"))["rows"]}
    vectors = {v["id"]: v for v in spec["vectors"]}

    tokens = {}
    for v in spec["vectors"]:
        for rel in v.get("presentations", []) + ([v["proof"]] if "proof" in v else []):
            name = os.path.splitext(os.path.basename(rel))[0]
            tok = json.loads(read(rel))["token"].encode("ascii")
            tokens[rel] = ("integration/tokens/%s.jws" % name, tok)
    for path, tok in tokens.values():
        out[path] = tok

    def fileref(rel, data=None):
        data = read(rel) if data is None else data
        return {"file": rel, "sha256": sha256_hex(data)}

    def vector_inputs(vid):
        v = vectors[vid]
        proof_rel = v["proof"] if "proof" in v else v["presentations"][0]
        jws_path, tok = tokens[proof_rel]
        appr_rel = v.get("approval", spec["context"]["approval"])
        appr = out[appr_rel] if appr_rel in out else read(appr_rel)
        claims = json.loads(base64.urlsafe_b64decode(
            tok.split(b".")[1] + b"=" * (-len(tok.split(b".")[1]) % 4)))
        r = results[vid]
        return {
            "id": vid,
            "differs": v["differs"],
            "enrollment": fileref(v["enrollment"]),
            "approval_record": fileref(appr_rel, appr),
            "psea_token": {"file": jws_path, "sha256": sha256_hex(tok),
                           "jti": claims["jti"],
                           "psea_payload_hash": claims["psea_payload_hash"]},
            "presentations": len(v.get("presentations", [])) or
                             len(v.get("enforcement_points", [])) or 1,
            "psea_side_recorded": {
                "psea_verifier": r["psea_verifier"]["observed"],
                "composition": r["composition"]["observed"],
                "detail": r["composition"]["detail"],
            },
        }

    handoff = {
        "what": "PSEA side of the PSEA -> decision receipt integration test. "
                "Inputs for the decision-receipt side, with the SHA-256 of "
                "their exact bytes.",
        "profile": "draft-yossif-psea-03",
        "counterpart": "draft-gruszka-audit-decision-receipts (the set was built "
                       "against -05; the receipt side runs its current revision)",
        "correlation": "proof jti == approval record approvalId",
        "four_digests": {
            "psea_payload_hash": "SHA-256 of the RFC 8785 action bytes, standard "
                                 "base64 with padding, inside the signed token",
            "actionDigest": "SHA-256 of the action bytes as the approval record "
                            "states it, hex; equal as octets to psea_payload_hash "
                            "when both sides hashed the same bytes",
            "approval_record.sha256": "SHA-256 of the exact approval record file "
                                      "bytes (its RFC 8785 serialization)",
            "psea_token.sha256": "SHA-256 of the exact compact JWS bytes in the "
                                 ".jws file (ASCII, no trailing newline)",
            "note": "Four separate commitments. A digest commits to bytes; it "
                    "does not show the proof is valid. The token itself has to "
                    "be verified against the enrollment record.",
        },
        "action": {
            "file": "action/action.json",
            "sha256": sha256_hex(action_bytes),
            "psea_payload_hash": base64.b64encode(
                hashlib.sha256(action_bytes).digest()).decode(),
        },
        "verify_at": spec["context"]["now"],
        "cases": [dict(c, psea_side=[vector_inputs(x) for x in c["vectors"]])
                  for c in CASES],
    }
    out[HANDOFF] = (json.dumps(handoff, indent=1) + "\n").encode()
    return out


def main():
    out = outputs()
    if "--check" in sys.argv[1:]:
        bad = [p for p, b in out.items()
               if not os.path.exists(os.path.join(HERE, p)) or read(p) != b]
        if bad:
            sys.exit("differs from the committed files: " + ", ".join(sorted(bad)))
        sys.stderr.write("%d files identical\n" % len(out))
        return
    for p, b in out.items():
        path = os.path.join(HERE, p)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(b)


if __name__ == "__main__":
    main()
