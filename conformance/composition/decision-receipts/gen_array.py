"""Generate the signed inputs of DR-C19 and DR-C20: an action that contains an
array, its approval record and a proof over it.

Run once.  The proof is produced by the reference Attester with the set's
committed test key (keys/test-es256.jwk).  ECDSA signatures are randomized, so
a second generation would produce a different token: the committed files are
the vectors, and run.py only reads them.  The reordered presentation of this
action is not signed and is written by integration.py.

Refuses to run if any output already exists.
"""
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
from cryptography.hazmat.primitives.asymmetric import ec
from psea import b64u_dec
from jcs import canonicalize
import gen

ACTION = "action/action-array.json"
APPROVAL = "approval/approval-C-array.json"
PROOF = "proofs/v-array.json"
APPROVAL_ID = "dr-array-approval-1"


def main():
    for rel in (ACTION, APPROVAL, PROOF):
        if os.path.exists(os.path.join(HERE, rel)):
            sys.exit(rel + " exists; refusing to regenerate")

    with open(os.path.join(HERE, "keys", "test-es256.jwk"), encoding="utf-8") as fh:
        jwk = json.load(fh)
    priv = ec.derive_private_key(int.from_bytes(b64u_dec(jwk["d"]), "big"),
                                 ec.SECP256R1())

    action = {"amount": 500, "legs": ["acct-4", "acct-9"], "operation": "transfer"}
    action_bytes = canonicalize(action)
    with open(os.path.join(HERE, ACTION), "wb") as fh:
        fh.write(action_bytes)

    with open(os.path.join(HERE, APPROVAL), "wb") as fh:
        fh.write(canonicalize({
            "approvalId": APPROVAL_ID,
            "approver": "alice",
            "actionDigest": {"sha256": hashlib.sha256(action_bytes).hexdigest()},
            "session": gen.SESSION,
            "approvedAt": gen.iso_utc(gen.IAT),
            "validUntil": gen.iso_utc(gen.EXP),
        }))

    gen.write(PROOF, {
        "note": "Enrolled key, an action whose legs array is in the approved "
                "order, jti equal to the approvalId of approval-C.",
        "generated_with": gen.GENERATED_WITH.replace("e402b79", "4fa5720"),
        "signed_action_jcs": action_bytes.decode("utf-8"),
        "token": gen.sign(priv, action, APPROVAL_ID),
    })


if __name__ == "__main__":
    main()
