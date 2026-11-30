# Composition set: PSEA -03 evidence inside a decision receipt

Vectors for a draft-yossif-psea-03 proof carried as evidence in an approval
record of draft-gruszka-audit-decision-receipts-05.

The main suite in `conformance/` tests what a PSEA Verifier decides on its
own. This set tests the cases where the two layers disagree: a PSEA Verifier
accepts a proof that the composition with the approval record must refuse, or
it refuses for a reason the composition inherits. The set uses the Verifier in
`conformance/src/` as it is and adds no rule to it.

## The two columns

Every vector states two expected results before the run.

| Column | Who decides | What it checks |
|---|---|---|
| `psea_verifier` | The reference Verifier in `conformance/src/psea.py` | Everything that Verifier implements: header, signature under the enrolled key, Section 3.14 enrollment state, Section 3.5 claim set, iss/aud/op/tier, freshness, jti and counter replay, UV anchoring, action binding |
| `composition` | `compose()` in `run.py` | ACCEPT only if `psea_verifier` is ACCEPT **and** all four hold: (1) enrollment state is `active`; (2) enrollment `subject` equals the approval `approver` (principal.id); (3) SHA-256 of the action bytes equals the approval `actionDigest` and equals the decoded `psea_payload_hash`; (4) proof `jti` equals `approvalId` |

`compose()` performs no other check. Where the composition refuses because the
PSEA Verifier refused, its detail says `psea_verifier_refused` (C2, C3, C4, C6,
C7, C8, C10, C11), alongside any of its own checks that also fail.

## Vectors

| id | What differs | psea_verifier | composition |
|---|---|---|---|
| DR-V1 | Nothing; all consistent | ACCEPT | ACCEPT |
| DR-C1 | Enrollment subject `bob`, approval approver `alice`; proof valid. This is the N3 class (changed authorizing-principal reference) | ACCEPT | REFUSE |
| DR-C2 | Enrollment state `revoked` | REFUSE (`ENROLLMENT_NOT_ACTIVE`) | REFUSE |
| DR-C3 | Enrollment state `suspended` | REFUSE (`ENROLLMENT_NOT_ACTIVE`) | REFUSE |
| DR-C4 | Proof signed by a key that is not the enrolled key, same kid | REFUSE | REFUSE |
| DR-C5 | Valid proof, same subject and action, `jti` differs from `approvalId` | ACCEPT | REFUSE |
| DR-C6 | Proof over the action with one value changed (amount 501) | REFUSE | REFUSE |
| DR-C7 | The DR-V1 proof presented a second time to the same Verifier; the second presentation is recorded | REFUSE | REFUSE |
| DR-C8 | The DR-V1 proof presented once at each of two enforcement points of one deployment that share one jti finalization index; the second point is recorded | REFUSE | REFUSE |
| DR-C9 | As DR-C8, but the two points keep independent jti finalization indexes; the second point is recorded | required REFUSE, observed ACCEPT: **FAIL** | required REFUSE, observed ACCEPT: **FAIL** |
| DR-C10 | The DR-V1 proof presented at an enforcement point that is not the proof's audience (same iss, other aud) | REFUSE | REFUSE |
| DR-C11 | The DR-V1 proof presented at an enforcement point of another deployment (other iss, same aud) | REFUSE | REFUSE |

No vector is NOT_REPRESENTABLE. DR-C9 fails on purpose; see below.

### C2 and C3: Section 3.14

Section 3.14 of draft-yossif-psea-03 states that a conforming Verifier MUST
keep an enrollment lifecycle with at least the states active, suspended and
revoked, and MUST reject any proof whose enrollment is not active. The first
version of this set found that the reference Verifier did not implement this
and accepted both. The reference now does (rows N17 and N18 of the main
suite), and both vectors are refused by the PSEA Verifier itself.

### C7: replay

The second refusal comes from the reference Verifier's existing jti and
counter state (`JTI_REPLAY`). This set adds no at-most-once mechanism.
The decision-receipt side's own at-most-once check is out of scope here.

### C8 to C11: one approval at two enforcement points

DR-C7 presents the same proof twice to one Verifier. These four vectors
present one proof (one approval, one `jti`) once at each of several
enforcement points. Each point is a separate instance of the reference
Verifier, built from the same enrollment record. They add no fixture: all four
reuse `proofs/v1.json`. They add no rule to the Verifier and no check to
`compose()`.

An "index" in `vectors.json` is the reference Verifier's own replay state: its
set of finalized `jti` values and its per-key counter high-water mark. Points
that name the same index hold the same state. Points that name different
indexes each keep their own.

What draft-yossif-psea-03 requires, and nothing more:

- Section 3.10: each `jti` finalizes exactly once, atomically with the counter
  comparison and advance.
- Section 6.5: the `jti` finalization index MUST be globally consistent across
  all nodes that can accept proofs for the deployment. A design in which two
  nodes can independently finalize the same `jti` without a serializing
  authority is non-conformant.
- Section 3.13.4: a Verifier MUST reject a proof whose signed `aud` does not
  identify it, and MUST reject a proof whose signed `iss` does not match the
  deployment it resolves for the request.

| Vector | Points and index | Result |
|---|---|---|
| DR-C8 | A and B, same `iss` and `aud`, one shared index | A accepts, B refuses with `JTI_REPLAY`. One acceptance. Deployment `CONFORMANT`. |
| DR-C9 | A and B, same `iss` and `aud`, independent indexes | A accepts and B accepts. Two acceptances of one `jti`. Deployment `NON_CONFORMANT` under Section 6.5. Both columns are recorded as `FAIL` at point B. |
| DR-C10 | X, same `iss`, `aud` `rs.other.example` | X refuses with `AUD_MISMATCH`. |
| DR-C11 | Y, `iss` `as.other.example`, same `aud` | Y refuses with `ISS_MISMATCH`. |

DR-C9 is not a pass and must not be counted as one. The Verifier code in
DR-C8 and DR-C9 is the same; only the state layout differs. The `FAIL` belongs
to the deployment layout, which is the one Section 6.5 forbids. At point B the
composition also accepts, because `compose()` has no at-most-once check of its
own: the double acceptance passes straight through to the approval record.

In the result file each of these rows carries `enforcement_points` (the result
at every point), and DR-C8 and DR-C9 carry `deployment` (the number of
acceptances and `CONFORMANT` or `NON_CONFORMANT`). In every row, `expected` is
what -03 requires.

#### What these vectors do not show

- A vector can show that two points on one shared store accept at most once.
  It cannot show that a real deployment shares the store. DR-C8 and DR-C9 run
  the same Verifier; which of the two a deployment is depends on how it is
  built, and nothing on the wire tells a third party which one it is looking
  at.
- The presentations are sequential. Two submissions racing at the same moment
  are not exercised; Section 3.10 atomicity is not tested here.
- The decision-receipt side's own at-most-once check stays outside the set. In
  DR-C9 it is the only check left that could refuse the second use, and these
  vectors do not run it.
- No independent run of DR-C8 to DR-C11 exists.

## Fixtures

- `action/action.json`: the action bytes, exactly
  `{"amount":500,"operation":"transfer","target":"acct-9"}` with no trailing
  newline. Already RFC 8785 canonical; `run.py` refuses to run if they are not.
  SHA-256 `c4edf63992f8497519a4296d3559c37077f7abb3f6951985f82af7a510de902f`.
- `keys/test-es256.jwk`: a P-256 key generated for this set only, kid
  `dr-test-es256-2026-11`. **Test only.** The private part `d` is published on
  purpose so that anyone can re-sign. Never trust this key for anything.
- `enrollment/*.json`: an enrollment record with enrollment id, kid, public
  JWK, RFC 7638 thumbprint, state and subject. **This is a test fixture, not a
  normative format.** PSEA -03 leaves the enrollment ceremony out of scope
  (Section 3.13.3). The reference `Enrollment` receives kid, key, subject
  and state. The fixture carries no UV-enforcement property, so
  UV anchoring is "asserted" and the Verifier runs with its default
  `high_assurance=False`. UV anchoring is not what this set tests.
- `approval/approval-A.json`: the approval record of
  draft-gruszka-audit-decision-receipts-05 for DR-V1, as its RFC 8785 bytes
  (no indentation, no trailing newline). It carries no label, because a label
  inside the record would change its canonical bytes. `run.py` reads
  `approver`, `actionDigest` and `approvalId`; `session`, `approvedAt` and
  `validUntil` complete the record so that a verifier needs no reconstruction.
  `approvedAt` and `validUntil` are the `iat` and `exp` of the DR-V1 proof.
- `proofs/*.json`: PSEA -03 proofs produced by the reference Attester in
  `conformance/src/psea.py` via `gen.py`. None was written by hand. All share
  iat 1794208809 and exp 1794209109. `run.py` verifies at a fixed time inside
  that window (`vectors.json`, `context.now`), so the result does not depend on
  the clock. The C4 signing key was ephemeral and was not kept.

## Correlation

The approval event is joined to the proof as `jti -> approvalId`, agreed with
the decision-receipts side; see "Approval-event correlation" below. C5 depends
on it.

## Integration contract (PSEA side, draft)

What the vectors assume today at the boundary between a PSEA proof and an
approval record. A draft for agreement with the decision-receipts side. It is
not a normative part of either document.

### Enrollment record trust

The vectors take the enrollment record (kid, public key, state, subject) as
given. It is a test fixture. How a deployment establishes that record, and that
the key really belongs to the subject, is out of scope for PSEA -03 (Section
3.13.3) and is the open problem stated in draft-yossif-enrollment-problem.
Every vector depends on it. DR-C2 and DR-C3 exercise its state; DR-C4 exercises
its key binding.

### Subject mapping

The enrollment `subject` must equal the approval `approver`, which is the
`principal.id`. The PSEA proof carries no principal, so only the composition
check sees a mismatch. Exercised by DR-C1.

### Action digest correspondence

SHA-256 over the RFC 8785 action bytes must equal the approval `actionDigest`
and must equal the decoded `psea_payload_hash`. The values are compared as
octets: `actionDigest` is hex, `psea_payload_hash` is standard base64 with
padding. Exercised by DR-C6.

### Approval-event correlation

`jti -> approvalId`. **Agreed with the decision-receipts side.** One PSEA proof
is one approval act: `approvalId` carries the `jti` of that proof, and
`actionDigest` is SHA-256 of the same RFC 8785 action bytes. Replay of a proof
is refused by the PSEA verifier (`jti` once, `psea_counter` strictly increasing
per key); a second use of the same approval is refused by the receipt side's
consumption check keyed by `approvalId`, `actionDigest` and session. PSEA
carries no session claim; session stays on the receipt side. Exercised by DR-C5.
The record in `approval/approval-A.json` has the fields `approvalId`,
`approver`, `actionDigest`, `session`, `approvedAt` and `validUntil`, and the
file is its RFC 8785 serialization.

### Rejection behaviour

| Vector | Refused by | Code |
|---|---|---|
| DR-V1 | nobody | accepted |
| DR-C1 | composition check | `subject!=approver` |
| DR-C2 | PSEA verifier | `ENROLLMENT_NOT_ACTIVE` (composition also: `enrollment_state=revoked`) |
| DR-C3 | PSEA verifier | `ENROLLMENT_NOT_ACTIVE` (composition also: `enrollment_state=suspended`) |
| DR-C4 | PSEA verifier | `SIG_INVALID` |
| DR-C5 | composition check | `jti!=approvalId` |
| DR-C6 | PSEA verifier | `DIGEST_MISMATCH` (composition also: `action_digest_mismatch`) |
| DR-C7 | PSEA verifier | `JTI_REPLAY` on the second presentation |
| DR-C8 | PSEA verifier at point B | `JTI_REPLAY` (point A accepted) |
| DR-C9 | nobody | accepted at both points; deployment non-conformant under Section 6.5 |
| DR-C10 | PSEA verifier | `AUD_MISMATCH` |
| DR-C11 | PSEA verifier | `ISS_MISMATCH` |

At-most-once consumption of an approval is the receipt side's check and is not
exercised by these vectors.

## Independent runs

Konrad Gruszka ran this set with proofbundle
(<https://github.com/b7n0de/proofbundle>) at commit
`e564369b9765af02fcdb60d1162b9c9e96189f70`, and reported the result by email
on 11 November 2026. He permits citing it.

- Inputs: this set at `46b3538` and again at `2371bdd`. The vector inputs are
  byte-identical between the two apart from `approval/approval-A.json`.
  `gen.py` and `run.py` were not run; the files were read as data.
- Result: 8 of 8 vectors give the expected composition result. proofbundle
  alone decides DR-V1, DR-C1, DR-C4 and DR-C7. For DR-C2, DR-C3, DR-C5 and
  DR-C6 the refusal came from his script's comparisons: enrollment state,
  `jti` equal to `approvalId`, and `psea_payload_hash` against SHA-256 of the
  action bytes.
- Not measured: the checks only a PSEA Verifier makes (claims, freshness,
  counter, UV).
- Not covered: DR-C8 to DR-C11. They were added after this run.

## Out of scope

- Outcome receipts and the decision receipt itself, including the citation of
  the PSEA token in `inputSnapshot`.
- The decision-receipt side's at-most-once check.
- The enrollment ceremony, and whether the enrolled subject is a specific
  person. PSEA -03 does not, by itself, prove a specific human identity.

## Running

```
cd conformance/composition/decision-receipts
python3 run.py --check
( cd results && sha256sum -c dr-results.sha256 )
```

`run.py --check` exits non-zero if the result differs from
`results/dr-results.json`. It exits zero with DR-C9 recorded as `FAIL`,
because that is the recorded result. `gen.py` produced the fixtures once. It refuses to
run while `keys/test-es256.jwk` exists, because ECDSA signatures are
randomized and regenerating would replace every proof.

Status: one independent cross-run recorded for DR-V1 to DR-C7; see
"Independent runs" above. None for DR-C8 to DR-C11.
