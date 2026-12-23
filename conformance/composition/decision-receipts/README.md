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
| `composition` | `compose()` in `run.py` | ACCEPT only if `psea_verifier` is ACCEPT **and** all four hold: (1) enrollment state is `active`; (2) enrollment `subject` equals the approval `approver` (principal.id); (3) SHA-256 of the RFC 8785 serialization of the presented action equals the approval `actionDigest` and equals the decoded `psea_payload_hash`; (4) proof `jti` equals `approvalId` |

`compose()` performs no other check. DR-C17 to DR-C21 carry their own
presented action, and DR-C18 to DR-C20 their own approval record; every other
vector uses `action/action.json` and `approval/approval-A.json`. Where the composition
refuses because the PSEA Verifier refused, its detail says `psea_verifier_refused` (C2, C3, C4, C6,
C7, C8, C10, C11, C12, C20, C21), alongside any of its own checks that also fail.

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
| DR-C12 | The DR-V1 proof submitted at the same moment to two enforcement points that share one jti finalization index behind one serializing authority; the submission that did not win is recorded | REFUSE | REFUSE |
| DR-C13 | As DR-C12, but the two points keep independent jti finalization indexes; the second admission is recorded | required REFUSE, observed ACCEPT: **FAIL** | required REFUSE, observed ACCEPT: **FAIL** |
| DR-C14 | The DR-V1 proof is admitted; executor worker 1 writes the effect and the jti record in one transaction and dies after the commit; worker 2 retries | ACCEPT | ACCEPT |
| DR-C15 | As DR-C14, but the effect and the jti record are written in separate steps and worker 1 dies between them | ACCEPT | ACCEPT |
| DR-C16 | As DR-C14, but worker 1 dies before the commit | ACCEPT | ACCEPT |
| DR-C17 | The DR-V1 proof and approval-A, with the action presented with its object members in another order | ACCEPT | ACCEPT |
| DR-C18 | As DR-C17, with an approval record whose `actionDigest` is over the presented bytes, not their RFC 8785 serialization | ACCEPT | REFUSE |
| DR-C19 | Control for DR-C20: an action with an array, its approval record (approval-C) and a proof over it, presented as approved | ACCEPT | ACCEPT |
| DR-C20 | As DR-C19, with the array presented in the other order | REFUSE | REFUSE |
| DR-C21 | The DR-V1 proof and approval-A, with the action presented with amount 501 | REFUSE | REFUSE |

No vector is NOT_REPRESENTABLE. DR-C9 and DR-C13 fail on purpose; see below.
DR-C14 to DR-C16 carry a third result, `executor`, and DR-C15 fails there on
purpose; see "Group `executor-retry`". DR-C17 to DR-C21 are the
group `action-representation`; see "Action digest correspondence" and
`integration/README.md`. DR-C17 was changed on 23 December 2026: in commit
4fa5720 it expected a refusal for a reordered object, which was wrong.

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

### Group `enforcement-points` (DR-C8 to DR-C13): one approval at two enforcement points

DR-C7 presents the same proof twice to one Verifier. These six vectors
present one proof (one approval, one `jti`) once at each of several
enforcement points. Each point is a separate instance of the reference
Verifier, built from the same enrollment record. They add no fixture: all six
reuse `proofs/v1.json`. They add no rule to the Verifier and no check to
`compose()`. They are one group in `vectors.json` (`"group":
"enforcement-points"`) and can be run alone; see "Running".

DR-C8 to DR-C11 present the proof at one point after the other. DR-C12 and
DR-C13 submit it to both points at the same moment.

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
| DR-C12 | A and B at the same moment, same `iss` and `aud`, one shared index behind one serializing authority | One submission is admitted, the other is refused with `JTI_REPLAY`. Which point wins is not determined and not recorded. One acceptance. Deployment `CONFORMANT`. |
| DR-C13 | A and B at the same moment, same `iss` and `aud`, independent indexes | Both submissions are admitted. Two acceptances of one `jti`. Deployment `NON_CONFORMANT` under Section 6.5. Both columns are recorded as `FAIL` for the second admission. |

DR-C9 and DR-C13 are not passes and must not be counted as passes. The
Verifier code is the same in all six vectors; only the state layout differs.
The `FAIL` belongs to the deployment layout, which is the one Section 6.5
forbids. In both, the composition also accepts the second time, because
`compose()` has no at-most-once check of its own: the double acceptance passes
straight through to the approval record.

DR-C10 and DR-C11 record which check refused: the `detail` is `AUD_MISMATCH`
for a point that is not the proof's audience and `ISS_MISMATCH` for a point of
another deployment. Section 3.13.4 requires both checks and does not order
them. A point that differs in both would be refused with `ISS_MISMATCH` by
this reference, because it happens to check `iss` first; no vector depends on
that order.

#### How DR-C12 and DR-C13 run

Each point runs in its own thread. A barrier releases both threads together.
A submission holds the lock of its point's index for the whole verification.
That lock stands for the serializing authority of Section 6.5. In DR-C12 the
two points share the index, so they share its state and its lock. In DR-C13
each point has its own state and its own lock.

The check is on counts, not on who wins. The results of a round are sorted,
admissions first, and compared with the expected results position by position.
Each vector runs 200 rounds on fresh state. The row records one round and
whether all rounds gave the same sorted result (`rounds.all_identical`). The
result file therefore does not change between runs.

In the result file each of these rows carries `enforcement_points` (the result
at every point), and DR-C8 and DR-C9 carry `deployment` (the number of
acceptances and `CONFORMANT` or `NON_CONFORMANT`). DR-C12 and DR-C13 carry
`outcomes` (the sorted results of one round) in place of per-point results,
plus `rounds` and `deployment`. In every row, `expected` is what -03 requires.

#### What these vectors do not show

- A vector can show that two points on one shared store accept at most once.
  It cannot show that a real deployment shares the store. DR-C8 and DR-C9 run
  the same Verifier; which of the two a deployment is depends on how it is
  built, and nothing on the wire tells a third party which one it is looking
  at.
- DR-C12 does not show that the reference Verifier is atomic on its own. It
  is not: it checks the `jti` and records the `jti` in separate steps with no
  transaction around them. The atomicity Section 3.10 requires is supplied in
  DR-C12 by the lock of the shared index. With the same shared state and no
  lock, two submissions at the same moment can both be admitted; a trial
  outside this set saw that in 1 round of 3000. So DR-C12 shows what a shared
  index with a serializing authority gives. It does not show that sharing
  state is enough, and it does not show that any implementation's store is
  transactional.
- DR-C12 and DR-C13 run two threads in one process on one machine. They do not
  exercise separate nodes, a network, a database, a failover or a restore
  (Section 6.5, rollback).
- 200 rounds with one result each time is not a proof that no interleaving
  admits twice. It is a repeated observation.
- The decision-receipt side's own at-most-once check stays outside the set. In
  DR-C9 it is the only check left that could refuse the second use, and these
  vectors do not run it.
- No independent run of DR-C8 to DR-C13 exists.

### Group `executor-retry` (DR-C14 to DR-C16): the party that applies the action

The vectors above test the Verifier. These three test the executor: the party
that applies the action after the Verifier has admitted the proof. The
question is whether a retry after a worker dies can apply the effect a second
time.

In each vector the reference Verifier admits the DR-V1 proof once, on fresh
state (`psea_verifier` and `composition` are ACCEPT, as in DR-V1). The
admitted job, the proof's `jti` and the action bytes, then goes to executor
worker 1, which is killed at a fixed point without acknowledging. The job is
delivered again to worker 2, which retries it. The proof is not presented to
the Verifier a second time; that would be DR-C7. The retry is the executor's
own redelivery of a job that was already admitted.

| Vector | How worker 1 writes | Where worker 1 dies | After worker 1 | Worker 2 | Effect applied | Result |
|---|---|---|---|---|---|---|
| DR-C14 | effect and jti record in one transaction | after the commit, before acknowledging | 1 effect, 1 record | finds the record, applies nothing, returns the stored outcome | once | `CONFORMANT` |
| DR-C15 | effect committed, record written in a separate step | between the two steps | 1 effect, 0 records | finds no record, applies the effect again | twice | `executor` **FAIL**, `NON_CONFORMANT` |
| DR-C16 | effect and jti record in one transaction | before the commit | 0 effects, 0 records | finds no record, applies it once | once | `CONFORMANT` |

DR-C15 is the negative control. It is not a pass and must not be counted as
one. The `executor` column holds the requirement (the effect applied once);
the observed result is `APPLIED_TWICE`.

Where the requirement comes from: draft-yossif-psea-03 states none for the
party that applies the effect. Section 3.10 requires the Verifier to finalize
each `jti` exactly once, and Section 6.8.4 states that a proof does not
establish that the signature preceded the effect. The expected results of this group were stated in
`vectors.json` before the run. In DR-C15 the Verifier admits the proof once,
as Section 3.10 requires, and the effect is still applied twice.

#### How DR-C14 to DR-C16 run

Each worker is a separate process running `executor.py` on one SQLite file in
a fresh temporary directory. The file has two tables: `effects`, one ledger
entry per application of the transfer, and `records`, the record of the
`jti` with the stored outcome. A worker that dies kills its own process at the
crash point (SIGKILL where the platform has it), so nothing it left
uncommitted is committed, and SQLite rolls the open transaction back when the
next process opens the file. Worker 2 never crashes.

The row records worker 1's mode and crash point, the counts for the `jti`
after each worker (`state_after_worker_1` with its expected value,
`state_after_worker_2`), what worker 2 did (`worker_2`), how many times the
effect was applied (`executor`), and `executor_result`. Each vector runs 10
rounds on fresh state; `rounds.all_identical` says whether every round gave
the same result.

#### What these vectors do not show

- One SQLite file on one machine. No separate nodes, no network, no message
  queue, no database server, no replication or failover.
- The worker dies at three fixed points. Other crash points, a crash of
  worker 2, two workers running at the same moment, and lost or torn writes
  are not tested.
- The ledger is a table in the same file as the record. An effect outside
  that transaction (a call to another system) cannot be committed atomically
  with the record this way; DR-C15 is the shape that case takes.
- A record keyed by `jti` and a stored outcome are one way to meet the
  requirement. These vectors do not show it is the only way.
- No independent run of DR-C14 to DR-C16 exists.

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
- `action/action-other-serialization.json` and
  `approval/approval-B-other-serialization.json`: the DR-C17 and DR-C18
  inputs, written by `integration.py` from `action/action.json` and
  `approval/approval-A.json`. The action file is deliberately not RFC 8785
  canonical.
- `action/action-array.json`, `approval/approval-C-array.json` and
  `proofs/v-array.json`: the DR-C19 and DR-C20 inputs, signed once by
  `gen_array.py` with the committed test key. `gen_array.py` refuses to run
  if they exist.
- `action/action-array-reordered.json` and
  `action/action-semantic-change.json`: the presented actions of DR-C20 and
  DR-C21, written by `integration.py`.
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

SHA-256 over the RFC 8785 serialization of the action as presented must equal
the approval `actionDigest` and must equal the decoded `psea_payload_hash`.
The composition parses the presented action and serializes it under RFC 8785
before hashing; it never hashes the presented bytes as they are. Object member
order therefore does not change the result, and array order does. The values
are compared as octets: `actionDigest` is hex, `psea_payload_hash` is standard
base64 with padding. Exercised by DR-C6 and DR-C17 to DR-C21.

Decision receipts -05 hashes the action bytes as supplied (Section 3.2,
step 10). Deriving them under RFC 8785 is a requirement of this composition,
not of either document; see `integration/README.md`, "Action identity".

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
| DR-C12 | PSEA verifier at the point that did not win | `JTI_REPLAY` (the other point accepted) |
| DR-C13 | nobody | accepted at both points; deployment non-conformant under Section 6.5 |
| DR-C14 to DR-C16 | nobody | admitted once; these vectors test the executor after admission |
| DR-C18 | composition check | `action_digest_mismatch` |
| DR-C20 | PSEA verifier | `DIGEST_MISMATCH` (array order) |
| DR-C21 | PSEA verifier | `DIGEST_MISMATCH` (amount) |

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
- Not covered: DR-C8 to DR-C21. They were added after this run.

## Integration test with the decision-receipts side

`integration/` holds the PSEA side of the integration test proposed on the
RATS list on 10 November 2026: the contract, the cases, the inputs with the
SHA-256 of their exact bytes (`integration/handoff.json`), and the exact
token bytes (`integration/tokens/`). The decision-receipts side has not run
it yet.

## Out of scope

- Outcome receipts and the decision receipt itself, including the citation of
  the PSEA token in `inputSnapshot`. `integration/README.md` states what the
  decision-receipts side is asked to show.
- The decision-receipt side's at-most-once check.
- The enrollment ceremony, and whether the enrolled subject is a specific
  person. PSEA -03 does not, by itself, prove a specific human identity.

## Running

Python 3.12 and the one pinned dependency (`cryptography==49.0.0`):

```
python3 -m pip install -r conformance/requirements.txt
cd conformance/composition/decision-receipts
python3 run.py --check
( cd results && sha256sum -c dr-results.sha256 )
```

On macOS use `shasum -a 256 -c dr-results.sha256`.

`run.py` prints the result JSON on standard output and writes no file. The
recorded result is `results/dr-results.json`. `run.py --check` exits non-zero
if the result differs from it. It exits zero with DR-C9, DR-C13 and DR-C15
recorded as `FAIL`, because that is the recorded result.

To run only the `enforcement-points` group (DR-C8 to DR-C13):

```
python3 run.py --group enforcement-points --check
```

To run only DR-C17 to DR-C21, and to check the integration inputs:

```
python3 run.py --group action-representation --check
python3 integration.py --check
```

To run only the `executor-retry` group (DR-C14 to DR-C16):

```
python3 run.py --group executor-retry --check
```

It starts `executor.py` as a separate process for each worker and uses only
the Python standard library besides the harness itself. The run takes some
seconds, mostly process start-up.

With `--group`, `--check` compares those rows with the same rows of
`results/dr-results.json`. `gen.py` produced the fixtures once. It refuses to
run while `keys/test-es256.jwk` exists, because ECDSA signatures are
randomized and regenerating would replace every proof.

Status: one independent cross-run recorded for DR-V1 to DR-C7; see
"Independent runs" above. None for DR-C8 to DR-C21.
