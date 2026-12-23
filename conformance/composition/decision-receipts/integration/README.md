# Integration test: a PSEA proof inside a decision receipt

This is the PSEA side of the integration test proposed by Kayode Elekula on
the RATS list on 10 November 2026, with the decision-receipts side of
draft-gruszka-audit-decision-receipts. It reuses the vectors of this set and
adds five (DR-C17 to DR-C21). It is not a normative part of either document.

## Scope

The scope is the boundary and the seven cases in Kayode's message of
10 November 2026
(<https://mailarchive.ietf.org/arch/msg/rats/2dW7QF14pGLPthfGKDPuxJzMt5s/>),
accepted the same day
(<https://mailarchive.ietf.org/arch/msg/rats/wrdgRHUHawIAZTNb_apaugW4sQI/>):

> Enrollment and identity binding -> PSEA proof -> Verifier appraisal ->
> approval-record correlation -> Decision Receipt validation -> relying-party
> authorisation and single-use consumption.

and a downstream outcome receipt. The PSEA side (enrollment records, proofs,
negative cases) is here. The decision receipt and the outcome receipt are
on the decision-receipts side.

## Who supplies what

| Side | Supplies | Where |
|---|---|---|
| PSEA | Action bytes, enrollment records, approval records, PSEA proofs as exact compact JWS bytes | `../action/`, `../enrollment/`, `../approval/`, `tokens/` |
| PSEA | For each vector: the PSEA Verifier result and the composition result | `../results/dr-results.json` |
| PSEA | For each case: the input files, the SHA-256 of their exact bytes, the recorded PSEA-side result | `handoff.json` |
| Decision receipts | For each case: the decision receipt or receipts built from those inputs under its current revision, its consumption state, and the result | to be supplied |
| Decision receipts | For case 1 an outcome receipt; for case 7 the outcome receipts that must fail | to be supplied |

The correlation is `jti` of the proof equals `approvalId` of the approval
record. A decision receipt cites the approval record and the PSEA token in
`inputSnapshot`.

## Action identity

Both sides derive the identity of an action the same way: SHA-256 over the
RFC 8785 (JCS) serialization of the action, before any digest is computed or
compared. -03 Section 2 already requires this for `psea_payload_hash`.
draft-gruszka-audit-decision-receipts-05 hashes the action bytes as supplied
(Section 3.2, step 10) and does not prescribe JCS for them, so for this test
it is a requirement of the composition, stated here, and not a property
either document gives on its own.

- Object member order does not change the identity. RFC 8785 sorts members.
- Array order and values do. RFC 8785 keeps array order, so a reordered
  array is another action.
- The rule covers action identity only. The compact JWS and the signed
  decision receipt payload are still verified over their exact received
  bytes.

Kayode Elekula pointed this out on the RATS list on 23 December 2026
(message-id
`CANjsqsgV92vJwcOjxC=GTu+it0v5tSWzqPwrrKUPU-oRgTtHOg@mail.gmail.com`). In
commit 4fa5720 the composition compared the presented bytes, and DR-C17
expected a refusal for a reordered object. That was wrong and is corrected.

## The four digests

`handoff.json` keeps these apart. They are four commitments, not one.

| Digest | Over | Form |
|---|---|---|
| `psea_payload_hash` | RFC 8785 action bytes | standard base64 with padding, inside the signed token |
| `actionDigest` | RFC 8785 action bytes, as the approval record states them | hex |
| approval record digest | the exact bytes of the approval record file | hex |
| PSEA token digest | the exact compact JWS bytes of the `.jws` file (ASCII, no trailing newline) | hex |

A digest in `inputSnapshot` commits to bytes. It does not show that the proof
is valid. Whoever relies on the token verifies it against the enrollment
record, at the time `verify_at` in `handoff.json`.

Equality, DR-V1: SHA-256 of `../action/action.json` is
`c4edf63992f8497519a4296d3559c37077f7abb3f6951985f82af7a510de902f`, which is
`xO32OZL4SXUZpCltNVnDcHf3q7P2lRmF+Cr3pRDekC8=` in standard base64. The
`actionDigest` of `approval-A.json` and the `psea_payload_hash` of the DR-V1
token are both these octets.

## The cases

| Case | Vectors | PSEA Verifier | Composition | Asked of the decision-receipts side |
|---|---|---|---|---|
| 1 valid binding | DR-V1 | ACCEPT | ACCEPT | one decision that allows the action, citing approval-A and the token; one outcome receipt referencing it |
| 2 subject mismatch | DR-C1 | ACCEPT | REFUSE | no allowing decision |
| 3 enrollment substitution or lifecycle | DR-C2, DR-C3, DR-C4 | REFUSE | REFUSE | no allowing decision |
| 4 approval-event mismatch | DR-C5 | ACCEPT | REFUSE | no allowing decision |
| 5 action-representation mismatch | DR-C6, DR-C17 to DR-C21 | C17, C18, C19 ACCEPT; C6, C20, C21 REFUSE | C17, C19 ACCEPT; the rest REFUSE | an allowing decision for C17 and C19 only |
| 6 replay or duplicate consumption | DR-C7, C8, C9, C12, C13 | C9 and C13 ACCEPT twice | C9 and C13 ACCEPT twice | at most one allowing decision for approval-A |
| 7 outcome-binding failure | none | | | outcome receipts naming another decision, action or executor fail |

Case 2 is the one where the PSEA Verifier alone accepts. In -03
`psea_user_hash` is OPTIONAL and N3 is a declared failure of the main suite,
so the refusal has to come from the enrollment record that maps the key to
`principal.id`. DR-C1 shows that refusal and where it comes from.

Case 6: in DR-C9 and DR-C13 two enforcement points keep separate `jti`
state, a layout -03 Section 6.5 forbids, and the proof is admitted twice.
The decision-receipts side's consumption check, keyed by approvalId,
actionDigest and session, is then the only control left. Whether it refuses
the second use is what the case tests on that side.

Case 7 is on the decision-receipts side only. The PSEA side supplies the
DR-V1 inputs and nothing else.

### Case 5: action representation

| Vector | Presented action | Approval record | PSEA Verifier | Composition |
|---|---|---|---|---|
| DR-C6 | the DR-V1 action | approval-A; the proof is over amount 501 | REFUSE | REFUSE |
| DR-C17 | the DR-V1 action, object members in another order | approval-A | ACCEPT | ACCEPT |
| DR-C18 | as DR-C17 | approval-B, `actionDigest` over the presented bytes, not their JCS form | ACCEPT | REFUSE |
| DR-C19 | an action with an array, as approved | approval-C | ACCEPT | ACCEPT |
| DR-C20 | as DR-C19, array in the other order | approval-C | REFUSE | REFUSE |
| DR-C21 | the DR-V1 action with amount 501 | approval-A | REFUSE | REFUSE |

DR-C17 is the same action in other bytes, and it is accepted. DR-C18 is a
record that does not follow the action-identity rule; it is refused.
DR-C19 is the control for DR-C20: it shows the array proof and record are
valid, so the refusal in DR-C20 comes from the array order. In DR-C21 the
proof and the record agree with each other and the action at the relying
party does not. The inputs of DR-C19 and DR-C20 were signed once by
`../gen_array.py` with the set's test key.

## Pass and fail

A case passes when every vector's PSEA-side result equals the result
recorded in `../results/dr-results.json` and the decision-receipts side's
result equals what the table asks of it. A case fails if any allowing
decision appears where none is asked for, or if case 6 gives more than one
allowing decision for approval-A.

Status: PSEA side built and recorded. Decision-receipts side not yet run.
The test is not complete until it is.

## What this test does not show

- Who the person is. The enrollment record is a test fixture. -03 leaves the
  enrollment ceremony out of scope (Section 3.13.3), and `psea_user_hash` is
  OPTIONAL. Equal identifiers are not proof of a natural person.
- A substituted enrollment. If the enrollment record itself is replaced, for
  example another key enrolled under `alice`, every check here passes. DR-C4
  tests a proof signed by a key that is not the enrolled one; it cannot
  detect a wrong enrollment. That is the open problem of
  draft-yossif-enrollment-problem.
- UV anchoring. The fixtures carry no UV-enforcement property and the
  Verifier runs with `high_assurance=False`.
- Ordering. A proof does not show that the signature preceded the effect
  (-03 Section 6.8.4; N11 is a declared failure). No vector tests the time
  relation between `iat`/`exp`, `approvedAt`/`validUntil`, the decision time
  and the execution time.
- Durable or distributed consumption. The PSEA side's replay state is one
  process. DR-C12 and DR-C13 are threads in one process; DR-C14 to DR-C16
  use one SQLite file.
- The main-suite failures. N3, M1 and N11 stay declared failures. DR-C1
  shows where the composition catches the N3 class; it does not make the
  PSEA Verifier catch it.
- The receipt side's current revision. The set was built against -05 field
  names. Whether approval-A is a valid record under the current revision is
  for that side to say.
- A second implementation of the PSEA side for DR-C8 to DR-C21. The one
  independent run recorded covers DR-V1 to DR-C7 (`../README.md`,
  "Independent runs").

## Running

From `conformance/composition/decision-receipts`:

```
python3 run.py --check
python3 integration.py --check
( cd results && shasum -a 256 -c dr-results.sha256 )
```

`integration.py` writes `handoff.json`, `tokens/`, and the unsigned
action-representation fixtures (the reordered, array-reordered and changed
actions, and approval-B) from the committed files; nothing is signed, so the
output does not change between runs. `--check` compares and writes nothing.
