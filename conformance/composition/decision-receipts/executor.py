"""One executor worker for the group "executor-retry" (DR-C14 to DR-C16).

The executor is the party that applies an action after the Verifier has
admitted its proof.  It is not the Verifier.  run.py starts this file as a
separate process for each worker, so that a worker that dies is a process
that really ends, with whatever it had not committed still open.

  python3 executor.py DB JTI ACTION MODE CRASH

  DB      SQLite file prepared by run.py (tables "effects" and "records")
  JTI     jti of the admitted proof
  ACTION  path of the action bytes
  MODE    one-transaction   the effect and the record of the jti are
                            written in one transaction
          separate-steps    the effect is committed, then the record is
                            written in a second step
  CRASH   none | before-commit | after-commit | between-effect-and-record

A worker that finishes prints one JSON line (its acknowledgement) on
standard output.  A worker that dies prints nothing: it is killed at the
crash point without committing, closing the database or acknowledging.

Only the Python standard library is used.  The store is a SQLite file in
its default rollback-journal mode, so a transaction left open by a killed
process is rolled back when the next worker opens the file.
"""
import json, os, signal, sqlite3, sys


def die():
    if hasattr(signal, "SIGKILL"):
        os.kill(os.getpid(), signal.SIGKILL)
    os._exit(137)


def connect(db):
    con = sqlite3.connect(db, isolation_level=None)
    con.execute("PRAGMA synchronous=FULL")
    return con


def stored(con, jti):
    row = con.execute("SELECT outcome FROM records WHERE jti = ?", (jti,)).fetchone()
    return None if row is None else json.loads(row[0])


def apply_effect(con, jti, action):
    """The effect: one ledger entry for the transfer.  The ledger does not
    deduplicate; the jti column is kept only so that the run can count the
    entries made for this proof."""
    cur = con.execute(
        "INSERT INTO effects (jti, operation, target, amount) VALUES (?, ?, ?, ?)",
        (jti, action["operation"], action["target"], action["amount"]))
    return {"entry": cur.lastrowid, "operation": action["operation"],
            "target": action["target"], "amount": action["amount"]}


def write_record(con, jti, outcome):
    con.execute("INSERT INTO records (jti, outcome) VALUES (?, ?)",
                (jti, json.dumps(outcome, sort_keys=True)))


def ack(worker_action, outcome):
    sys.stdout.write(json.dumps({"worker_action": worker_action,
                                 "outcome": outcome}, sort_keys=True) + "\n")


def one_transaction(con, jti, action, crash):
    con.execute("BEGIN IMMEDIATE")
    found = stored(con, jti)
    if found is not None:
        con.execute("COMMIT")
        return ack("RETURNED_STORED_OUTCOME", found)
    outcome = apply_effect(con, jti, action)
    write_record(con, jti, outcome)
    if crash == "before-commit":
        die()
    con.execute("COMMIT")
    if crash == "after-commit":
        die()
    ack("APPLIED", outcome)


def separate_steps(con, jti, action, crash):
    con.execute("BEGIN IMMEDIATE")
    found = stored(con, jti)
    con.execute("COMMIT")
    if found is not None:
        return ack("RETURNED_STORED_OUTCOME", found)
    con.execute("BEGIN IMMEDIATE")
    outcome = apply_effect(con, jti, action)
    con.execute("COMMIT")
    if crash == "between-effect-and-record":
        die()
    con.execute("BEGIN IMMEDIATE")
    write_record(con, jti, outcome)
    con.execute("COMMIT")
    if crash == "after-commit":
        die()
    ack("APPLIED", outcome)


def main():
    db, jti, action_path, mode, crash = sys.argv[1:6]
    with open(action_path, "rb") as fh:
        action = json.loads(fh.read())
    con = connect(db)
    if mode == "one-transaction":
        one_transaction(con, jti, action, crash)
    elif mode == "separate-steps":
        separate_steps(con, jti, action, crash)
    else:
        sys.exit("unknown mode " + mode)
    con.close()


if __name__ == "__main__":
    main()
