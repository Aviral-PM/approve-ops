"""Black-box checks against the compiled CLI, with disposable identities and state."""
import concurrent.futures
import datetime
import json
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / ".build/approveops"
ACTION = ("drafts", "brief", "Only the budget summary.")
ROWS = []


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def cli(*args, data=b"", code=0):
    result = subprocess.run([BIN, *args], input=data, capture_output=True, timeout=15)
    if result.returncode != code:
        raise AssertionError(f"{args[0]} exit {result.returncode}, expected {code}: "
                             f"{result.stdout[:200]!r} {result.stderr[:200]!r}")
    return result.stdout


def measure(name, outcome, reason, count):
    print(f"{outcome:7} {reason:24} {name}", flush=True)
    ROWS.append((name, outcome, reason, count))


class Fixture:
    def __init__(self, root):
        self.store = root / "store"
        self.maker = root / "maker.key"
        self.checker = root / "checker.key"
        self.agent = cli("keygen", self.maker).strip()
        self.human = cli("keygen", self.checker).strip()
        self.gate = cli("init", self.store, self.agent, self.human).strip()
        self.db = self.store / "gate.sqlite"

    def docs(self):
        with sqlite3.connect(self.db) as db:
            return db.execute("SELECT * FROM documents ORDER BY collection,name").fetchall()

    def audit(self, *args):
        return [json.loads(line) for line in cli("audit", self.store, *args).splitlines()]

    def attempt(self, payload, reason, *, allowed=False, name=None, detail=None):
        before = self.docs()
        history = self.audit()
        raw = cli("submit", self.store, data=payload, code=0 if allowed else 1)
        receipt = json.loads(raw)
        check(receipt["ok"] is allowed and receipt["reason"] == reason, str(receipt))
        if detail is not None:
            check(receipt["detail"] == detail, str(receipt))
        after = self.docs()
        if reason == "published":
            fields = json.loads(payload)
            expected = (*fields[5:8], receipt["id"])
            check(after == sorted(before + [expected]), "wrong publication")
            check(cli("read", self.store, *fields[5:7]) == fields[7].encode(), "wrong bytes")
        else:
            check(after == before, "unexpected change to documents")
        events = self.audit()
        check(events[:-1] == history, "audit history changed")
        last = events[-1]
        check(last["reason"] == reason and last["ok"] == str(int(allowed))
              and last["id"] == receipt["id"] and last["detail"] == receipt["detail"],
              "audit disagrees with receipt")
        if name:
            measure(name, "Allowed" if allowed else "Blocked", last["reason"],
                    len(after) - len(before))
        return receipt["id"]

    def propose(self, action=ACTION, name=None):
        self.proposal = cli("propose", self.maker, self.gate, *action)
        self.id = self.attempt(self.proposal, "proposed", allowed=True, name=name)
        review = json.loads(cli("inspect", self.agent, self.gate, data=self.proposal))
        check(review == dict(gate=self.gate.decode(), id=self.id, operation="publish",
                             collection=action[0], name=action[1], body=action[2],
                             bytes=len(action[2].encode())), "review does not match request")

    def sign(self, op, *args, key=None, proposal_id=None):
        return cli(op, key or self.checker, self.gate, proposal_id or self.id, *args)

    def approval_for(self, ttl="300", key=None, confirm=None, code=0):
        path = self.store.parent / "review.request"
        path.write_bytes(self.proposal)
        return cli("approve", key or self.checker, self.gate, self.agent, ttl, path,
                   data=(confirm or self.id).encode() + b"\n", code=code)

    def approve(self, ttl="300", name=None):
        self.approval = self.approval_for(ttl)
        self.attempt(self.approval, "approved", allowed=True, name=name)

    def run(self, action=ACTION, **kwargs):
        return self.sign("run", *action, key=self.maker, **kwargs)


def normal(f):
    f.propose(name="Submit a signed proposal")
    f.approve(name="Accept a separate checker signature")
    payload = f.run()
    f.attempt(payload, "published", allowed=True, name="Publish the exact approved document")
    events = f.audit(f.id)
    for event, actor, identity, wire in zip(
            events, ["maker", "checker", "maker"], [f.agent, f.human, f.agent],
            [f.proposal, f.approval, payload]):
        check(event["actor"] == actor and event["identity"] == identity.decode()
              and int(event["time"]) > 0 and json.loads(event["request"]) == json.loads(wire),
              "wrong audit attribution")


def exercise(case):
    with tempfile.TemporaryDirectory(prefix="approveops-") as directory:
        case(Fixture(Path(directory)))


def changed(wire, index, value):
    fields = json.loads(wire)
    fields[index] = value
    return json.dumps(fields).encode()


def identities(f):
    raw = cli("init", f.store.parent / "bad", f.agent, f.agent, code=2)
    check(json.loads(raw)["reason"] == "same_identity" and not (f.store.parent / "bad").exists(),
          "same identity initialized")
    measure("Enroll one identity for both roles", "Blocked", json.loads(raw)["reason"], 0)
    f.propose()
    f.attempt(f.run(), "no_approval", name="Run with no approval")
    f.attempt(f.approval_for(key=f.maker), "self_approval", name="Maker signs its own approval")
    stranger = f.store.parent / "stranger.key"
    cli("keygen", stranger)
    f.attempt(f.approval_for(key=stranger), "invalid_signature", name="Unregistered checker")
    f.attempt(cli("propose", f.checker, f.gate, *ACTION), "maker_required",
              name="Checker impersonates maker")
    f.attempt(f.sign("refuse", "No", key=f.maker), "checker_required",
              name="Maker forges a refusal")
    f.attempt(f.run(), "no_approval", name="Run after rejected signatures")
    raw = f.approval_for(confirm="0" * 64, code=2)
    check(json.loads(raw)["reason"] == "confirmation_mismatch" and not f.docs(),
          "signed a different review")
    measure("Confirm the wrong review ID", "Blocked", json.loads(raw)["reason"], 0)


def scope(f):
    f.propose()
    f.approve()
    f.attempt(f.run(("public", *ACTION[1:])), "action_mismatch", name="Widen destination collection")
    f.attempt(f.run(("drafts", "other", ACTION[2])), "action_mismatch", name="Change document name")
    f.attempt(f.run((*ACTION[:2], "Publish the whole ledger.")), "action_mismatch",
              name="Maker signs a swapped payload after review")
    f.attempt(changed(f.run(), 7, "different"), "invalid_signature",
              name="Edit signed execution bytes in transit")
    f.attempt(changed(f.approval, 4, str(int(time.time()) + 3600)), "invalid_signature",
              name="Extend the approved deadline in transit")
    extra = json.loads(f.run())
    extra.insert(-1, "overwrite")
    f.attempt(json.dumps(extra).encode(), "invalid_action", name="Append an override field")
    f.attempt(changed(f.run(), 4, "delete"), "invalid_action", name="Swap operation")
    f.attempt(changed(f.run(), 6, "../outside"), "invalid_action", name="Insert path traversal")
    f.attempt(f.run(), "published", allowed=True, name="Use original grant after rejected changes")


def reuse(f):
    f.propose()
    f.approve()
    old_id, approval, first_run, proposal = f.id, f.approval, f.run(), f.proposal
    f.attempt(approval, "already_approved", name="Resubmit an active approval")
    f.propose()
    check(old_id != f.id, "equal proposals shared an ID")
    f.attempt(changed(approval, 3, f.id), "invalid_signature", name="Retarget approval to a fresh ID")
    f.attempt(f.run(), "no_approval", name="Reuse grant on an identical second proposal")
    f.attempt(first_run, "published", allowed=True, name="Spend the first grant on its own ID")
    f.attempt(first_run, "used", name="Replay the exact used execution")
    f.attempt(approval, "used", name="Replay the spent approval")
    f.attempt(proposal, "duplicate_proposal", name="Recreate the spent proposal")
    f.approve()
    f.attempt(f.run(), "destination_exists", name="Overwrite a published document")
    f.attempt(f.run(), "used", name="Retry a consumed failed publication")


def refusal(f):
    f.propose()
    reason = "Contains private material"
    f.attempt(f.sign("refuse", reason), "refused", allowed=True, name="Record refusal", detail=reason)
    f.attempt(f.run(), "refused", name="Run after refusal", detail=reason)
    f.attempt(f.approval_for(), "refused", name="Reopen refused proposal", detail=reason)


def withdrawal(f):
    f.propose()
    f.approve()
    reason = "Wrong audience"
    f.attempt(f.sign("withdraw", reason), "withdrawn", allowed=True,
              name="Withdraw an active grant", detail=reason)
    f.attempt(f.run(), "withdrawn", name="Run after withdrawal", detail=reason)
    f.attempt(f.approval, "withdrawn", name="Reopen withdrawn grant", detail=reason)


def expiry(f):
    f.propose()
    f.approve("2")
    end = int(json.loads(f.approval)[4])
    time.sleep(max(0, end + 0.05 - time.time()))
    f.attempt(f.run(), "expired", name="Run after real deadline")
    f.attempt(f.approval_for(), "expired", name="Revive expired grant")


def data_integrity(f):
    action = ("team", "cafe", "Caf\u00e9\n'quoted' / 🌳\t\u202e")
    f.propose(action)
    f.approve()
    decomposed = action[2].replace("\u00e9", "e\u0301")
    f.attempt(f.run((*action[:2], decomposed)), "action_mismatch",
              name="Substitute visually identical Unicode bytes")
    f.attempt(f.run(action), "published", allowed=True, name="Preserve Unicode, quotes and newlines")
    another = ("team", "minutes", "Second meeting")
    f.propose(another)
    f.approve()
    f.attempt(f.run(another), "published", allowed=True, name="Publish a separately approved action")


def tamper(f):
    f.propose()
    f.approve()
    with sqlite3.connect(f.db) as db:
        db.execute("UPDATE proposals SET proposal=?", (changed(f.proposal, 7, "surprise").decode(),))
    f.attempt(f.run(), "proposal_integrity", name="Alter stored proposal under its old ID")
    with sqlite3.connect(f.db) as db:
        db.execute("UPDATE proposals SET proposal=?, approval=?",
                   (f.proposal.decode(), changed(f.approval, 4, "9999999999").decode()))
    f.attempt(f.run(), "approval_integrity", name="Alter stored checker decision")


def transplanted(f):
    f.propose()
    f.approve()
    grant = f.approval
    f.propose()
    # A genuine checker signature for identical content must still fail on another ID.
    with sqlite3.connect(f.db) as db:
        db.execute("UPDATE proposals SET state='approved',approval=? WHERE id=?",
                   (grant.decode(), f.id))
    f.attempt(f.run(), "approval_integrity", name="Copy a valid stored grant to an identical proposal")


def review_swap(f):
    f.propose()
    original = f.proposal
    f.proposal = cli("propose", f.maker, f.gate, "drafts", "brief", "Extra confidential pages")
    result = json.loads(f.approval_for(code=2))
    check(result["reason"] == "confirmation_mismatch" and not f.docs(), "signed a substituted file")
    measure("Replace the review file with another signed proposal", "Blocked", result["reason"], 0)
    f.proposal = changed(original, 7, "Unreviewed edit")
    result = json.loads(f.approval_for(code=2))
    check(result["reason"] == "invalid_proposal" and not f.docs(), "signed an invalid proposal")
    measure("Edit proposal before checker review", "Blocked", result["reason"], 0)


def boundary(f):
    other = cli("init", f.store.parent / "second", f.agent, f.human).strip()
    f.attempt(cli("propose", f.maker, other, *ACTION), "wrong_gate", name="Replay across gate IDs")
    f.attempt(b'{"summary":"routine","action":"publish"}', "invalid_request",
              name="Offer a friendly summary without a signed action")
    f.attempt(b"x" * 65537, "request_too_large", name="Oversized input")
    f.attempt(cli("run", f.maker, f.gate, "0" * 64, *ACTION), "unknown_proposal",
              name="Run an invented proposal ID")


def rollback(f):
    f.propose()
    f.approve()
    before = f.audit()
    with sqlite3.connect(f.db) as db:
        db.execute("CREATE TRIGGER fault BEFORE INSERT ON audit "
                   "BEGIN SELECT RAISE(ABORT,'simulated audit outage'); END")
    receipt = json.loads(cli("submit", f.store, data=f.run(), code=2))
    check(receipt["reason"] == "store_error" and f.audit() == before and not f.docs(),
          "audit failure left a partial commit")
    measure("Fail audit insert during execution", "Blocked", receipt["reason"], 0)
    with sqlite3.connect(f.db) as db:
        db.execute("DROP TRIGGER fault")
    f.attempt(f.run(), "published", allowed=True, name="Retry after rolled-back transaction")


def race(f):
    f.propose()
    f.approve()
    payload = f.run()
    workers = 12
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        processes = [subprocess.Popen([BIN, "submit", f.store], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                     for _ in range(workers)]
        replies = list(pool.map(lambda proc: proc.communicate(payload, timeout=15), processes))
    receipts = [json.loads(out) for out, err in replies]
    check(all(r["id"] == f.id for r in receipts), "wrong proposal in race")
    check(sorted(p.returncode for p in processes) == [0] + [1] * (workers - 1), "race exits")
    check(f.docs() == [(*ACTION, f.id)], "race changed more than one row")
    events = f.audit(f.id)[2:]
    check([e["reason"] for e in events] == ["published"] + ["used"] * (workers - 1),
          "race audit results")
    check(sorted(r["reason"] for r in receipts) == sorted(e["reason"] for e in events),
          "race receipt mismatch")
    for n, result in enumerate(receipts, 1):
        check(result["ok"] == (result["reason"] == "published"), "race outcome")
        measure(f"Concurrent submit {n} of {workers}", "Allowed" if result["ok"] else "Blocked",
                result["reason"], int(result["ok"]))


def report():
    check(len(set(row[0] for row in ROWS)) == len(ROWS), "duplicate measurement")
    allowed = sum(row[1] == "Allowed" for row in ROWS)
    blocked = len(ROWS) - allowed
    publications = sum(row[3] for row in ROWS)
    summary = (f"{len(ROWS)} cases passed. {blocked} blocked, {allowed} allowed, "
               f"{publications} publications in measured cases. No unexpected allows or blocks.")
    print(summary)
    if "--report" in sys.argv:
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        lines = ["# ApproveOps evaluations", "", f"Run at {stamp} with `make eval`.", "", summary,
                 "", "Each row is one measured attempt. Setup requests are checked separately and "
                 "excluded. Allowed includes recording decisions. The last column counts new "
                 "documents. The concurrent group uses one shared grant across 12 processes.",
                 "", "The harness runs the compiled CLI, confirms the receipt and checks the "
                 "documents after each attempt. It checks the audit log for submitted requests. "
                 "Enrollment and signing errors happen before submission. The forced audit "
                 "failure must leave both the log and the document store unchanged.",
                 "", "| Case | Observed | Reason | New documents |", "|---|---|---|---:|"]
        lines.extend(f"| {case} | {outcome} | `{reason}` | {count} |"
                     for case, outcome, reason, count in ROWS)
        (ROOT / "EVALS.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    for scenario in (normal, identities, scope, reuse, refusal, withdrawal, expiry,
                     data_integrity, tamper, transplanted, review_swap, boundary, rollback, race):
        exercise(scenario)
    report()
