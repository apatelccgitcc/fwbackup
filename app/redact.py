"""Remove secrets from change data that was saved before secrets were filtered out.

Older versions could store private keys (for example a RED device's Certificate/Key) in a run's
saved changes and in the saved HTML report. This runs at startup, rewrites any affected run and
report without them, and does nothing once everything is clean.
"""
import json
import logging

from . import config, db
from .normalize import is_secret

log = logging.getLogger("fwbackup")


def scrub_changes(changes):
    """Return (clean_changes, removed_count)."""
    out, removed = [], 0
    for c in changes:
        fields = [f for f in c.get("fields", []) if not (is_secret(f["field"], f.get("old"))
                                                          or is_secret(f["field"], f.get("new")))]
        summary = [s for s in c.get("summary", []) if not is_secret(s[0], s[1])]
        removed += (len(c.get("fields", [])) - len(fields)) + (len(c.get("summary", [])) - len(summary))
        if c.get("kind") == "modified" and c.get("fields") and not fields:
            removed += 1
            continue                      # the only change was to a secret
        out.append({**c, "fields": fields, "summary": summary})
    return out, removed


def scrub_stored_runs():
    from . import report
    dirty_runs = set()
    for r in db.q("SELECT rowid AS rid, run_id, changes_json FROM run_results WHERE changes_json IS NOT NULL"):
        try:
            changes = json.loads(r["changes_json"] or "[]")
        except ValueError:
            continue
        clean, removed = scrub_changes(changes)
        if not removed:
            continue
        with db.tx() as c:
            c.execute("UPDATE run_results SET changes_json=?, change_count=?, review_count=? WHERE rowid=?",
                      (db.dumps(clean), len(clean), sum(1 for x in clean if x.get("review")), r["rid"]))
        dirty_runs.add(r["run_id"])
    for run_id in sorted(dirty_runs):
        run = db.q1("SELECT * FROM runs WHERE id=?", (run_id,))
        if not run or not run["report_path"]:
            continue
        try:
            notes = json.loads(run["summary_json"] or "{}").get("notes", [])
            rep = report.build(run_id, notes)
            (config.DATA_DIR / run["report_path"]).write_text(rep["html"], encoding="utf-8")
        except Exception:
            log.exception("Could not rebuild report for run %s; deleting it instead", run_id)
            (config.DATA_DIR / run["report_path"]).unlink(missing_ok=True)
            with db.tx() as c:
                c.execute("UPDATE runs SET report_path=NULL WHERE id=?", (run_id,))
    if dirty_runs:
        log.warning("Removed secrets from %d saved run report(s): %s", len(dirty_runs), sorted(dirty_runs))
    return sorted(dirty_runs)
