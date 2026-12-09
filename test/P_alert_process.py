# -*- coding: utf-8 -*-
"""
Pull one alert's process detail from SentinelOne and store it in Swimlane.

A Swimlane Python task. One alert, four calls at most, nothing else.

Why this is its own script rather than another mode on the poll: the
poll reads the application's field definitions, its selection options
and its date fields before it places anything, which is sensible for a
window of alerts and is most of a thirty-second budget when the job is
one record. This connects, fetches, writes and returns.

Where the detail comes from: the console's Raw Data tab is an OCSF
document, not the unified alert, and the process block lives under
evidences[].process. The unified alert does not carry it - uid, tags
and indicators are all undefined on UnifiedAlert, which is how three
runs were spent learning that the tree is not there.

    alert(id:) { rawData }

returns the OCSF record for one alert. That is one call, which is
affordable for a single alert and is exactly what is not affordable
for a hundred of them, per page, every two minutes.

----------------------------------------------------------------------
Inputs

  swimlane_user          required
  swimlane_pwd           required
  sentinelone_api_token  required
  s1_console_url         required   e.g. https://your-tenant.sentinelone.net
  alert_id               required   the alert to read

  app_name               optional   default "Olin Case Management"
  dry_run                optional   "yes" fetches and reports, writes nothing
  task_seconds           optional   default 25
----------------------------------------------------------------------
"""

import json
import sys
import threading
import time

import requests

from swimlane import Swimlane
from swimlane.core.search import EQ

SCRIPT_VERSION = "process 2026-12-10-a"
print("SentinelOne process detail, build {}".format(SCRIPT_VERSION))

#: Seconds the whole run may take. Swimlane kills a task at a limit of
#: its own and keeps nothing when it does, so this has to fire first.
TASK_DEADLINE = 25

APP_NAME = "Olin Case Management"

#: The field holding the alert id, and the field the detail is written
#: to. Both are tried under each spelling the application might use.
KEY_FIELD = "alert-id"
DETAILS_FIELD = ("sentineone-raw-data", "Sentineone Raw Data",
                 "sentinelone-raw-data", "SentinelOne Raw Data")

#: OCSF names its hashes by number rather than by name.
HASH_NAMES = {1: "MD5", 2: "SHA1", 3: "SHA256", 4: "SHA512"}

#: What to read out of a process block, and what to call it. The labels
#: are the console's own, so the record reads the same as the alert.
PROCESS_FIELDS = [
    ("Process Name", ("name",)),
    ("Process Command Line", ("cmd_line",)),
    ("Process User Name", ("owner.name", "user.name")),
    ("Process File Name", ("file.name",)),
    ("Process File Path", ("file.path",)),
    ("Process File Signature", ("file.signature.algorithm",)),
    ("Process File Size", ("file.size",)),
    ("Process PID", ("pid",)),
    ("Parent Process Name", ("parent_process.name",)),
    ("Parent Process Command Line", ("parent_process.cmd_line",)),
    ("Parent Process Path", ("parent_process.path",)),
    ("Parent Process PID", ("parent_process.pid",)),
]


def _input(name, default=None, required=False):
    value = sw_context.inputs.get(name, default)
    if value in (None, "", []):
        if required:
            raise ValueError(
                "Input '{}' is required but was empty.".format(name))
        return default
    text = str(value).strip()
    # A record-bound input with no record arrives as the control's own
    # placeholder, which is a real string and passes every empty check.
    if text.lower() in ("text value", "none", "null", ""):
        return default
    return value


swimlane_user = _input("swimlane_user", required=True)
swimlane_pwd = _input("swimlane_pwd", required=True)
api_token = _input("sentinelone_api_token", required=True)
console_url = str(_input("s1_console_url", required=True)).rstrip("/")
alert_id = str(_input("alert_id", required=True)).strip()
app_name = _input("app_name", APP_NAME)
TASK_DEADLINE = int(_input("task_seconds", TASK_DEADLINE))
HTTP_TIMEOUT = max(5, TASK_DEADLINE // 3)
DRY_RUN = str(_input("dry_run", "") or "").strip().lower().startswith(
    ("y", "t", "1"))

API_URL = "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url)
HEADERS = {"Content-Type": "application/json",
           "Authorization": "ApiToken {}".format(api_token)}

RAW_QUERY = "query R($id: ID!) { alert(id: $id) { rawData } }"

STAGES = []
NOW_DOING = ["starting"]


def step(label, mark=None):
    """Time the stage that just finished and name the one starting.

    A task killed by the platform reports nothing at all, so the stage
    it was in has to be recoverable from what was printed before it.
    """
    now = time.time()
    if mark is not None:
        STAGES.append((NOW_DOING[0], now - mark))
    NOW_DOING[0] = label
    if label:
        print("... {}".format(label))
    return now


def dig(block, path):
    """A dotted path through nested dicts, or None."""
    value = block
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def first_at(block, paths):
    for path in paths:
        value = dig(block, path)
        if value not in (None, "", [], {}):
            return value
    return None


def hashes_of(block):
    """The file hashes, by name rather than by OCSF's number."""
    found = {}
    for entry in (dig(block, "file.hashes") or []):
        if not isinstance(entry, dict):
            continue
        name = HASH_NAMES.get(entry.get("algorithm_id"),
                              str(entry.get("algorithm")
                                  or entry.get("algorithm_id")))
        if entry.get("value"):
            found[name] = entry["value"]
    return found


def processes_in(document):
    """Every process block in the OCSF record, in the order found.

    The record nests them under evidences, and an evidence may carry
    the actor's process as well as its own. Both are wanted, and
    duplicates are dropped by pid and command line rather than by
    identity, because the same process arrives under two keys.
    """
    found, seen = [], set()

    def take(block):
        if not isinstance(block, dict) or not block:
            return
        mark = (str(block.get("pid")), str(block.get("cmd_line")),
                str(block.get("name")))
        if mark in seen:
            return
        seen.add(mark)
        found.append(block)

    evidences = document.get("evidences")
    for evidence in (evidences if isinstance(evidences, list) else []):
        if not isinstance(evidence, dict):
            continue
        take(evidence.get("process"))
        take(dig(evidence, "actor.process"))
    take(document.get("process"))
    take(dig(document, "actor.process"))
    return found


def read_process(block):
    """One process block as the console's own labelled fields."""
    values = []
    for label, paths in PROCESS_FIELDS:
        value = first_at(block, paths)
        if value not in (None, "", [], {}):
            values.append((label, value))
    for name, value in sorted(hashes_of(block).items()):
        values.append(("Process File Hash Value ({})".format(name), value))
    return values


def as_text(blocks):
    """The process detail as a block of text for a multi-line field."""
    lines = []
    for index, values in enumerate(blocks, 1):
        if len(blocks) > 1:
            lines.append("Process {}".format(index))
        width = max([len(label) for label, _ in values] or [0])
        for label, value in values:
            lines.append("  {}  {}".format(label.ljust(width), value))
        lines.append("")
    return "\n".join(lines).rstrip()


def fetch_raw():
    """The OCSF record for this alert.

    alert(id:) { rawData } is what this console serves - recorded from
    a run against it, not guessed - and rawData is a JSON document, so
    there is nothing to select inside it and nothing to introspect.
    """
    response = requests.post(
        API_URL, headers=HEADERS, timeout=HTTP_TIMEOUT,
        data=json.dumps({"query": RAW_QUERY, "variables": {"id": alert_id}}))
    try:
        body = response.json()
    except ValueError:
        raise RuntimeError("the console answered {} with something that is "
                           "not JSON: {}".format(response.status_code,
                                                 str(response.text)[:200]))
    errors = body.get("errors")
    if errors:
        # A GraphQL refusal arrives inside a 200, so the status code
        # alone never says whether this worked.
        raise RuntimeError("the console refused the request: {}".format(
            "; ".join(str(e.get("message")) for e in errors)[:300]))
    raw = ((body.get("data") or {}).get("alert") or {}).get("rawData")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raise RuntimeError(
                "rawData came back as text that is not JSON ({} characters)"
                .format(len(raw)))
    if not isinstance(raw, dict):
        raise RuntimeError("this alert has no rawData on the console.")
    return raw


def write_to_record(app, text):
    """Put the text on the alert's record, under whichever name it has."""
    found = list(app.records.search((KEY_FIELD, EQ, alert_id), limit=1))
    if not found:
        return None, "no record in {} has alert id {}".format(
            app_name, alert_id)
    record = found[0]
    for name in DETAILS_FIELD:
        try:
            record[name] = text
        except Exception:
            continue                   # not this application's spelling
        record.save()
        # records.create and a direct write both ignore a name they do
        # not recognise, so the only way to know it landed is to read
        # it back.
        try:
            stored = record[name]
        except Exception:
            stored = None
        if stored in (None, ""):
            continue
        return name, None
    return None, ("none of {} is a field on this application"
                  .format(", ".join(DETAILS_FIELD)))


def main():
    mark = step("fetching the raw record from SentinelOne")
    document = fetch_raw()

    mark = step("reading the process blocks", mark)
    blocks = [read_process(block) for block in processes_in(document)]
    blocks = [values for values in blocks if values]
    if not blocks:
        print("this alert's raw record carries no process block.")
        return {"ok": False, "alert_id": alert_id, "processes": 0,
                "message": "no process detail on this alert"}

    text = as_text(blocks)
    print("")
    print(text)
    print("")

    if DRY_RUN:
        step("", mark)
        print("dry_run, so nothing was written.")
        return {"ok": True, "alert_id": alert_id, "processes": len(blocks),
                "written_to": None, "process_detail": text,
                "fields": {label: value
                           for values in blocks for label, value in values},
                "message": "{} process block(s) read; nothing written"
                           .format(len(blocks))}

    mark = step("connecting to Swimlane", mark)
    swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                        swimlane_user, swimlane_pwd, verify_ssl=False,
                        default_timeout=max(5, TASK_DEADLINE // 3),
                        verify_server_version=False, retry=False)
    app = swimlane.apps.get(name=app_name)

    mark = step("writing it to the record", mark)
    field, problem = write_to_record(app, text)
    step("", mark)
    print("where the time went: {}".format(
        ", ".join("{} {:.1f}s".format(label, secs) for label, secs in STAGES)))
    if problem:
        print(problem)
        return {"ok": False, "alert_id": alert_id, "processes": len(blocks),
                "process_detail": text, "message": problem}

    print("written to {!r}".format(field))
    return {"ok": True, "alert_id": alert_id, "processes": len(blocks),
            "written_to": field, "process_detail": text,
            "fields": {label: value
                       for values in blocks for label, value in values},
            "message": "{} process block(s) written to {!r}".format(
                len(blocks), field)}


def run_with_deadline():
    """main(), but it always comes back."""
    box = {}

    def work():
        try:
            box["result"] = main()
        except Exception as error:
            import traceback
            traceback.print_exc()
            box["result"] = {"ok": False, "alert_id": alert_id,
                             "failed_at": NOW_DOING[0],
                             "message": "{} while {}".format(
                                 str(error)[:200], NOW_DOING[0])}

    worker = threading.Thread(target=work)
    worker.daemon = True
    worker.start()
    worker.join(TASK_DEADLINE)
    if worker.is_alive():
        message = "gave up after {}s while {}".format(
            TASK_DEADLINE, NOW_DOING[0])
        print(message)
        try:
            sys.stdout.flush()
        except Exception:
            pass
        return {"ok": False, "timed_out": True, "stuck_at": NOW_DOING[0],
                "message": message}
    return box.get("result") or {"ok": False, "message": "no result"}


result = run_with_deadline()
try:
    sw_outputs
except NameError:
    print("RESULT: {}".format(json.dumps(result, default=str)))
else:
    if isinstance(sw_outputs, dict):
        sw_outputs.update(result)
    elif isinstance(sw_outputs, list):
        sw_outputs.append(result)
