"""Timing probe - find out which step is slow, in about thirty lines.

The buttons time out and a timed-out task returns no output, so the timings
printed inside them have never been seen. This does one thing at a time and
prints after each, so whatever it manages before being killed is still on
the screen - and the last line printed names the step that was too slow.

Run it from the task debugger against one record. It writes ONE field, and
only if WRITE_TEST_FIELD names a field you are happy to have touched.

----------------------------------------------------------------------
Inputs

  swimlane_user          required
  swimlane_pwd           required
  record_id              optional   bind to the record's Id - with it, the
                                    record is fetched directly; without it
                                    the probe says so and skips that step
  alert_id               optional   only used to time a search, which is the
                                    step most likely to be the slow one
  sentinelone_api_token  optional   omit to skip the console timing
  s1_console_url         optional
----------------------------------------------------------------------
"""

import json
import sys
import time

START = time.time()


def say(label):
    """Print immediately, with the clock, and flush.

    Flushing matters: a killed task takes its buffer with it, and a buffered
    line is one that was never going to be read.
    """
    print("[{:>6.2f}s] {}".format(time.time() - START, label))
    try:
        sys.stdout.flush()
    except Exception:
        pass


def _input(name, default=None):
    value = sw_context.inputs.get(name, default)
    return default if value in (None, "", []) else value


#: Set to a field name you do not mind being written, to time a save. None
#: skips the write entirely and times only the reads.
WRITE_TEST_FIELD = None

say("start")
say("inputs given: {}".format(
    ", ".join(sorted(getattr(sw_context, "inputs", None) or {})) or "none"))

swimlane_user = _input("swimlane_user")
swimlane_pwd = _input("swimlane_pwd")
record_id = _input("record_id") or _input("redord_id")
alert_id = _input("alert_id")
app_name = _input("app_name", "Test | SentinelOne Case Management Application")
api_token = _input("sentinelone_api_token")
console_url = str(_input("s1_console_url", "")).rstrip("/")

marks = []


def mark(label, began):
    taken = time.time() - began
    marks.append((label, round(taken, 2)))
    say("{} took {:.2f}s".format(label, taken))


def main():
    from swimlane import Swimlane
    from swimlane.core.search import EQ

    say("imported the SDK")

    began = time.time()
    url = sw_context.config.get("InternalSwimlaneUrl")
    say("connecting to {}".format(url))
    swimlane = Swimlane(url, swimlane_user, swimlane_pwd, verify_ssl=False)
    mark("connect", began)

    began = time.time()
    app = swimlane.apps.get(name=app_name)
    mark("apps.get(name=...)", began)

    began = time.time()
    count = len(getattr(app, "field_definitions", []) or [])
    mark("read {} field definitions".format(count), began)

    record = None
    if record_id:
        began = time.time()
        record = app.records.get(id=record_id)
        mark("records.get(id=...)", began)
    else:
        say("no record_id bound, so the direct fetch was not timed")

    if alert_id:
        began = time.time()
        found = None
        for found in app.records.search(("Alert ID", EQ, alert_id)):
            break
        mark("records.search(Alert ID) - first match only", began)
        record = record or found

    if record is not None and WRITE_TEST_FIELD:
        began = time.time()
        try:
            record[WRITE_TEST_FIELD] = record[WRITE_TEST_FIELD]
            record.save()
            mark("record.save()", began)
        except Exception as error:
            say("record.save() failed: {}".format(str(error)[:160]))

    if api_token and console_url:
        import requests
        began = time.time()
        body = json.dumps({"query": "query P { __typename }", "variables": {}})
        try:
            requests.post(
                "{}/web/api/v2.1/unifiedalerts/graphql".format(console_url),
                headers={"Content-Type": "application/json",
                         "Authorization": "ApiToken {}".format(api_token)},
                data=body, timeout=20)
            mark("one SentinelOne round trip", began)
        except Exception as error:
            say("SentinelOne call failed: {}".format(str(error)[:160]))
    else:
        say("no console credentials, so SentinelOne was not timed")

    say("done")
    slowest = max(marks, key=lambda m: m[1]) if marks else ("nothing", 0)
    say("SLOWEST STEP: {} at {:.2f}s".format(slowest[0], slowest[1]))
    return {"timing": dict(marks), "total_seconds": round(time.time() - START, 2),
            "slowest": slowest[0],
            "message": "the step above is the one to cut"}


def publish(result):
    try:
        sink = sw_outputs
    except NameError:
        print("RESULT: {}".format(json.dumps(result, default=str)))
        return
    if isinstance(sink, dict):
        sink.update(result)
    elif isinstance(sink, list):
        sink.append(result)
    else:
        print("RESULT: {}".format(json.dumps(result, default=str)))


publish(main())
