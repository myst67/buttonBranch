# -*- coding: utf-8 -*-
"""
Task probe - find out what this task runner will let a script do.

PullOneAlert reports nothing but "Timeout Error", at a 30-second
deadline, at 12, at 5 and at 6 - while AlertUpdate reports normally at
6 and the four button tasks run at 60. Something other than the
script's own budget is stopping it, and a 3,000-line script is the
wrong place to find out what.

This does one stage and stops. Run it, read Results, raise the stage,
run it again. Whichever stage first shows "Timeout Error" instead of
output is the thing that cannot be done here.

  stage 1   nothing at all: print and return.
            Silence here means the script is not the problem. Look at
            the task's own Timeout in the SETTINGS tab beside INPUT
            VALUES, and check the task really holds this script - a
            task keeps its own copy and does not follow the file.

  stage 2   import requests and the Swimlane SDK, and return.
            Silence here means an import is the cost, not the work.

  stage 3   one SentinelOne call: the alert named by alert_id, asking
            for four fields. Prints the URL first, so a console_url
            pointing somewhere that never answers is visible rather
            than looking like a hang.

  stage 4   connect to Swimlane and fetch the application.
            This is what PullOneAlert does that S1SetFields does not.

  stage 5   search the application for the case with this alert id.
            Reads nothing else and writes nothing at all.

Nothing here writes. It is safe to run against production.

----------------------------------------------------------------------
Inputs

  stage                  optional   1 to 5, default 1

  swimlane_user          for stages 4 and 5
  swimlane_pwd           for stages 4 and 5
  sentinelone_api_token  for stage 3
  s1_console_url         for stage 3
  alert_id               for stages 3 and 5
  app_name               optional   default "Olin Case Management"
  call_timeout           optional   seconds per network call, default 8
----------------------------------------------------------------------
"""

import sys
import time

START = time.time()


def out(label):
    """Print with the clock, and make sure it has left the process."""
    print("[{:>6.2f}s] {}".format(time.time() - START, label))
    try:
        sys.stdout.flush()
    except Exception:
        pass


def _input(name, default=None):
    try:
        value = sw_context.inputs.get(name, default)
    except Exception:
        return default
    return default if value in (None, "", []) else value


out("task probe starting")

try:
    STAGE = int(str(_input("stage", 1)).strip())
except (TypeError, ValueError):
    STAGE = 1
CALL_TIMEOUT = int(str(_input("call_timeout", 8)).strip() or 8)
APP_NAME = _input("app_name", "Olin Case Management")

out("stage {}, call timeout {}s".format(STAGE, CALL_TIMEOUT))
try:
    out("inputs bound on this task: {}".format(
        ", ".join(sorted(sw_context.inputs or {})) or "none"))
except Exception as error:
    out("could not read sw_context.inputs: {}".format(str(error)[:120]))

report = {"stage_reached": 1, "stage_asked": STAGE}


# ======================================================================
# stage 1 - nothing at all
# ======================================================================

if STAGE <= 1:
    out("stage 1 done: this runner executes a script and returns output")
    report.update(ok=True, message=(
        "The task runner is fine. If this is the FIRST thing that has "
        "printed today, the problem was never the script's own budget - "
        "check the task's Timeout in SETTINGS, and re-paste PullOneAlert, "
        "because a task holds its own copy of the code."))
    outputs = report
else:
    # ==================================================================
    # stage 2 - the imports
    # ==================================================================

    out("importing requests")
    import json
    import requests
    out("requests imported")

    out("importing the Swimlane SDK")
    from swimlane import Swimlane
    out("Swimlane SDK imported")
    report["stage_reached"] = 2

    if STAGE <= 2:
        out("stage 2 done: both imports are affordable here")
        report.update(ok=True, message="imports are not the cost")
        outputs = report
    else:
        # ==============================================================
        # stage 3 - one SentinelOne call
        # ==============================================================

        console = str(_input("s1_console_url", "")).rstrip("/")
        token = _input("sentinelone_api_token")
        alert_id = str(_input("alert_id", "")).strip()
        url = "{}/web/api/v2.1/unifiedalerts/graphql".format(console)
        out("about to POST {}".format(url))
        if not console.startswith("http"):
            out("that is not a URL. s1_console_url is bound to a credential "
                "- check the key holds the console base address, e.g. "
                "https://your-tenant.sentinelone.net")

        query = ("query one($filters: [FilterInput!], $first: Int) "
                 "{ alerts(filters: $filters, first: $first) "
                 "{ edges { node { id name status severity } } } }")
        variables = {"filters": [{"fieldId": "id",
                                  "stringEqual": {"value": alert_id}}],
                     "first": 1}
        began = time.time()
        response = requests.post(
            url, timeout=CALL_TIMEOUT,
            headers={"Content-Type": "application/json",
                     "Authorization": "ApiToken {}".format(token)},
            data=json.dumps({"query": query, "variables": variables}))
        out("SentinelOne answered {} in {:.2f}s".format(
            response.status_code, time.time() - began))
        body = {}
        try:
            body = response.json()
        except ValueError:
            out("the body was not JSON: {}".format(response.text[:200]))
        edges = (((body.get("data") or {}).get("alerts") or {})
                 .get("edges") or [])
        out("the console returned {} alert(s)".format(len(edges)))
        if body.get("errors"):
            out("GraphQL errors: {}".format(str(body["errors"])[:300]))
        report["stage_reached"] = 3
        report["s1_status"] = response.status_code
        report["alerts_returned"] = len(edges)
        report["alert"] = edges[0].get("node") if edges else None

        if STAGE <= 3:
            out("stage 3 done: the console call fits")
            report.update(ok=True, message="SentinelOne is not the cost")
            outputs = report
        else:
            # ==========================================================
            # stage 4 - the Swimlane connection
            # ==========================================================

            began = time.time()
            out("connecting to Swimlane at {}".format(
                sw_context.config.get("InternalSwimlaneUrl")))
            swimlane = Swimlane(sw_context.config["InternalSwimlaneUrl"],
                                _input("swimlane_user"),
                                _input("swimlane_pwd"),
                                verify_ssl=False,
                                default_timeout=CALL_TIMEOUT,
                                verify_server_version=False,
                                retry=False)
            out("connected in {:.2f}s".format(time.time() - began))

            began = time.time()
            out("fetching the application {!r}".format(APP_NAME))
            app = swimlane.apps.get(name=APP_NAME)
            out("got the application in {:.2f}s".format(time.time() - began))
            report["stage_reached"] = 4

            if STAGE <= 4:
                out("stage 4 done: the SDK connection and app fetch fit")
                report.update(ok=True,
                              message="the Swimlane connection is not the cost")
                outputs = report
            else:
                # ======================================================
                # stage 5 - the record search
                # ======================================================

                found = None
                for field in ("alert-id", "Alert-ID", "Alert ID", "alert_id"):
                    began = time.time()
                    out("searching on {!r}".format(field))
                    try:
                        hits = list(app.records.search((field, "equals",
                                                        alert_id)))
                    except Exception as error:
                        out("  refused in {:.2f}s: {}".format(
                            time.time() - began, str(error)[:150]))
                        continue
                    out("  {} hit(s) in {:.2f}s".format(
                        len(hits), time.time() - began))
                    if hits:
                        found = field
                        break
                report["stage_reached"] = 5
                report["search_field"] = found
                out("stage 5 done")
                report.update(ok=True, message=(
                    "everything PullOneAlert needs fits; the field it "
                    "searches on is {!r}".format(found)))
                outputs = report

out("finished in {:.2f}s".format(time.time() - START))
