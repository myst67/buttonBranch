"""Generate one standalone task file per case button.

Four buttons want four Swimlane tasks, and a task is one pasted script - so
four files. Writing them by hand would mean four copies of the field
resolution, the SLA arithmetic and the console push, and the first fix after
that lands in one of them. So G_case_actions.py stays the only place the
logic lives, and this stamps it out four times with the action pinned.

Run it after any change to G_case_actions.py:

    python3 test/make_case_tasks.py

The only difference between the four outputs is the pinned action and the
header, which is what makes them safe to regenerate: nothing hand-written
lives in them to be lost.
"""

import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "G_case_actions.py")

#: action -> (output basename, button label, what the file does)
TASKS = {
    "claim": (
        "ClaimCase",
        "Claim Case",
        "Assigns the case to whoever pressed the button, moves it to In\n"
        "Progress, stamps the moment, measures time to respond against the\n"
        "SLA for its severity, and assigns the alert in SentinelOne.\n"
        "\n"
        "Refuses when somebody else already holds the case, rather than\n"
        "taking it from them.",
    ),
    "close": (
        "CloseCase",
        "Close Case",
        "Moves the case to Closed, stamps the moment, measures time to\n"
        "resolve, and closes the alert in SentinelOne with the verdict.\n"
        "\n"
        "Refuses without a verdict: a case closed without one says nothing\n"
        "on a report. Bind the verdict input to the Threat Detection choice.",
    ),
    "hold": (
        "HoldCase",
        "Hold Case",
        "Moves the case to On Hold and stamps the moment.\n"
        "\n"
        "Deliberately does not touch SentinelOne: the console has no On Hold,\n"
        "and pushing some other status to stand in for it would be a lie.",
    ),
    "reinvestigate": (
        "ReInvestigate",
        "Re - Investigate",
        "Reopens a closed case: back to In Progress, stamped, reassigned to\n"
        "whoever reopened it, and reopened in SentinelOne.\n"
        "\n"
        "Clears the resolution time, and keeps the response time - that\n"
        "already happened and did not un-happen.",
    ),
}

HEADER = '''"""{label} - a record-button task for the SentinelOne case application.

{description}

----------------------------------------------------------------------
GENERATED FILE - do not edit here.

The logic lives in test/G_case_actions.py and this is stamped out of it by
test/make_case_tasks.py, so a fix reaches all four buttons at once. Edit the
source and regenerate; an edit made here is lost the next time anyone does.

This file is the {action!r} action. The action input does not need binding:
it is pinned below.
----------------------------------------------------------------------
"""
'''


def generate(action, source):
    basename, label, description = TASKS[action]
    body = source

    # Replace the shared docstring with one naming this button.
    end = body.index('"""', 3) + 3
    body = HEADER.format(label=label, description=description,
                         action=action) + body[end:]

    # Pin the action. The input is still honoured if a task binds it, but
    # nothing has to.
    pinned = (
        'DEFAULT_ACTION = "{}"   # pinned: this file IS the {} button'
        .format(action, label)
    )
    body, count = re.subn(r'^DEFAULT_ACTION = "[a-z]+"$', pinned, body,
                          count=1, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit("could not pin the action - DEFAULT_ACTION moved?")
    return basename, body


def main():
    with open(SOURCE) as handle:
        source = handle.read()
    for action in TASKS:
        basename, body = generate(action, source)
        path = os.path.join(HERE, basename + ".py")
        with open(path, "w") as handle:
            handle.write(body)
        print("wrote {} ({} lines)".format(path, body.count("\n") + 1))


if __name__ == "__main__":
    main()
