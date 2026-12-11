# Fields to add to the application

Generated from `FIELD_MAP` in `test/F_sentinelone_alerts.py`. Each row
gives the name the script writes under. The script tries several
spellings for each field, so a field your application already has may
match without renaming; the run reports any it could not place.

**Only one field is required: `Alert ID`.** It is the key the sync
de-duplicates on, so a record cannot be matched without it. Every other
field is optional - a field you leave out is simply not written, and
the run names it rather than failing.

A **Single-select** field must have exactly the options listed, spelled
as shown. Swimlane accepts a value that is not one of a selection
field's options and then keeps nothing - no error - so a misspelled
option is a field that silently stays empty.

## The alert itself

| Field name | Type | Options |
|---|---|---|
| `Alert ID` | Text |  |
| `Alert_Name` | Text |  |
| `Alert_Description` | Text Area |  |
| `uid` | Text |  |
| `StoryLine ID` | Text |  |
| `alert-status` | Single-select | Closed, In Progress, New |
| `status_code` | Text |  |
| `alert-severity` | Text |  |
| `Sev Tag` | Single-select | Critical, High, Info, Low, Medium |
| `severity-dropdown` | Single-select | Informational |
| `analyst_verdict` | Single-select | Benign, False Positive, Suspicious, True Positive |
| `alert-classification` | Single-select | Malware, Manual, PUA, Ransomware |
| `confidence-level` | Single-select | Malicious, Suspicious |
| `Result` | Single-select | Benign, Malicious, Mitigated, Unmitigated |
| `Primary Indicator Type` | Text |  |
| `Attack Surfaces` | Text |  |
| `Data Sources` | Text |  |
| `Labels` | Text |  |
| `Note Exists` | Text |  |
| `Ticket ID` | Text |  |

## Times and durations

| Field name | Type | Options |
|---|---|---|
| `Detected At` | Date & Time |  |
| `Created At` | Date & Time |  |
| `Updated At` | Date & Time |  |
| `First Seen At` | Date & Time |  |
| `Last Seen At` | Date & Time |  |
| `Detection Time` | Date & Time |  |
| `Opened Time` | Date & Time |  |
| `Resolved Time` | Date & Time |  |
| `Time To Detect` | Numeric |  |
| `Time To Respond` | Numeric |  |
| `Time To Resolve` | Numeric |  |
| `SLA Time Respond` | Numeric |  |
| `SLA Time Resolve` | Numeric |  |

## ITAR

| Field name | Type | Options |
|---|---|---|
| `ITAR Alert` | Single-select | Yes, No - set from the alert's site |
| `Platform Breakup` | Text | `SentinelOne` or `SentinelOne - ITAR` |

`ITAR Alert` is the only field to add. `Platform Breakup` is a TEXT
field on this application, so it takes the ITAR value as it stands -
nothing to configure there.

If it is ever changed to a single-select, add `SentinelOne - ITAR` as
an option: a dropdown holds back a value it does not offer. The poll
survives that either way, falling back to plain `SentinelOne` and
naming the missing option on the run, so an ITAR alert is never left
with no platform at all.

An alert counts as ITAR when its site, group or account name contains
"itar" - the console files them under the site `GOV-ITAR`, which the
raw record shows as `s1_detection_metadata.site_name` and the alert
itself carries as `detectionTime.scope.siteName`. The poll already
fetches that, so this costs no extra call.

Matched as a substring rather than against the exact `GOV-ITAR`, so a
second ITAR site, or that one renamed around the word, still reads as
ITAR. `ITAR_MARKERS` in the poll is the list to add to if a site means
ITAR without saying so in its name.

## Who has it

| Field name | Type | Options |
|---|---|---|
| `Assignee Email` | Text | the console assignee's address; what PullOneAlert writes |
| `na.offense-assigned-to` | Text | the older name, still accepted as a fallback |
| `Assignee Name` | Text | the console assignee's display name |
| `Assignee Id` | Text | the console's numeric user id |

## The file

| Field name | Type | Options |
|---|---|---|
| `File_Name` | Text |  |
| `File Hash` | Text |  |
| `File Path` | Text |  |

## The asset

| Field name | Type | Options |
|---|---|---|
| `Asset Id` | Text |  |
| `Asset Name` | Text |  |
| `Asset Category` | Text |  |
| `Asset Type` | Text |  |
| `Asset Os Type` | Text |  |
| `Asset Status` | Text |  |
| `Asset Subcategory` | Text |  |
| `Asset Os Version` | Text |  |
| `Asset Last User` | Text |  |
| `Asset Connectivity` | Text |  |
| `Asset Tags` | Text |  |
| `Asset Ip V4` | Text |  |
| `Asset Ip V6` | Text |  |
| `Asset Domain` | Text |  |
| `Asset Os Name` | Text |  |
| `Asset Os Revision` | Text |  |
| `Asset Policy` | Text |  |
| `Asset Console Ip` | Text |  |

## Detection source

| Field name | Type | Options |
|---|---|---|
| `Detection Product` | Text |  |
| `Detection Vendor` | Text |  |

## MITRE ATT&CK

| Field name | Type | Options |
|---|---|---|
| `mitre_tactic` | Text |  |
| `mitre_techniques` | Text |  |
| `mitre_attack` | Text Area |  |

## Scoring and tags

| Field name | Type | Options |
|---|---|---|
| `rbp-max` | Numeric |  |
| `Ti Tag` | Text |  |
| `Ti Type` | Text |  |

## Also needed by the four case buttons

These are not written by the sync. Add them only if you are also using
`ClaimCase`, `CloseCase`, `HoldCase` and `ReInvestigate`.

| Field name | Type | Options / note |
|---|---|---|
| `Claim Status` | Single-select | Claimed, On Hold, Closed |
| `Claimed Time` | Date & Time | stamped by Claim Case |
| `Held Time` | Date & Time | stamped by Hold Case |
| `Closed Time` | Date & Time | stamped by Close Case |
| `Reopened Time` | Date & Time | stamped by Re-Investigate |
| `Reopen Count` | Numeric | incremented by Re-Investigate |
| `Hold Reason` | Text | optional |
| `Reopen Reason` | Text | optional |
| `Threat Detection` | Single-select | True Positive, False Positive, Benign Positive, Duplicate |
| `Assigned To - User/Groups` | Users & Groups | whoever pressed the button |
| `SLA Respond Met` | Single-select | Yes, No |
| `SLA Resolve Met` | Single-select | Yes, No |
| `SLA Respond Over By` | Numeric | minutes past the target |
| `SLA Resolve Over By` | Numeric | minutes past the target |

## Finding the names your application already uses

Set `DISCOVERY = True` and run once. Nothing is written; the run prints
every field the application has beside the alert keys it could not
place, which is the list to work from. Set it back to `False` after.
