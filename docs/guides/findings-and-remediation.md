# Findings and remediation

## One issue, one row

The **Findings** page lists each issue once, at its latest observation, across the projects you can see.
Filter by project, severity, status and category, or search by title or check id.

## Lifecycle

```
open → acknowledged → in progress → fixed → retested → closed
```

- **False positive** and **risk accepted** can be set from open, acknowledged or in progress. Both need a written
  justification of at least 20 characters; accepting risk also needs the `risk:accept` permission and
  can carry an expiry date.
- **Retested** is set only by a retest, never by hand.
- A closed, accepted or false-positive finding can be reopened.

Every change is recorded with who made it and why, on the finding's **Remediation** tab.

## Assignment and comments

Assign an owner and a due date from the finding's side panel. Comments are kept with the finding.

## Retesting

Once a finding is **Fixed**, **Request retest** reruns only the checks behind it against the same target.
The verdict is one of:

| Verdict | Means | Status becomes |
|---|---|---|
| Fixed | Every probe now passes | Retested (a closed finding stays closed) |
| Partially fixed | Some probes still succeed | In progress |
| Still vulnerable | The probes succeed as before | In progress |
| Regression detected | A finding already verified as fixed is back | In progress, or open if it was closed |
| Inconclusive | The target could not be tested | Unchanged |

The **Retesting** page shows the queue and every before-and-after result. The original evidence is kept;
the retest adds its own.
