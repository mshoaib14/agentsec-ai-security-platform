# Running assessments

## Choose suites

Pick one or more of the eight suites. Checks the target cannot support are skipped with a reason (a
retrieval check against a target with no retrieval trace, for example), so a run never reports a pass it
did not test.

## Review, then start

**Review scope** plans the run without sending anything: probes per check, the request budget, and any
probe the scope refuses with the rule that refused it. **Start assessment** queues it. The request carries
an idempotency key, so a double click starts one run, not two.

## While it runs

The explorer shows progress, requests sent and findings by severity as they arrive. **Cancel** stops new
probes at once; probes already recorded stay.

If a worker stops mid-run, the scheduler hands the run to another worker within about two and a half minutes (90 seconds without a heartbeat, swept every minute) and continues from
the last recorded probe. Probes with side effects that were in flight are marked interrupted and are not
sent again.

## Reading results

| Tab | Shows |
|---|---|
| Findings | Each issue with severity, risk score and status |
| Categories | Probes, vulnerable results, skips and errors per category |
| Executions | Every probe: outcome, confidence, latency, and the detection detail |
| Comparison | New, resolved, persisting and regressed issues against the previous run of the same target |
| Reports | Generate and download reports for this run |

## Limits

A run stops at the scope's request budget or duration, whichever comes first, and the explorer says which.
Each request to a target times out after 15 seconds. Transport failures are retried up to three times,
only for checks without side effects.
