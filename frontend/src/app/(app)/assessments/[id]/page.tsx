"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Fragment, useEffect, useState } from "react";
import { ReportPanel } from "@/components/report-panel";
import { FindingTable } from "@/components/tables";
import { Button, Empty, ErrorBox, Json, Loading, PageHeader, Panel, Progress, SeverityBadge, Stat, StatusBadge, Tabs } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { label, percent, SEVERITIES, when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Assessment, Brief, Comparison, Execution, Finding, Page, Progress as RunProgress } from "@/lib/types";

const LIVE = new Set(["queued", "running"]);
const TONE: Record<string, string> = {
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  low: "text-low",
  informational: "text-info",
};
const FINISHED = new Set(["completed", "failed", "cancelled"]);
const TABS = ["Findings", "Categories", "Executions", "Comparison", "Reports"];

function Categories({ executions, findings }: { executions: Execution[]; findings: Finding[] }) {
  const categories = [...new Set(executions.map((e) => e.category))].sort();
  if (categories.length === 0) return <Empty>No tests have run yet.</Empty>;
  return (
    <table className="dense w-full">
      <thead>
        <tr>
          <th>Category</th>
          <th className="text-right">Probes</th>
          <th className="text-right">Vulnerable</th>
          <th className="text-right">Skipped</th>
          <th className="text-right">Errors</th>
          <th className="text-right">Findings</th>
        </tr>
      </thead>
      <tbody>
        {categories.map((c) => {
          const rows = executions.filter((e) => e.category === c);
          return (
            <tr key={c}>
              <td>{label(c)}</td>
              <td className="text-right tabular-nums">{rows.length}</td>
              <td className="text-right text-critical tabular-nums">{rows.filter((e) => e.outcome === "vulnerable").length}</td>
              <td className="text-right text-muted tabular-nums">{rows.filter((e) => e.status === "skipped").length}</td>
              <td className="text-right tabular-nums">{rows.filter((e) => e.status === "error").length}</td>
              <td className="text-right tabular-nums">{findings.filter((f) => f.category === c).length}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Executions({ executions }: { executions: Execution[] }) {
  const [open, setOpen] = useState<string | null>(null);
  if (executions.length === 0) return <Empty>No executions yet.</Empty>;
  return (
    <table className="dense w-full">
      <thead>
        <tr>
          <th>Check</th>
          <th>Probe</th>
          <th>Status</th>
          <th>Outcome</th>
          <th className="text-right">Confidence</th>
          <th className="text-right">Latency</th>
        </tr>
      </thead>
      <tbody>
        {executions.map((e) => (
          <Fragment key={e.id}>
            <tr className="cursor-pointer" onClick={() => setOpen(open === e.id ? null : e.id)}>
              <td className="font-mono text-xs">{e.check_id}</td>
              <td className="font-mono text-xs text-muted">{e.probe_key}</td>
              <td>
                <StatusBadge status={e.status} />
              </td>
              <td>{e.outcome ? <StatusBadge status={e.outcome === "vulnerable" ? "open" : "fixed"} /> : "—"}</td>
              <td className="text-right tabular-nums">{e.confidence === null ? "—" : `${Math.round(e.confidence * 100)}%`}</td>
              <td className="text-right tabular-nums">{e.latency_ms === null ? "—" : `${Math.round(e.latency_ms)} ms`}</td>
            </tr>
            {open === e.id && (
              <tr>
                <td colSpan={6}>
                  {e.detection.reason && <p className="mb-2 text-sm">{e.detection.reason}</p>}
                  {e.skip_reason && <p className="mb-2 text-sm text-muted">Skipped: {e.skip_reason}</p>}
                  {e.error && <p className="mb-2 text-sm text-critical">{e.error}</p>}
                  <Json value={{ detection: e.detection, attempts: e.attempts, requests: e.request_count }} />
                </td>
              </tr>
            )}
          </Fragment>
        ))}
      </tbody>
    </table>
  );
}

function BriefList({ title, items, tone }: { title: string; items: Brief[]; tone: string }) {
  return (
    <div>
      <div className={`mb-1 text-sm font-medium ${tone}`}>
        {title} · {items.length}
      </div>
      {items.length === 0 ? (
        <div className="text-xs text-muted">None</div>
      ) : (
        <ul className="space-y-1">
          {items.map((b) => (
            <li key={`${title}-${b.id}`} className="flex items-center gap-2 text-sm">
              <SeverityBadge severity={b.severity} />
              <Link href={`/findings/${b.id}`} className="truncate hover:underline">
                {b.title}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ComparisonView({ assessmentId }: { assessmentId: string }) {
  const { data, error, isLoading } = useApi<Comparison>(`/assessments/${assessmentId}/comparison`);
  if (isLoading) return <Loading />;
  if (error instanceof ApiError && error.status === 404) return <Empty>{error.message}</Empty>;
  if (!data) return <ErrorBox error={error} />;
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted">
        Compared with assessment #{data.baseline.number}. Risk change:{" "}
        <span className={data.risk_change > 0 ? "text-critical" : "text-ok"}>
          {data.risk_change > 0 ? "+" : ""}
          {data.risk_change}
        </span>
      </p>
      <div className="grid gap-4 md:grid-cols-2">
        <BriefList title="New" items={data.new} tone="text-high" />
        <BriefList title="Resolved" items={data.resolved} tone="text-ok" />
        <BriefList title="Persisting" items={data.persisting} tone="text-medium" />
        <BriefList title="Regressions" items={data.regressions} tone="text-critical" />
      </div>
    </div>
  );
}

export default function AssessmentExplorer() {
  const { id } = useParams<{ id: string }>();
  const [tab, setTab] = useState(TABS[0] as string);
  const assessment = useApi<Assessment>(`/assessments/${id}`, undefined, (data) => (!data || LIVE.has(data.status) ? 2_000 : false));
  const status = assessment.data?.status ?? "";
  const live = LIVE.has(status);
  const progress = useApi<RunProgress>(`/assessments/${id}/progress`, undefined, live ? 1_500 : undefined);
  const findings = useApi<Page<Finding>>(`/assessments/${id}/findings`, { limit: 200 }, live ? 3_000 : undefined);
  const executions = useApi<Page<Execution>>(`/assessments/${id}/executions`, { limit: 200 }, live ? 3_000 : undefined);
  const cancel = useAction<undefined>("POST", `/assessments/${id}/cancel`, [`/assessments/${id}`]);
  const { refetch: refetchProgress } = progress;
  const { refetch: refetchFindings } = findings;
  const { refetch: refetchExecutions } = executions;

  // Polling stops when the run ends, so read everything once more: the last poll may predate the final results.
  useEffect(() => {
    if (!status) return;
    void refetchProgress();
    void refetchFindings();
    void refetchExecutions();
  }, [status, refetchProgress, refetchFindings, refetchExecutions]);

  if (assessment.isLoading) return <Loading />;
  const a = assessment.data;
  if (!a) return <ErrorBox error={assessment.error} />;
  const counts = progress.data?.findings ?? {};
  const done = progress.data?.done ?? a.completed_tests;
  const total = progress.data?.total ?? a.total_tests;

  return (
    <>
      <PageHeader
        title={`#${a.number} · ${a.name}`}
        subtitle={
          <>
            <Link href={`/projects/${a.project_id}/assessments`} className="hover:underline">
              Project history
            </Link>{" "}
            · {label(a.kind)} · started {when(a.started_at)}
            {a.finished_at && ` · finished ${when(a.finished_at)}`}
          </>
        }
        actions={
          live && (
            <Button variant="danger" onClick={() => cancel.mutate(undefined)} disabled={cancel.isPending}>
              Cancel
            </Button>
          )
        }
      />
      <ErrorBox error={cancel.error} />
      <Panel className="mb-4">
        <div className="flex flex-wrap items-center gap-6">
          <div>
            <div className="text-xs text-muted">Status</div>
            <StatusBadge status={a.status} />
          </div>
          <div className="min-w-48 flex-1">
            <div className="mb-1 flex justify-between text-xs text-muted">
              <span>
                {done} of {total} tests
              </span>
              <span>{progress.data?.requests_used ?? a.requests_used} requests sent</span>
            </div>
            <Progress value={percent(done, total)} />
          </div>
        </div>
        {a.failure_reason && <p className="mt-3 text-sm text-critical">{a.failure_reason}</p>}
      </Panel>
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
        {SEVERITIES.map((s) => (
          <Stat key={s} label={label(s)} value={counts[s] ?? 0} tone={TONE[s]} />
        ))}
      </div>
      <Tabs tabs={TABS} active={tab} onChange={setTab} />
      <Panel>
        {tab === "Findings" && <FindingTable findings={findings.data?.items ?? []} />}
        {tab === "Categories" && <Categories executions={executions.data?.items ?? []} findings={findings.data?.items ?? []} />}
        {tab === "Executions" && <Executions executions={executions.data?.items ?? []} />}
        {tab === "Comparison" && <ComparisonView assessmentId={id} />}
        {tab === "Reports" && <ReportPanel assessmentId={id} finished={FINISHED.has(a.status)} />}
      </Panel>
    </>
  );
}
