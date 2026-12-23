"use client";

import { AssessmentTable } from "@/components/tables";
import { Empty, ErrorBox, Loading, PageHeader, Panel, Stat, TextLink } from "@/components/ui";
import { label, when } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { Dashboard } from "@/lib/types";

function Trend({ points }: { points: Dashboard["trend"] }) {
  if (points.length === 0) return <Empty>Run an assessment to see the trend.</Empty>;
  const top = Math.max(1, ...points.map((p) => p.findings));
  return (
    <div className="flex h-40 gap-2" aria-label="Findings per completed assessment">
      {points.map((p) => (
        <a key={p.id} href={`/assessments/${p.id}`} className="group flex h-full max-w-16 flex-1 flex-col items-center gap-1" title={`${p.name}: ${p.findings} findings, risk ${p.risk}`}>
          <div className="flex w-full flex-1 flex-col justify-end">
            <span className="mb-1 text-center text-xs text-muted tabular-nums">{p.findings}</span>
            <div className="w-full rounded-t bg-accent/70 group-hover:bg-accent" style={{ height: `${(p.findings / top) * 85}%`, minHeight: 2 }} />
          </div>
          <span className="text-xs text-muted">#{p.number}</span>
        </a>
      ))}
    </div>
  );
}

export default function DashboardPage() {
  const { data, error, isLoading } = useApi<Dashboard>("/dashboard");
  if (isLoading) return <Loading />;
  if (!data) return <ErrorBox error={error} />;
  const { totals } = data;
  return (
    <>
      <PageHeader title="Dashboard" subtitle="Open risk across the projects you can see." />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Projects" value={totals.projects} />
        <Stat label="Assessments" value={totals.assessments} />
        <Stat label="Open findings" value={totals.open_findings} tone="text-high" />
        <Stat label="Critical and high" value={totals.critical_high} tone="text-critical" />
        <Stat label="Resolved" value={totals.resolved} tone="text-ok" />
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Panel title="Findings per assessment" className="lg:col-span-2">
          <Trend points={data.trend} />
        </Panel>
        <Panel title="Recent activity">
          {data.activity.length === 0 ? (
            <Empty>Nothing yet.</Empty>
          ) : (
            <ul className="space-y-2 text-sm">
              {data.activity.slice(0, 8).map((event) => (
                <li key={event.id} className="flex justify-between gap-2">
                  <span className="truncate">{label(event.action.replaceAll(".", " "))}</span>
                  <span className="shrink-0 text-xs text-muted">{when(event.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
      <Panel title="Recent assessments" className="mt-4" actions={<TextLink href="/assessments">All assessments</TextLink>}>
        <AssessmentTable assessments={data.recent_assessments} />
      </Panel>
    </>
  );
}
