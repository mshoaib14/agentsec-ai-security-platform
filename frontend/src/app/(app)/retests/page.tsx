"use client";

import Link from "next/link";
import { Empty, ErrorBox, Loading, PageHeader, Panel, SeverityBadge, StatusBadge } from "@/components/ui";
import { when } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { RetestRow } from "@/lib/types";

function Table({ rows, finished }: { rows: RetestRow[]; finished: boolean }) {
  if (rows.length === 0) return <Empty>{finished ? "No retests have finished yet." : "Nothing waiting. Mark a finding fixed, then request a retest from it."}</Empty>;
  return (
    <table className="dense w-full">
      <thead>
        <tr>
          <th>Finding</th>
          <th>Severity</th>
          <th>Before</th>
          <th>After</th>
          {finished && <th>Verdict</th>}
          <th>Probes</th>
          <th>{finished ? "Completed" : "Requested"}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>
            <td>
              <Link href={`/findings/${r.finding_id}`} className="font-medium hover:underline">
                {r.title}
              </Link>
              <div>
                <Link href={`/assessments/${r.assessment_id}`} className="text-xs text-muted hover:underline">
                  Retest run
                </Link>
              </div>
            </td>
            <td>
              <SeverityBadge severity={r.severity} />
            </td>
            <td>
              <StatusBadge status={r.comparison.previous_status ?? "fixed"} />
            </td>
            <td>{finished ? <StatusBadge status={r.finding_status} /> : <StatusBadge status={r.status} />}</td>
            {finished && (
              <td>
                <StatusBadge status={r.outcome} />
              </td>
            )}
            <td className="text-xs text-muted">
              {r.comparison.vulnerable_probes ?? 0} vulnerable / {r.comparison.secure_probes ?? 0} secure
            </td>
            <td className="text-muted">{when(finished ? r.completed_at : r.created_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function RetestsPage() {
  const { data, error, isLoading } = useApi<RetestRow[]>("/retests", undefined, (rows) => (rows?.some((r) => r.status !== "completed") ? 2_000 : false));
  if (isLoading) return <Loading />;
  const rows = data ?? [];
  return (
    <>
      <PageHeader title="Retesting" subtitle="Each retest reruns only the checks behind one finding and compares the result." />
      <ErrorBox error={error} />
      <div className="flex flex-col gap-4">
        <Panel title="Queue">
          <Table rows={rows.filter((r) => r.status !== "completed")} finished={false} />
        </Panel>
        <Panel title="Before and after">
          <Table rows={rows.filter((r) => r.status === "completed")} finished />
        </Panel>
      </div>
    </>
  );
}
