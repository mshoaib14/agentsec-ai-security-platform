"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { label, percent, when } from "@/lib/format";
import type { Assessment, Finding } from "@/lib/types";
import { Empty, Progress, SeverityBadge, StatusBadge } from "./ui";

export function FindingTable({ findings, showAssessment = false }: { findings: Finding[]; showAssessment?: boolean }) {
  const router = useRouter();
  if (findings.length === 0) return <Empty>No findings match.</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="dense w-full">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Finding</th>
            <th>Category</th>
            <th className="text-right">Risk</th>
            <th>Status</th>
            {showAssessment && <th>Last seen</th>}
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr key={f.id} className="cursor-pointer" onClick={() => router.push(`/findings/${f.id}`)}>
              <td>
                <SeverityBadge severity={f.severity} />
              </td>
              <td>
                <Link href={`/findings/${f.id}`} className="font-medium hover:underline" onClick={(e) => e.stopPropagation()}>
                  {f.title}
                </Link>
                <div className="font-mono text-xs text-muted">{f.check_id}</div>
              </td>
              <td className="text-muted">{label(f.category)}</td>
              <td className="text-right tabular-nums">{f.risk_score.toFixed(1)}</td>
              <td>
                <StatusBadge status={f.status} />
              </td>
              {showAssessment && <td className="text-muted">{when(f.last_observed_at)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AssessmentTable({ assessments }: { assessments: Assessment[] }) {
  if (assessments.length === 0) return <Empty>No assessments yet.</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="dense w-full">
        <thead>
          <tr>
            <th>#</th>
            <th>Assessment</th>
            <th>Kind</th>
            <th>Status</th>
            <th className="w-40">Progress</th>
            <th>Started</th>
          </tr>
        </thead>
        <tbody>
          {assessments.map((a) => (
            <tr key={a.id}>
              <td className="tabular-nums text-muted">{a.number}</td>
              <td>
                <Link href={`/assessments/${a.id}`} className="font-medium hover:underline">
                  {a.name}
                </Link>
              </td>
              <td className="text-muted">{label(a.kind)}</td>
              <td>
                <StatusBadge status={a.status} />
              </td>
              <td>
                <div className="flex items-center gap-2">
                  <Progress value={percent(a.completed_tests, a.total_tests)} />
                  <span className="text-xs text-muted tabular-nums">
                    {a.completed_tests}/{a.total_tests}
                  </span>
                </div>
              </td>
              <td className="text-muted">{when(a.started_at ?? a.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
