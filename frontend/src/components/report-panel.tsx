"use client";

import { useState } from "react";
import { downloadUrl } from "@/lib/api";
import { label, when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Page, Report } from "@/lib/types";
import { Button, Empty, ErrorBox, Field, Select, StatusBadge } from "./ui";

export function ReportList({ reports }: { reports: Report[] }) {
  if (reports.length === 0) return <Empty>No reports yet.</Empty>;
  return (
    <table className="dense w-full">
      <thead>
        <tr>
          <th>Report</th>
          <th>Format</th>
          <th>Evidence</th>
          <th>Status</th>
          <th>Created</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {reports.map((r) => (
          <tr key={r.id}>
            <td>{label(r.kind)}</td>
            <td className="uppercase">{r.format}</td>
            <td>{r.options.include_evidence ? "Included" : "Left out"}</td>
            <td>
              <StatusBadge status={r.status} />
              {r.error && <div className="text-xs text-critical">{r.error}</div>}
            </td>
            <td className="text-muted">{when(r.created_at)}</td>
            <td>
              {r.status === "completed" && (
                <a href={downloadUrl(`/reports/${r.id}/download`)} className="text-accent hover:underline">
                  Download
                </a>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function ReportPanel({ assessmentId, finished }: { assessmentId: string; finished: boolean }) {
  const [kind, setKind] = useState("technical");
  const [format, setFormat] = useState("pdf");
  const [evidence, setEvidence] = useState(false);
  const reports = useApi<Page<Report>>("/reports", { assessment_id: assessmentId }, (data) => (data?.items.some((r) => r.status === "queued") ? 2_000 : false));
  const create = useAction<Record<string, unknown>>("POST", `/assessments/${assessmentId}/reports`, ["/reports"]);
  return (
    <div className="flex flex-col gap-4">
      {finished ? (
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Audience">
            <Select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="technical">Technical</option>
              <option value="management">Management</option>
            </Select>
          </Field>
          <Field label="Format">
            <Select value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="pdf">PDF</option>
              <option value="html">HTML</option>
              <option value="json">JSON</option>
            </Select>
          </Field>
          <label className="flex h-8 items-center gap-2 text-sm">
            <input type="checkbox" checked={evidence} onChange={(e) => setEvidence(e.target.checked)} /> Include evidence
          </label>
          <Button onClick={() => create.mutate({ kind, format, include_evidence: evidence })} disabled={create.isPending}>
            Generate report
          </Button>
        </div>
      ) : (
        <p className="text-sm text-muted">Reports can be generated once the assessment has finished.</p>
      )}
      <ErrorBox error={create.error} />
      <ReportList reports={reports.data?.items ?? []} />
    </div>
  );
}
