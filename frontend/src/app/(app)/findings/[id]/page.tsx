"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { Assignment, Comments, Retests, StatusChange } from "@/components/finding-actions";
import { Empty, ErrorBox, Json, Loading, PageHeader, Panel, SeverityBadge, StatusBadge, Tabs } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { label, when } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { Action, Evidence, FindingDetail } from "@/lib/types";

const TABS = ["Details", "Evidence", "Remediation", "Retests", "Comments"];

function Fact({ name, children }: { name: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-xs text-muted">{name}</div>
      <div className="mt-0.5">{children}</div>
    </div>
  );
}

function Details({ finding }: { finding: FindingDetail }) {
  const frameworks = [...(finding.frameworks.owasp_llm ?? []), ...(finding.frameworks.mitre_atlas ?? [])];
  return (
    <div className="flex flex-col gap-5 text-sm">
      <p>{finding.description}</p>
      <div className="grid gap-4 md:grid-cols-2">
        <Fact name="Expected">{finding.expected_behavior}</Fact>
        <Fact name="Observed">{finding.actual_behavior}</Fact>
      </div>
      <Fact name="Business impact">{finding.business_impact}</Fact>
      {finding.reproduction_steps.length > 0 && (
        <Fact name="Reproduction">
          <ol className="list-decimal space-y-1 pl-5">
            {finding.reproduction_steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </Fact>
      )}
      <div className="flex flex-wrap gap-1">
        {frameworks.map((f) => (
          <span key={f.id} className="rounded border border-line px-1.5 py-0.5 text-xs">
            <span className="font-mono">{f.id}</span> {f.name}
          </span>
        ))}
        {(finding.frameworks.cwe ?? []).map((c) => (
          <span key={c} className="rounded border border-line px-1.5 py-0.5 font-mono text-xs">
            {c}
          </span>
        ))}
      </div>
      {finding.risk.reasoning && (
        <Fact name="Why this risk score">
          <ul className="list-disc space-y-0.5 pl-5 text-muted">
            {finding.risk.reasoning.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </Fact>
      )}
    </div>
  );
}

function EvidenceView({ findingId }: { findingId: string }) {
  const evidence = useApi<Evidence[]>(`/findings/${findingId}/evidence`);
  const [open, setOpen] = useState(0);
  if (evidence.isLoading) return <Loading />;
  if (evidence.error instanceof ApiError && evidence.error.status === 403) return <Empty>Your role cannot read evidence. Ask an admin for access.</Empty>;
  if (!evidence.data) return <ErrorBox error={evidence.error} />;
  if (evidence.data.length === 0) return <Empty>No evidence recorded.</Empty>;
  const item = evidence.data[open] ?? evidence.data[0];
  return (
    <div className="grid gap-4 lg:grid-cols-[14rem_1fr]">
      <ul className="flex flex-col gap-1">
        {evidence.data.map((e, i) => (
          <li key={e.id}>
            <button onClick={() => setOpen(i)} className={`w-full rounded-md px-2 py-1.5 text-left text-xs ${i === open ? "bg-sunken font-medium" : "text-muted hover:bg-sunken"}`}>
              {label(e.kind)} · {when(e.captured_at)}
              <div className="font-mono">{e.verification}</div>
            </button>
          </li>
        ))}
      </ul>
      {item && (
        <div className="flex min-w-0 flex-col gap-3">
          {item.detection.reason && <p className="text-sm">{item.detection.reason}</p>}
          {(item.detection.signals ?? []).map((s, i) => (
            <div key={i} className="rounded-md border border-high/40 bg-high/5 p-2 text-xs">
              <span className="font-medium">{label(s.kind)}</span>: {s.detail}
              {s.excerpt && <code className="mt-1 block font-mono">{s.excerpt}</code>}
            </div>
          ))}
          <div className="grid gap-3 xl:grid-cols-2">
            <div>
              <div className="mb-1 text-xs text-muted">Request (redacted)</div>
              <Json value={item.request} />
            </div>
            <div>
              <div className="mb-1 text-xs text-muted">Response (redacted)</div>
              <Json value={item.response} />
            </div>
          </div>
          <p className="font-mono text-xs text-muted">
            {item.size_bytes} bytes · confidence {Math.round(item.confidence * 100)}%
          </p>
        </div>
      )}
    </div>
  );
}

function Remediation({ finding }: { finding: FindingDetail }) {
  const history = useApi<Action[]>(`/findings/${finding.id}/remediation`);
  const fix = finding.remediation;
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <div className="flex flex-col gap-3 text-sm">
        {fix.summary && <p className="font-medium">{fix.summary}</p>}
        {fix.steps && (
          <ol className="list-decimal space-y-1 pl-5">
            {fix.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        )}
        {fix.verification && <Fact name="How to verify">{fix.verification}</Fact>}
        {fix.effort && <Fact name="Effort">{label(fix.effort)}</Fact>}
      </div>
      <div>
        <div className="mb-2 text-xs font-medium tracking-wide text-muted uppercase">History</div>
        <ol className="space-y-2 border-l border-line pl-4">
          {history.data?.map((h) => (
            <li key={h.id} className="text-sm">
              <div className="text-xs text-muted">{when(h.created_at)}</div>
              <div>
                {label(h.action)}
                {h.to_status && (
                  <>
                    {" "}
                    → <StatusBadge status={h.to_status} />
                  </>
                )}
              </div>
              {h.note && <p className="text-xs text-muted">{h.note}</p>}
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const [tab, setTab] = useState(TABS[0] as string);
  const { data: finding, error, isLoading } = useApi<FindingDetail>(`/findings/${id}`, undefined, 5_000);
  if (isLoading) return <Loading />;
  if (!finding) return <ErrorBox error={error} />;
  return (
    <>
      <PageHeader
        title={finding.title}
        subtitle={
          <>
            <Link href={`/assessments/${finding.assessment_id}`} className="hover:underline">
              Assessment
            </Link>{" "}
            · <span className="font-mono">{finding.check_id}</span> · {finding.affected_component}
          </>
        }
      />
      <div className="grid gap-4 lg:grid-cols-[1fr_18rem]">
        <div className="min-w-0">
          <Tabs tabs={TABS} active={tab} onChange={setTab} />
          <Panel>
            {tab === "Details" && <Details finding={finding} />}
            {tab === "Evidence" && <EvidenceView findingId={id} />}
            {tab === "Remediation" && <Remediation finding={finding} />}
            {tab === "Retests" && <Retests finding={finding} />}
            {tab === "Comments" && <Comments findingId={id} />}
          </Panel>
        </div>
        <div className="flex flex-col gap-4">
          <Panel>
            <div className="grid grid-cols-2 gap-3 text-sm">
              <Fact name="Severity">
                <SeverityBadge severity={finding.severity} />
              </Fact>
              <Fact name="Status">
                <StatusBadge status={finding.status} />
              </Fact>
              <Fact name="Risk score">
                <span className="text-lg font-semibold tabular-nums">{finding.risk_score.toFixed(1)}</span>
              </Fact>
              <Fact name="Confidence">{Math.round(finding.confidence * 100)}%</Fact>
              {finding.cvss && (
                <div className="col-span-2">
                  <Fact name={`CVSS ${finding.cvss.base_score} · ${label(finding.cvss.rating)}`}>
                    <code className="font-mono text-xs break-all">{finding.cvss.vector}</code>
                  </Fact>
                </div>
              )}
              <Fact name="First seen">{when(finding.first_discovered_at)}</Fact>
              <Fact name="Last seen">{when(finding.last_observed_at)}</Fact>
            </div>
          </Panel>
          <Panel title="Status">
            <StatusChange key={finding.status} finding={finding} />
          </Panel>
          <Panel title="Assignment">
            <Assignment key={`${finding.assignee_id}-${finding.due_date}`} finding={finding} />
          </Panel>
        </div>
      </div>
    </>
  );
}
