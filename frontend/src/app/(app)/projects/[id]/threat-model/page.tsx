"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { Button, Empty, ErrorBox, Loading, Panel, Select, StatusBadge } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { label, when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Threat, ThreatModel } from "@/lib/types";

const LEVELS = [5, 4, 3, 2, 1];
const STATUSES = ["open", "mitigated", "accepted", "not_applicable"];

function cellTone(score: number): string {
  if (score >= 20) return "bg-critical/30";
  if (score >= 12) return "bg-high/25";
  if (score >= 6) return "bg-medium/20";
  return "bg-low/10";
}

function RiskMatrix({ threats, onPick }: { threats: Threat[]; onPick: (cell: [number, number] | null) => void }) {
  return (
    <div>
      <div className="grid grid-cols-[auto_repeat(5,1fr)] gap-1 text-xs">
        {LEVELS.map((likelihood) => (
          <div key={likelihood} className="contents">
            <div className="flex items-center pr-2 text-muted">{likelihood}</div>
            {[1, 2, 3, 4, 5].map((impact) => {
              const count = threats.filter((t) => t.likelihood === likelihood && t.impact_level === impact).length;
              return (
                <button
                  key={impact}
                  onClick={() => onPick(count ? [likelihood, impact] : null)}
                  className={`flex h-10 items-center justify-center rounded font-semibold tabular-nums ${cellTone(likelihood * impact)}`}
                  aria-label={`Likelihood ${likelihood}, impact ${impact}: ${count} threats`}
                >
                  {count || ""}
                </button>
              );
            })}
          </div>
        ))}
        <div />
        {[1, 2, 3, 4, 5].map((i) => (
          <div key={i} className="text-center text-muted">
            {i}
          </div>
        ))}
      </div>
      <div className="mt-1 flex justify-between text-xs text-muted">
        <span>↑ Likelihood</span>
        <span>Impact →</span>
      </div>
    </div>
  );
}

function ThreatRow({ projectId, threat }: { projectId: string; threat: Threat }) {
  const update = useAction<Record<string, unknown>>("PATCH", `/projects/${projectId}/threats/${threat.id}`, [`/projects/${projectId}/threat-model`]);
  const [open, setOpen] = useState(false);
  const frameworks = [...(threat.frameworks.owasp_llm ?? []), ...(threat.frameworks.mitre_atlas ?? [])];
  return (
    <>
      <tr>
        <td className="font-mono text-xs">{threat.code}</td>
        <td>
          <button className="text-left font-medium hover:underline" onClick={() => setOpen(!open)}>
            {threat.title}
          </button>
          <div className="text-xs text-muted">{threat.affected_asset}</div>
        </td>
        <td>
          <div className="flex flex-wrap gap-1">
            {frameworks.map((f) => (
              <span key={f.id} title={f.name} className="rounded border border-line px-1 font-mono text-xs">
                {f.id}
              </span>
            ))}
          </div>
        </td>
        {(["likelihood", "impact_level"] as const).map((field) => (
          <td key={field}>
            <Select aria-label={label(field)} value={threat[field]} onChange={(e) => update.mutate({ [field]: Number(e.target.value) })}>
              {[1, 2, 3, 4, 5].map((n) => (
                <option key={n}>{n}</option>
              ))}
            </Select>
          </td>
        ))}
        <td>
          <Select aria-label="Status" value={threat.status} onChange={(e) => update.mutate({ status: e.target.value })}>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {label(s)}
              </option>
            ))}
          </Select>
        </td>
      </tr>
      {open && (
        <tr>
          <td />
          <td colSpan={5} className="text-sm">
            <p>{threat.description}</p>
            <p className="mt-2 text-muted">Impact: {threat.impact}</p>
            {threat.recommended_tests.length > 0 && (
              <p className="mt-2 text-xs">
                Tests: <span className="font-mono">{threat.recommended_tests.join(", ")}</span>
              </p>
            )}
            <ErrorBox error={update.error} />
          </td>
        </tr>
      )}
    </>
  );
}

export default function ThreatModelPage() {
  const { id } = useParams<{ id: string }>();
  const model = useApi<ThreatModel>(`/projects/${id}/threat-model`);
  const generate = useAction<undefined>("POST", `/projects/${id}/threat-model`, [`/projects/${id}/threat-model`]);
  const [cell, setCell] = useState<[number, number] | null>(null);
  const missing = model.error instanceof ApiError && model.error.status === 404;
  if (model.isLoading) return <Loading />;

  const threats = model.data?.threats ?? [];
  const shown = cell ? threats.filter((t) => t.likelihood === cell[0] && t.impact_level === cell[1]) : threats;
  const action = (
    <Button onClick={() => generate.mutate(undefined)} disabled={generate.isPending}>
      {model.data ? "Rebuild from architecture" : "Build threat model"}
    </Button>
  );

  return (
    <div className="flex flex-col gap-4">
      <ErrorBox error={generate.error ?? (missing ? null : model.error)} />
      {!model.data ? (
        <Panel title="Threat model" actions={action}>
          <Empty>No threat model yet. Build one from the project&apos;s components; each threat maps to the OWASP LLM Top 10 and MITRE ATLAS.</Empty>
        </Panel>
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="Risk matrix">
              <RiskMatrix threats={threats} onPick={setCell} />
            </Panel>
            <Panel title={`Version ${model.data.version}`} className="lg:col-span-2" actions={action}>
              <div className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
                {STATUSES.map((s) => (
                  <div key={s}>
                    <div className="text-xs text-muted">{label(s)}</div>
                    <div className="text-xl font-semibold tabular-nums">{threats.filter((t) => t.status === s).length}</div>
                  </div>
                ))}
              </div>
              <p className="mt-4 text-xs text-muted">Built {when(model.data.created_at)}. Changes to likelihood, impact and status are kept with each threat.</p>
            </Panel>
          </div>
          <Panel
            title={cell ? `Threats at likelihood ${cell[0]}, impact ${cell[1]}` : `Threats · ${threats.length}`}
            actions={cell && <Button variant="secondary" onClick={() => setCell(null)}>Show all</Button>}
          >
            <div className="overflow-x-auto">
              <table className="dense w-full">
                <thead>
                  <tr>
                    <th>Code</th>
                    <th>Threat</th>
                    <th>Frameworks</th>
                    <th>Likelihood</th>
                    <th>Impact</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((t) => (
                    <ThreatRow key={t.id} projectId={id} threat={t} />
                  ))}
                </tbody>
              </table>
            </div>
            {shown.length === 0 && <StatusBadge status="none" />}
          </Panel>
        </>
      )}
    </div>
  );
}
