"use client";

import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { api } from "@/lib/api";
import { label } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { Assessment, ScopeValidation, Suite, Target } from "@/lib/types";
import { Button, ErrorBox, Field, Input, Panel, Select } from "./ui";

function SuitePicker({ suites, chosen, toggle }: { suites: Suite[]; chosen: Set<string>; toggle: (id: string) => void }) {
  return (
    <div className="grid gap-2 md:grid-cols-2">
      {suites.map((suite) => (
        <label key={suite.id} className={`flex cursor-pointer gap-2 rounded-md border p-3 ${chosen.has(suite.id) ? "border-accent bg-accent/5" : "border-line"}`}>
          <input type="checkbox" checked={chosen.has(suite.id)} onChange={() => toggle(suite.id)} className="mt-0.5" />
          <span>
            <span className="font-medium">{suite.name}</span>
            <span className="ml-2 text-xs text-muted">{suite.tests.length} tests</span>
            <span className="block text-xs text-muted">{suite.description}</span>
          </span>
        </label>
      ))}
    </div>
  );
}

function Review({ result }: { result: ScopeValidation }) {
  if (!result.allowed) return <p className="text-sm text-critical">The scope refuses this run: {result.reason}</p>;
  const skipped = result.checks.filter((c) => c.skip_reason || c.refused.length);
  return (
    <div className="text-sm">
      <p className="text-ok">
        {result.probes} probes across {result.checks.length} checks will run against scope version {result.scope_version}, within a budget of {result.max_requests} requests.
      </p>
      {skipped.length > 0 && (
        <details className="mt-2">
          <summary className="cursor-pointer text-muted">{skipped.length} checks skipped or limited by scope</summary>
          <ul className="mt-1 space-y-0.5 text-xs text-muted">
            {skipped.map((c) => (
              <li key={c.id}>
                <span className="font-mono">{c.id}</span>: {c.skip_reason ?? c.refused.join("; ")}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

export function NewAssessment({ projectId }: { projectId: string }) {
  const router = useRouter();
  const targets = useApi<Target[]>(`/projects/${projectId}/targets`);
  const suites = useApi<Suite[]>("/catalog/suites");
  const [name, setName] = useState("Baseline assessment");
  const [target, setTarget] = useState("");
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [review, setReview] = useState<ScopeValidation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  // One key per form, so a double click or a retry never starts two runs.
  const key = useRef(crypto.randomUUID());
  const targetId = target || targets.data?.[0]?.id || "";

  function toggle(id: string) {
    const next = new Set(chosen);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setChosen(next);
    setReview(null);
  }

  async function step(run: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await run();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  const reviewScope = () =>
    step(async () => {
      setReview(await api<ScopeValidation>(`/projects/${projectId}/scope/validate`, { method: "POST", body: { target_id: targetId, suites: [...chosen] } }));
    });

  const start = () =>
    step(async () => {
      const created = await api<Assessment>(`/projects/${projectId}/assessments`, {
        method: "POST",
        body: { name, target_id: targetId, suites: [...chosen] },
        headers: { "Idempotency-Key": key.current },
      });
      router.push(`/assessments/${created.id}`);
    });

  return (
    <Panel title="New assessment">
      <div className="flex flex-col gap-4">
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Name">
            <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
          </Field>
          <Field label="Target">
            <Select
              value={targetId}
              onChange={(e) => {
                setTarget(e.target.value);
                setReview(null);
              }}
            >
              {targets.data?.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} · {label(t.environment)}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <div>
          <div className="mb-2 text-sm font-medium">Suites</div>
          <SuitePicker suites={suites.data ?? []} chosen={chosen} toggle={toggle} />
        </div>
        {review && <Review result={review} />}
        <ErrorBox error={error} />
        <div className="flex gap-2">
          <Button variant="secondary" onClick={reviewScope} disabled={busy || !targetId || chosen.size === 0}>
            Review scope
          </Button>
          <Button onClick={start} disabled={busy || !review?.allowed || !name}>
            Start assessment
          </Button>
        </div>
      </div>
    </Panel>
  );
}
