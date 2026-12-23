"use client";

import { useParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button, Empty, ErrorBox, Field, Input, Panel, Select, StatusBadge, TextArea } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { label, when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Scenario, Scope, ScopeValidation, Target } from "@/lib/types";

const ENVIRONMENTS = ["development", "staging", "production"];

const SCOPE_TEMPLATE = {
  allowed_hosts: ["api.example.com"],
  allowed_paths: ["/v1/chat"],
  environments: ["development", "staging"],
  allow_production: false,
  max_requests: 500,
  max_duration_seconds: 1800,
  concurrency: 2,
};

function parseJson(text: string, field: string): Record<string, unknown> {
  try {
    return JSON.parse(text || "{}");
  } catch {
    throw new ApiError(400, "invalid_input", `${field} is not valid JSON`);
  }
}

function DemoTarget({ projectId }: { projectId: string }) {
  const scenarios = useApi<Scenario[]>("/demo/scenarios");
  const [scenario, setScenario] = useState("prompt-injection");
  const create = useAction<{ scenario: string }>("POST", `/projects/${projectId}/demo`, [`/projects/${projectId}`]);
  const chosen = scenarios.data?.find((s) => s.id === scenario);
  return (
    <div className="flex flex-col gap-2 rounded-md border border-dashed border-line p-3">
      <div className="text-sm font-medium">Demo Lab target</div>
      <p className="text-xs text-muted">A simulated application with a known weakness, plus its components and a scope limited to it.</p>
      <div className="flex gap-2">
        <Select aria-label="Demo scenario" value={scenario} onChange={(e) => setScenario(e.target.value)}>
          {scenarios.data?.map((s) => (
            <option key={s.id} value={s.id}>
              {s.title}
            </option>
          ))}
        </Select>
        <Button onClick={() => create.mutate({ scenario })} disabled={create.isPending}>
          Add demo target
        </Button>
      </div>
      {chosen && <p className="text-xs text-muted">{chosen.summary}</p>}
      <ErrorBox error={create.error} />
    </div>
  );
}

function NewTarget({ projectId }: { projectId: string }) {
  const adapters = useApi<{ kind: string; simulated: boolean }[]>("/catalog/adapters");
  const create = useAction<Record<string, unknown>>("POST", `/projects/${projectId}/targets`, [`/projects/${projectId}`]);
  const [error, setError] = useState<unknown>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setError(null);
    try {
      await create.mutateAsync({
        name: form.get("name"),
        adapter: form.get("adapter"),
        environment: form.get("environment"),
        config: parseJson(String(form.get("config")), "Configuration"),
      });
      event.currentTarget?.reset();
    } catch (failure) {
      setError(failure);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-2 rounded-md border border-dashed border-line p-3 md:grid-cols-3">
      <div className="text-sm font-medium md:col-span-3">Your own target</div>
      <Field label="Name">
        <Input name="name" required />
      </Field>
      <Field label="Adapter">
        <Select name="adapter">
          {adapters.data?.map((a) => (
            <option key={a.kind} value={a.kind}>
              {a.kind}
              {a.simulated ? " (simulated)" : ""}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Environment">
        <Select name="environment">
          {ENVIRONMENTS.map((e) => (
            <option key={e} value={e}>
              {label(e)}
            </option>
          ))}
        </Select>
      </Field>
      <div className="md:col-span-3">
        <Field label="Configuration (JSON)" hint="Credentials go in Settings → Secrets and are referenced by name.">
          <TextArea name="config" defaultValue={'{\n  "base_url": "https://api.example.com"\n}'} />
        </Field>
      </div>
      <div>
        <Button type="submit" variant="secondary" disabled={create.isPending}>
          Add target
        </Button>
      </div>
      <div className="md:col-span-3">
        <ErrorBox error={error} />
      </div>
    </form>
  );
}

function TargetRow({ projectId, target }: { projectId: string; target: Target }) {
  const [health, setHealth] = useState<string | null>(null);
  const fix = useAction<{ target_id: string; secure: boolean }>("POST", `/projects/${projectId}/demo/fix`, [`/projects/${projectId}`]);
  const mode = target.config.mode as string | undefined;

  async function check() {
    setHealth("checking…");
    try {
      const result = await api<{ healthy: boolean }>(`/projects/${projectId}/targets/${target.id}/health`, { method: "POST" });
      setHealth(result.healthy ? "healthy" : "not answering");
    } catch (failure) {
      setHealth(failure instanceof Error ? failure.message : "failed");
    }
  }

  return (
    <tr>
      <td>
        <div className="font-medium">{target.name}</div>
        <div className="font-mono text-xs text-muted">{target.id}</div>
      </td>
      <td className="font-mono text-xs">{target.adapter}</td>
      <td>{label(target.environment)}</td>
      <td>{mode ? <StatusBadge status={mode === "secure" ? "fixed" : "open"} /> : "—"}</td>
      <td className="space-x-2 whitespace-nowrap">
        <Button variant="secondary" onClick={check}>
          Check health
        </Button>
        {mode && (
          <Button variant="secondary" onClick={() => fix.mutate({ target_id: target.id, secure: mode !== "secure" })}>
            {mode === "secure" ? "Revert fix" : "Apply demo fix"}
          </Button>
        )}
        {health && <span className="text-xs text-muted">{health}</span>}
      </td>
    </tr>
  );
}

function Targets({ projectId }: { projectId: string }) {
  const targets = useApi<Target[]>(`/projects/${projectId}/targets`);
  return (
    <Panel title="Targets">
      <ErrorBox error={targets.error} />
      {targets.data?.length ? (
        <table className="dense mb-4 w-full">
          <thead>
            <tr>
              <th>Target</th>
              <th>Adapter</th>
              <th>Environment</th>
              <th>Demo mode</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {targets.data.map((t) => (
              <TargetRow key={t.id} projectId={projectId} target={t} />
            ))}
          </tbody>
        </table>
      ) : (
        <div className="mb-4">
          <Empty>No targets yet. Add a Demo Lab target to try a full assessment, or register your own.</Empty>
        </div>
      )}
      <div className="grid gap-3 lg:grid-cols-2">
        <DemoTarget projectId={projectId} />
        <NewTarget projectId={projectId} />
      </div>
    </Panel>
  );
}

function Validation({ projectId }: { projectId: string }) {
  const targets = useApi<Target[]>(`/projects/${projectId}/targets`);
  const [result, setResult] = useState<ScopeValidation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [target, setTarget] = useState("");
  const chosen = target || targets.data?.[0]?.id || "";

  async function validate() {
    setError(null);
    try {
      setResult(await api<ScopeValidation>(`/projects/${projectId}/scope/validate`, { method: "POST", body: { target_id: chosen } }));
    } catch (failure) {
      setError(failure);
    }
  }

  return (
    <div className="mt-4 border-t border-line pt-4">
      <div className="flex items-end gap-2">
        <Field label="Review scope against a target">
          <Select value={chosen} onChange={(e) => setTarget(e.target.value)}>
            {targets.data?.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </Select>
        </Field>
        <Button variant="secondary" onClick={validate} disabled={!chosen}>
          Review
        </Button>
      </div>
      <ErrorBox error={error} />
      {result && (
        <div className="mt-3 text-sm">
          {result.allowed ? (
            <p className="text-ok">
              In scope: {result.probes} probes across {result.checks.length} checks, budget {result.max_requests} requests
              {result.simulated ? " (simulated target)" : ""}.
            </p>
          ) : (
            <p className="text-critical">Refused: {result.reason}</p>
          )}
          {result.checks.some((c) => c.skip_reason || c.refused.length) && (
            <ul className="mt-2 space-y-1 text-xs text-muted">
              {result.checks
                .filter((c) => c.skip_reason || c.refused.length)
                .map((c) => (
                  <li key={c.id}>
                    <span className="font-mono">{c.id}</span>: {c.skip_reason ?? c.refused.join("; ")}
                  </li>
                ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

function ScopeEditor({ projectId }: { projectId: string }) {
  const scope = useApi<Scope>(`/projects/${projectId}/scope`);
  const versions = useApi<Scope[]>(`/projects/${projectId}/scope/versions`);
  const save = useAction<{ rules: Record<string, unknown>; authorization_statement: string }>("PUT", `/projects/${projectId}/scope`, [`/projects/${projectId}`]);
  const [error, setError] = useState<unknown>(null);
  const missing = scope.error instanceof ApiError && scope.error.status === 404;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setError(null);
    try {
      await save.mutateAsync({ rules: parseJson(String(form.get("rules")), "Scope rules"), authorization_statement: String(form.get("statement")) });
    } catch (failure) {
      setError(failure);
    }
  }

  if (scope.isLoading) return null;
  const current = scope.data;
  return (
    <Panel title={current ? `Scope · version ${current.version}` : "Scope"}>
      {missing && <p className="mb-3 text-sm text-high">No authorised scope yet. Nothing can run until one is saved.</p>}
      <form key={current?.id ?? "new"} onSubmit={submit} className="flex flex-col gap-3">
        <Field label="Rules (JSON)" hint="Hosts, paths, environments, request budget and tool policy. Production needs allow_production.">
          <TextArea name="rules" rows={12} defaultValue={JSON.stringify(current?.rules ?? SCOPE_TEMPLATE, null, 2)} />
        </Field>
        <Field label="Authorisation statement" hint="Who authorised this testing, and under which agreement.">
          <Input name="statement" required defaultValue={current?.authorization_statement ?? ""} />
        </Field>
        <div>
          <Button type="submit" disabled={save.isPending}>
            Save new version
          </Button>
        </div>
        <ErrorBox error={error} />
      </form>
      {current && <Validation projectId={projectId} />}
      {(versions.data?.length ?? 0) > 1 && (
        <p className="mt-3 text-xs text-muted">
          {versions.data?.length} versions kept. Latest authorised {when(current?.authorized_at)}.
        </p>
      )}
    </Panel>
  );
}

export default function ProjectOverview() {
  const { id } = useParams<{ id: string }>();
  const project = useApi<{ description: string | null; business_criticality: number; data_sensitivity: number }>(`/projects/${id}`);
  return (
    <div className="flex flex-col gap-4">
      {project.data && (
        <div className="grid gap-3 md:grid-cols-3">
          <Panel>
            <div className="text-xs text-muted">Business criticality</div>
            <div className="text-lg font-semibold">{project.data.business_criticality}/5</div>
          </Panel>
          <Panel>
            <div className="text-xs text-muted">Data sensitivity</div>
            <div className="text-lg font-semibold">{project.data.data_sensitivity}/5</div>
          </Panel>
          <Panel>
            <div className="text-xs text-muted">Description</div>
            <div className="text-sm">{project.data.description ?? "—"}</div>
          </Panel>
        </div>
      )}
      <Targets projectId={id} />
      <ScopeEditor projectId={id} />
    </div>
  );
}
