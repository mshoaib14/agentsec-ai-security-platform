"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button, ErrorBox, Field, Input, PageHeader, Panel, Select, TextLink } from "@/components/ui";
import { API_BASE, ApiError, readCookie } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Assessment, Page, Project, Target } from "@/lib/types";

const SOURCES = [
  { id: "garak", name: "garak", text: "The JSONL report from a garak run." },
  { id: "promptfoo", name: "promptfoo", text: "The JSON output of promptfoo eval -o results.json." },
  { id: "evalops", name: "EvalOps", text: "An EvalOps run export." },
  { id: "mcp_hub", name: "MCP Integration Hub", text: "An MCP Integration Hub audit export." },
];

const WORKFLOW = `- name: AgentSec
  # agentsec.yaml names the server; install the CLI as in docs/guides/cli.md
  run: |
    agentsec assessment run --fail-on high
    agentsec findings export --format sarif --out agentsec.sarif
  env:
    AGENTSEC_API_KEY: \${{ secrets.AGENTSEC_API_KEY }}`;

function ImportForm() {
  const router = useRouter();
  const projects = useApi<Page<Project>>("/projects", { limit: 100 });
  const [project, setProject] = useState("");
  const projectId = project || projects.data?.items[0]?.id || "";
  const targets = useApi<Target[]>(projectId ? `/projects/${projectId}/targets` : null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const file = form.get("file") as File;
    const query = new URLSearchParams({ source: String(form.get("source")), target_id: String(form.get("target_id")) });
    setBusy(true);
    setError(null);
    // Sent as the raw file, not JSON, so the API sees exactly what the tool wrote.
    const response = await fetch(`${API_BASE}/projects/${projectId}/imports?${query}`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/octet-stream", "X-CSRF-Token": readCookie("agentsec_csrf") ?? "" },
      body: file,
    });
    setBusy(false);
    if (!response.ok) {
      const body = await response.json().catch(() => null);
      setError(new ApiError(response.status, body?.error?.category ?? "internal", body?.error?.message ?? "Import failed"));
      return;
    }
    const created = (await response.json()) as Assessment;
    router.push(`/assessments/${created.id}`);
  }

  return (
    <form onSubmit={submit} className="grid gap-3 md:grid-cols-2">
      <Field label="Project">
        <Select value={projectId} onChange={(e) => setProject(e.target.value)}>
          {projects.data?.items.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Target the results belong to">
        <Select name="target_id" required>
          {targets.data?.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Source">
        <Select name="source">
          {SOURCES.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Results file">
        <Input name="file" type="file" required accept=".json,.jsonl" />
      </Field>
      <div>
        <Button type="submit" disabled={busy || !projectId}>
          Import results
        </Button>
      </div>
      <div className="md:col-span-2">
        <ErrorBox error={error} />
      </div>
    </form>
  );
}

export default function IntegrationsPage() {
  return (
    <>
      <PageHeader title="Integrations" subtitle="Bring in results from other tools, and run AgentSec from your pipeline." />
      <div className="flex flex-col gap-4">
        <Panel title="Import results">
          <div className="mb-4 grid gap-2 md:grid-cols-4">
            {SOURCES.map((s) => (
              <div key={s.id} className="rounded-md border border-line p-3">
                <div className="font-medium">{s.name}</div>
                <div className="mt-1 text-xs text-muted">{s.text}</div>
              </div>
            ))}
          </div>
          <ImportForm />
          <p className="mt-3 text-xs text-muted">Imported findings are deduplicated with AgentSec&apos;s own. PyRIT has no stable export format yet, so it is not supported.</p>
        </Panel>
        <Panel title="CLI and CI/CD">
          <p className="mb-3 text-sm">
            Create an API key in <TextLink href="/settings">Settings</TextLink>, store it as a CI secret, then add this step. The build fails when a finding at or above
            the threshold is found.
          </p>
          <pre className="overflow-x-auto rounded-md bg-sunken p-3 font-mono text-xs">{WORKFLOW}</pre>
        </Panel>
      </div>
    </>
  );
}
