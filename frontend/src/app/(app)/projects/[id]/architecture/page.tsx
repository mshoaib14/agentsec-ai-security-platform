"use client";

import { useParams } from "next/navigation";
import { type FormEvent } from "react";
import { Button, Empty, ErrorBox, Field, Input, Loading, Panel, Select } from "@/components/ui";
import { label } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Asset } from "@/lib/types";

const KINDS = [
  "model",
  "agent",
  "tool",
  "retriever",
  "vector_store",
  "document_source",
  "api",
  "data_store",
  "source_repository",
  "external_service",
  "user_interface",
];

// The properties the threat model reads: trust boundaries, tool permissions and data sensitivity.
const FLAGS = [
  { key: "reads_external_content", text: "Reads outside content" },
  { key: "external", text: "Acts outside the system" },
  { key: "destructive", text: "Can change or delete data" },
  { key: "financial", text: "Moves money" },
  { key: "multi_tenant", text: "Shared across tenants" },
  { key: "sensitive", text: "Holds sensitive data" },
  { key: "sensitive_context", text: "Sees sensitive context" },
];

function propertyLabels(properties: Record<string, unknown>): string[] {
  const flags = FLAGS.filter((f) => properties[f.key]).map((f) => f.text);
  return properties.exposure === "internet" ? ["Internet-facing", ...flags] : flags;
}

function NewAsset({ projectId, assets }: { projectId: string; assets: Asset[] }) {
  const create = useAction<Record<string, unknown>>("POST", `/projects/${projectId}/assets`, [`/projects/${projectId}`]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const properties: Record<string, unknown> = Object.fromEntries(form.getAll("flags").map((flag) => [String(flag), true]));
    if (form.get("internet")) properties.exposure = "internet";
    await create.mutateAsync({
      kind: form.get("kind"),
      name: form.get("name"),
      description: form.get("description") || null,
      properties,
      connects_to: form.getAll("connects_to"),
    });
    formElement.reset();
  }
  return (
    <Panel title="Add a component">
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-4">
        <Field label="Kind">
          <Select name="kind">
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {label(k)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Name">
          <Input name="name" required />
        </Field>
        <Field label="Description">
          <Input name="description" />
        </Field>
        <Field label="Connects to">
          <select name="connects_to" multiple className="h-20 rounded-md border border-line bg-panel text-sm">
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </Field>
        <fieldset className="flex flex-wrap gap-x-4 gap-y-1 text-sm md:col-span-4">
          <legend className="mb-1 font-medium">Trust and permissions</legend>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" name="internet" /> Internet-facing
          </label>
          {FLAGS.map((f) => (
            <label key={f.key} className="flex items-center gap-1.5">
              <input type="checkbox" name="flags" value={f.key} /> {f.text}
            </label>
          ))}
        </fieldset>
        <div>
          <Button type="submit" disabled={create.isPending}>
            Add component
          </Button>
        </div>
        <div className="md:col-span-4">
          <ErrorBox error={create.error} />
        </div>
      </form>
    </Panel>
  );
}

export default function Architecture() {
  const { id } = useParams<{ id: string }>();
  const assets = useApi<Asset[]>(`/projects/${id}/assets`);
  if (assets.isLoading) return <Loading />;
  const list = assets.data ?? [];
  const names = new Map(list.map((a) => [a.id, a.name]));
  const kinds = KINDS.filter((k) => list.some((a) => a.kind === k));
  return (
    <div className="flex flex-col gap-4">
      <ErrorBox error={assets.error} />
      <Panel title={`Components · ${list.length}`}>
        {list.length === 0 ? (
          <Empty>Describe the application: its models, agents, tools, retrievers and data stores. The threat model is built from this map.</Empty>
        ) : (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {kinds.map((kind) => (
              <div key={kind}>
                <div className="mb-2 text-xs font-medium tracking-wide text-muted uppercase">{label(kind)}</div>
                <div className="flex flex-col gap-2">
                  {list
                    .filter((a) => a.kind === kind)
                    .map((a) => (
                      <div key={a.id} className="rounded-md border border-line bg-sunken p-3">
                        <div className="font-medium">{a.name}</div>
                        {a.description && <div className="mt-0.5 text-xs text-muted">{a.description}</div>}
                        {propertyLabels(a.properties).length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {propertyLabels(a.properties).map((text) => (
                              <span key={text} className="rounded bg-high/10 px-1.5 py-0.5 text-xs text-high">
                                {text}
                              </span>
                            ))}
                          </div>
                        )}
                        {a.connects_to.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {a.connects_to.map((target) => (
                              <span key={target} className="rounded border border-line px-1.5 py-0.5 text-xs">
                                → {names.get(target) ?? "removed"}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
      <NewAsset projectId={id} assets={list} />
    </div>
  );
}
