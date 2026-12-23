"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button, Empty, ErrorBox, Field, Input, Loading, PageHeader, Panel, Select, TextArea } from "@/components/ui";
import { when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Page, Project } from "@/lib/types";

const RATINGS = [1, 2, 3, 4, 5];

function NewProject({ onDone }: { onDone: () => void }) {
  const router = useRouter();
  const create = useAction<Record<string, unknown>, Project>("POST", "/projects", ["/projects"]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const project = await create.mutateAsync({
      name: form.get("name"),
      description: form.get("description") || null,
      business_criticality: Number(form.get("business_criticality")),
      data_sensitivity: Number(form.get("data_sensitivity")),
    });
    onDone();
    router.push(`/projects/${project.id}`);
  }

  return (
    <Panel title="New project" className="mb-4">
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-2">
        <Field label="Name">
          <Input name="name" required maxLength={200} />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Business criticality" hint="1 low – 5 critical">
            <Select name="business_criticality" defaultValue={3}>
              {RATINGS.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </Select>
          </Field>
          <Field label="Data sensitivity" hint="1 public – 5 regulated">
            <Select name="data_sensitivity" defaultValue={3}>
              {RATINGS.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="md:col-span-2">
          <Field label="Description">
            <TextArea name="description" maxLength={4000} />
          </Field>
        </div>
        <div className="flex gap-2 md:col-span-2">
          <Button type="submit" disabled={create.isPending}>
            Create project
          </Button>
          <Button type="button" variant="secondary" onClick={onDone}>
            Cancel
          </Button>
        </div>
        <div className="md:col-span-2">
          <ErrorBox error={create.error} />
        </div>
      </form>
    </Panel>
  );
}

export default function ProjectsPage() {
  const [creating, setCreating] = useState(false);
  const [search, setSearch] = useState("");
  const { data, error, isLoading } = useApi<Page<Project>>("/projects", { limit: 100 });
  const projects = (data?.items ?? []).filter((p) => p.name.toLowerCase().includes(search.toLowerCase()));
  return (
    <>
      <PageHeader title="Projects" subtitle="Each project is one AI application, its assets, targets and scope." actions={<Button onClick={() => setCreating(true)}>New project</Button>} />
      {creating && <NewProject onDone={() => setCreating(false)} />}
      <ErrorBox error={error} />
      <Panel title={`${data?.total ?? 0} projects`} actions={<Input placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search projects" />}>
        {isLoading ? (
          <Loading />
        ) : projects.length === 0 ? (
          <Empty>No projects yet. Create one to start mapping your application.</Empty>
        ) : (
          <table className="dense w-full">
            <thead>
              <tr>
                <th>Project</th>
                <th>Criticality</th>
                <th>Data sensitivity</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => (
                <tr key={p.id}>
                  <td>
                    <Link href={`/projects/${p.id}`} className="font-medium hover:underline">
                      {p.name}
                    </Link>
                    {p.description && <div className="line-clamp-1 text-xs text-muted">{p.description}</div>}
                  </td>
                  <td className="tabular-nums">{p.business_criticality}/5</td>
                  <td className="tabular-nums">{p.data_sensitivity}/5</td>
                  <td className="text-muted">{when(p.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}
