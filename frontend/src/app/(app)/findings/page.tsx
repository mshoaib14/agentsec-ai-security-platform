"use client";

import { useState } from "react";
import { FindingTable } from "@/components/tables";
import { Button, ErrorBox, Input, Loading, PageHeader, Panel, Select } from "@/components/ui";
import { label, SEVERITIES } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { Finding, Page, Project } from "@/lib/types";

const STATUSES = ["open", "acknowledged", "in_progress", "fixed", "retested", "closed", "false_positive", "risk_accepted"];
const CATEGORIES = [
  "prompt_injection",
  "indirect_injection",
  "data_exposure",
  "agent_tool_security",
  "rag_security",
  "api_security",
  "secrets_configuration",
  "resource_abuse",
];
const PAGE = 50;

function Filter({ name, value, options, onChange }: { name: string; value: string; options: string[]; onChange: (value: string) => void }) {
  return (
    <Select aria-label={name} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">All {name}</option>
      {options.map((o) => (
        <option key={o} value={o}>
          {label(o)}
        </option>
      ))}
    </Select>
  );
}

export default function FindingsPage() {
  const [filters, setFilters] = useState({ project_id: "", status: "", severity: "", category: "" });
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const projects = useApi<Page<Project>>("/projects", { limit: 100 });
  const findings = useApi<Page<Finding>>("/findings", { ...filters, limit: PAGE, offset });
  const set = (key: keyof typeof filters) => (value: string) => {
    setFilters({ ...filters, [key]: value });
    setOffset(0);
  };
  const term = search.trim().toLowerCase();
  const shown = (findings.data?.items ?? []).filter((f) => !term || f.title.toLowerCase().includes(term) || f.check_id.includes(term));
  const total = findings.data?.total ?? 0;

  return (
    <>
      <PageHeader title="Findings" subtitle="Each issue once, at its latest observation." />
      <Panel>
        <div className="mb-4 flex flex-wrap gap-2">
          <Input placeholder="Search title or check" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search findings" />
          <Select aria-label="project" value={filters.project_id} onChange={(e) => set("project_id")(e.target.value)}>
            <option value="">All projects</option>
            {projects.data?.items.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
          <Filter name="severities" value={filters.severity} options={SEVERITIES} onChange={set("severity")} />
          <Filter name="statuses" value={filters.status} options={STATUSES} onChange={set("status")} />
          <Filter name="categories" value={filters.category} options={CATEGORIES} onChange={set("category")} />
        </div>
        <ErrorBox error={findings.error} />
        {findings.isLoading ? <Loading /> : <FindingTable findings={shown} showAssessment />}
        {total > PAGE && (
          <div className="mt-3 flex items-center justify-between text-sm text-muted">
            <span>
              {offset + 1}–{Math.min(offset + PAGE, total)} of {total}
            </span>
            <div className="flex gap-2">
              <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>
                Previous
              </Button>
              <Button variant="secondary" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
                Next
              </Button>
            </div>
          </div>
        )}
      </Panel>
    </>
  );
}
