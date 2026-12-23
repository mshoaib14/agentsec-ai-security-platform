"use client";

import { useState } from "react";
import { NewAssessment } from "@/components/new-assessment";
import { AssessmentTable } from "@/components/tables";
import { Empty, ErrorBox, Field, Loading, PageHeader, Panel, Select, TextLink } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import type { Assessment, Page, Project } from "@/lib/types";

export default function AssessmentsPage() {
  const projects = useApi<Page<Project>>("/projects", { limit: 100 });
  const [chosen, setChosen] = useState("");
  const projectId = chosen || projects.data?.items[0]?.id || "";
  const history = useApi<Page<Assessment>>(projectId ? `/projects/${projectId}/assessments` : null, { limit: 100 });

  if (projects.isLoading) return <Loading />;
  if (!projects.data?.items.length)
    return (
      <>
        <PageHeader title="Assessments" />
        <Empty>
          Create a <TextLink href="/projects">project</TextLink> first.
        </Empty>
      </>
    );

  return (
    <>
      <PageHeader
        title="Assessments"
        subtitle="Choose suites, review them against the scope, then run."
        actions={
          <Field label="Project">
            <Select value={projectId} onChange={(e) => setChosen(e.target.value)}>
              {projects.data.items.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>
          </Field>
        }
      />
      <div className="flex flex-col gap-4">
        <NewAssessment key={projectId} projectId={projectId} />
        <Panel title="History">
          <ErrorBox error={history.error} />
          {history.isLoading ? <Loading /> : <AssessmentTable assessments={history.data?.items ?? []} />}
        </Panel>
      </div>
    </>
  );
}
