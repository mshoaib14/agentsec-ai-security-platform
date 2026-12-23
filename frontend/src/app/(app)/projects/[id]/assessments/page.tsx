"use client";

import { useParams } from "next/navigation";
import { NewAssessment } from "@/components/new-assessment";
import { AssessmentTable } from "@/components/tables";
import { ErrorBox, Loading, Panel } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import type { Assessment, Page } from "@/lib/types";

export default function ProjectAssessments() {
  const { id } = useParams<{ id: string }>();
  const history = useApi<Page<Assessment>>(`/projects/${id}/assessments`, { limit: 100 });
  return (
    <div className="flex flex-col gap-4">
      <NewAssessment projectId={id} />
      <Panel title="History">
        <ErrorBox error={history.error} />
        {history.isLoading ? <Loading /> : <AssessmentTable assessments={history.data?.items ?? []} />}
      </Panel>
    </div>
  );
}
