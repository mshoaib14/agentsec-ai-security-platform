"use client";

import { useState } from "react";
import { ReportList } from "@/components/report-panel";
import { Button, ErrorBox, Loading, PageHeader, Panel } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import type { Page, Report } from "@/lib/types";

const PAGE = 50;

export default function ReportsPage() {
  const [offset, setOffset] = useState(0);
  const reports = useApi<Page<Report>>("/reports", { limit: PAGE, offset });
  const total = reports.data?.total ?? 0;
  return (
    <>
      <PageHeader title="Reports" subtitle="Generate a report from a finished assessment's Reports tab. Downloads are logged." />
      <Panel title={`${total} reports`}>
        <ErrorBox error={reports.error} />
        {reports.isLoading ? <Loading /> : <ReportList reports={reports.data?.items ?? []} />}
        {total > PAGE && (
          <div className="mt-3 flex justify-end gap-2">
            <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>
              Previous
            </Button>
            <Button variant="secondary" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
              Next
            </Button>
          </div>
        )}
      </Panel>
    </>
  );
}
