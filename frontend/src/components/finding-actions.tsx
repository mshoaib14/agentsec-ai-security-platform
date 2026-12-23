"use client";

import { useState, type FormEvent } from "react";
import { label, when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { Comment, FindingDetail, Member, RetestRow } from "@/lib/types";
import { Button, Empty, ErrorBox, Field, Input, Select, StatusBadge, TextArea } from "./ui";

// What a person may move a finding to. The API enforces the same table and rejects anything else.
const NEXT: Record<string, string[]> = {
  open: ["acknowledged", "in_progress", "fixed", "false_positive", "risk_accepted"],
  acknowledged: ["in_progress", "fixed", "false_positive", "risk_accepted"],
  in_progress: ["fixed", "acknowledged", "false_positive", "risk_accepted"],
  fixed: ["in_progress"],
  retested: ["closed", "in_progress"],
  risk_accepted: ["open"],
  false_positive: ["open"],
  closed: ["open"],
};
const JUSTIFIED = new Set(["risk_accepted", "false_positive"]);
const MIN_JUSTIFICATION = 20;

export function StatusChange({ finding }: { finding: FindingDetail }) {
  const options = NEXT[finding.status] ?? [];
  const [target, setTarget] = useState(options[0] ?? "");
  const move = useAction<Record<string, unknown>>("POST", `/findings/${finding.id}/status`, ["/findings"]);
  const needsReason = JUSTIFIED.has(target);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    await move.mutateAsync({ status: target, note: form.get("note") || null, accepted_until: form.get("accepted_until") || null });
  }

  if (options.length === 0) return null;
  return (
    <form onSubmit={submit} className="flex flex-col gap-2">
      <Field label="Move to">
        <Select value={target} onChange={(e) => setTarget(e.target.value)}>
          {options.map((o) => (
            <option key={o} value={o}>
              {label(o)}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Note" hint={needsReason ? `A justification of at least ${MIN_JUSTIFICATION} characters is required.` : undefined}>
        <TextArea name="note" required={needsReason} minLength={needsReason ? MIN_JUSTIFICATION : undefined} />
      </Field>
      {target === "risk_accepted" && (
        <Field label="Accepted until">
          <Input name="accepted_until" type="date" />
        </Field>
      )}
      <div>
        <Button type="submit" disabled={move.isPending}>
          Update status
        </Button>
      </div>
      <ErrorBox error={move.error} />
    </form>
  );
}

export function Assignment({ finding }: { finding: FindingDetail }) {
  const members = useApi<Member[]>("/organization/members");
  const assign = useAction<Record<string, unknown>>("POST", `/findings/${finding.id}/assignment`, ["/findings"]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    await assign.mutateAsync({ assignee_id: form.get("assignee_id") || null, due_date: form.get("due_date") || null });
  }
  return (
    <form onSubmit={submit} className="flex flex-col gap-2">
      <Field label="Assignee">
        <Select name="assignee_id" defaultValue={finding.assignee_id ?? ""}>
          <option value="">Unassigned</option>
          {members.data?.map((m) => (
            <option key={m.id} value={m.id}>
              {m.display_name}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Due">
        <Input name="due_date" type="date" defaultValue={finding.due_date ?? ""} />
      </Field>
      <div>
        <Button type="submit" variant="secondary" disabled={assign.isPending}>
          Save assignment
        </Button>
      </div>
      <ErrorBox error={assign.error} />
    </form>
  );
}

export function Comments({ findingId }: { findingId: string }) {
  const comments = useApi<Comment[]>(`/findings/${findingId}/comments`);
  const members = useApi<Member[]>("/organization/members");
  const add = useAction<{ body: string }>("POST", `/findings/${findingId}/comments`, [`/findings/${findingId}/comments`]);
  const names = new Map(members.data?.map((m) => [m.id, m.display_name]));

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget;
    await add.mutateAsync({ body: String(new FormData(formElement).get("body")) });
    formElement.reset();
  }

  return (
    <div className="flex flex-col gap-3">
      {comments.data?.length ? (
        <ul className="space-y-3">
          {comments.data.map((c) => (
            <li key={c.id} className="text-sm">
              <div className="text-xs text-muted">
                {names.get(c.author_id ?? "") ?? "Someone"} · {when(c.created_at)}
              </div>
              <p className="whitespace-pre-wrap">{c.body}</p>
            </li>
          ))}
        </ul>
      ) : (
        <Empty>No comments.</Empty>
      )}
      <form onSubmit={submit} className="flex flex-col gap-2">
        <TextArea name="body" required maxLength={8000} aria-label="Comment" placeholder="Add a comment" />
        <div>
          <Button type="submit" variant="secondary" disabled={add.isPending}>
            Comment
          </Button>
        </div>
        <ErrorBox error={add.error} />
      </form>
    </div>
  );
}

export function Retests({ finding }: { finding: FindingDetail }) {
  const retests = useApi<RetestRow[]>(`/findings/${finding.id}/retests`, undefined, (data) => (data?.some((r) => r.status !== "completed") ? 2_000 : false));
  const request = useAction<undefined>("POST", `/findings/${finding.id}/retest`, ["/findings", "/retests"]);
  const canRetest = finding.status === "fixed" || finding.status === "closed";
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-3">
        <Button onClick={() => request.mutate(undefined)} disabled={!canRetest || request.isPending}>
          Request retest
        </Button>
        {!canRetest && <span className="text-xs text-muted">Mark the finding fixed to retest it.</span>}
      </div>
      <ErrorBox error={request.error} />
      {retests.data?.length ? (
        <table className="dense w-full">
          <thead>
            <tr>
              <th>Requested</th>
              <th>Status</th>
              <th>Verdict</th>
              <th>Probes</th>
            </tr>
          </thead>
          <tbody>
            {retests.data.map((r) => (
              <tr key={r.id}>
                <td className="text-muted">{when(r.created_at)}</td>
                <td>
                  <StatusBadge status={r.status} />
                </td>
                <td>
                  <StatusBadge status={r.outcome} />
                </td>
                <td className="text-xs text-muted">
                  {r.comparison.vulnerable_probes ?? 0} vulnerable, {r.comparison.secure_probes ?? 0} secure
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </div>
  );
}
