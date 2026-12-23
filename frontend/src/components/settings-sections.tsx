"use client";

import { Fragment, useState, type FormEvent } from "react";
import { api } from "@/lib/api";
import { label, when } from "@/lib/format";
import { useAction, useApi } from "@/lib/hooks";
import type { ApiKey, AuditEvent, Member, Organization, Page, Secret } from "@/lib/types";
import { Button, Empty, ErrorBox, Field, Input, Json, Select } from "./ui";

const ROLES = ["owner", "admin", "security_engineer", "viewer"];
const AUDIT_PAGE = 50;

function useForm(run: (form: FormData) => Promise<unknown>) {
  const [error, setError] = useState<unknown>(null);
  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const element = event.currentTarget;
    setError(null);
    try {
      await run(new FormData(element));
      element.reset();
    } catch (failure) {
      setError(failure);
    }
  }
  return { onSubmit, error };
}

export function OrganizationSection() {
  const org = useApi<Organization>("/organization");
  const save = useAction<Record<string, unknown>>("PATCH", "/organization", ["/organization", "/auth/me"]);
  const form = useForm((data) =>
    save.mutateAsync({ name: data.get("name") || null, branding_name: data.get("branding_name") || null, accent: data.get("accent") || null }),
  );
  if (!org.data) return <ErrorBox error={org.error} />;
  const branding = (org.data.settings.branding ?? {}) as { name?: string; accent?: string };
  return (
    <form key={org.data.name} onSubmit={form.onSubmit} className="grid max-w-xl gap-3">
      <Field label="Name">
        <Input name="name" defaultValue={org.data.name} />
      </Field>
      <Field label="Name on reports">
        <Input name="branding_name" defaultValue={branding.name ?? ""} />
      </Field>
      <Field label="Report accent colour" hint="Hex, for example #4f46e5.">
        <Input name="accent" pattern="^#[0-9a-fA-F]{6}$" defaultValue={branding.accent ?? ""} />
      </Field>
      <div>
        <Button type="submit">Save</Button>
      </div>
      <ErrorBox error={form.error} />
    </form>
  );
}

export function MembersSection() {
  const members = useApi<Member[]>("/organization/members");
  const add = useAction<Record<string, unknown>>("POST", "/organization/members", ["/organization/members"]);
  const [error, setError] = useState<unknown>(null);
  const form = useForm((data) => add.mutateAsync({ email: data.get("email"), role: data.get("role") }));

  async function setRole(userId: string, role: string | null) {
    setError(null);
    try {
      await api(`/organization/members/${userId}`, { method: "PATCH", body: { role } });
      await members.refetch();
    } catch (failure) {
      setError(failure);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <ErrorBox error={error ?? members.error} />
      <table className="dense w-full">
        <thead>
          <tr>
            <th>Member</th>
            <th>Role</th>
            <th>Since</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {members.data?.map((m) => (
            <tr key={m.id}>
              <td>
                <div className="font-medium">{m.display_name}</div>
                <div className="text-xs text-muted">{m.email}</div>
              </td>
              <td>
                <Select aria-label={`Role for ${m.display_name}`} value={m.role} onChange={(e) => setRole(m.id, e.target.value)}>
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {label(r)}
                    </option>
                  ))}
                </Select>
              </td>
              <td className="text-muted">{when(m.created_at)}</td>
              <td>
                <Button variant="danger" onClick={() => setRole(m.id, null)}>
                  Remove
                </Button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <form onSubmit={form.onSubmit} className="flex flex-wrap items-end gap-2">
        <Field label="Add an existing account" hint="They register first; no invitation email is sent.">
          <Input name="email" type="email" required placeholder="name@company.com" />
        </Field>
        <Field label="Role">
          <Select name="role" defaultValue="viewer">
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {label(r)}
              </option>
            ))}
          </Select>
        </Field>
        <Button type="submit">Add member</Button>
      </form>
      <ErrorBox error={form.error} />
    </div>
  );
}

export function ApiKeysSection() {
  const keys = useApi<ApiKey[]>("/organization/api-keys");
  const [secret, setSecret] = useState<string | null>(null);
  const form = useForm(async (data) => {
    const created = await api<{ secret: string }>("/organization/api-keys", {
      method: "POST",
      body: { name: data.get("name"), role: data.get("role"), expires_in_days: Number(data.get("expires_in_days")) },
    });
    setSecret(created.secret);
    await keys.refetch();
  });

  async function revoke(id: string) {
    await api(`/organization/api-keys/${id}`, { method: "DELETE" });
    await keys.refetch();
  }

  return (
    <div className="flex flex-col gap-4">
      {secret && (
        <div className="rounded-md border border-ok/40 bg-ok/10 p-3 text-sm">
          <p className="font-medium">Copy this key now. It is not shown again.</p>
          <code className="mt-1 block font-mono text-xs break-all">{secret}</code>
        </div>
      )}
      {keys.data?.length ? (
        <table className="dense w-full">
          <thead>
            <tr>
              <th>Name</th>
              <th>Prefix</th>
              <th>Role</th>
              <th>Last used</th>
              <th>Expires</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {keys.data.map((k) => (
              <tr key={k.id} className={k.revoked_at ? "opacity-50" : ""}>
                <td>{k.name}</td>
                <td className="font-mono text-xs">as_{k.lookup}…</td>
                <td>{label(k.role)}</td>
                <td className="text-muted">{when(k.last_used_at)}</td>
                <td className="text-muted">{k.revoked_at ? "Revoked" : when(k.expires_at)}</td>
                <td>
                  {!k.revoked_at && (
                    <Button variant="danger" onClick={() => revoke(k.id)}>
                      Revoke
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty>No API keys. Create one for the CLI or your CI pipeline.</Empty>
      )}
      <form onSubmit={form.onSubmit} className="flex flex-wrap items-end gap-2">
        <Field label="Name">
          <Input name="name" required placeholder="CI pipeline" />
        </Field>
        <Field label="Role">
          <Select name="role" defaultValue="security_engineer">
            {ROLES.filter((r) => r !== "owner").map((r) => (
              <option key={r} value={r}>
                {label(r)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Expires in days">
          <Input name="expires_in_days" type="number" min={1} max={365} defaultValue={90} />
        </Field>
        <Button type="submit">Create key</Button>
      </form>
      <ErrorBox error={form.error} />
    </div>
  );
}

export function SecretsSection() {
  const secrets = useApi<Secret[]>("/organization/secrets");
  const save = useAction<Record<string, unknown>>("PUT", "/organization/secrets", ["/organization/secrets"]);
  const form = useForm((data) => save.mutateAsync({ name: data.get("name"), value: data.get("value"), description: data.get("description") || null }));

  async function remove(name: string) {
    await api(`/organization/secrets/${encodeURIComponent(name)}`, { method: "DELETE" });
    await secrets.refetch();
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted">Values are encrypted at rest and never shown again. Targets refer to them by name, for example {"{ \"api_key_secret\": \"openai\" }"}.</p>
      {secrets.data?.length ? (
        <table className="dense w-full">
          <thead>
            <tr>
              <th>Name</th>
              <th>Description</th>
              <th>Key</th>
              <th>Rotated</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {secrets.data.map((s) => (
              <tr key={s.id}>
                <td className="font-mono">{s.name}</td>
                <td className="text-muted">{s.description ?? "—"}</td>
                <td className="font-mono text-xs">{s.key_id}</td>
                <td className="text-muted">{when(s.rotated_at ?? s.created_at)}</td>
                <td>
                  <Button variant="danger" onClick={() => remove(s.name)}>
                    Delete
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty>No secrets stored.</Empty>
      )}
      <form onSubmit={form.onSubmit} className="flex flex-wrap items-end gap-2">
        <Field label="Name">
          <Input name="name" required pattern="^[a-z0-9][a-z0-9_.\-]{0,119}$" placeholder="openai" />
        </Field>
        <Field label="Value">
          <Input name="value" type="password" required autoComplete="off" />
        </Field>
        <Field label="Description">
          <Input name="description" />
        </Field>
        <Button type="submit">Save secret</Button>
      </form>
      <ErrorBox error={form.error} />
    </div>
  );
}

export function AuditSection() {
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const events = useApi<Page<AuditEvent>>("/organization/audit-events", { limit: AUDIT_PAGE, offset });
  if (events.error) return <ErrorBox error={events.error} />;
  const total = events.data?.total ?? 0;
  return (
    <div>
      <table className="dense w-full">
        <thead>
          <tr>
            <th>When</th>
            <th>Action</th>
            <th>Actor</th>
            <th>Target</th>
            <th>Request</th>
          </tr>
        </thead>
        <tbody>
          {events.data?.items.map((e) => (
            <Fragment key={e.id}>
              <tr className="cursor-pointer" onClick={() => setOpen(open === e.id ? null : e.id)}>
                <td className="whitespace-nowrap text-muted">{when(e.created_at)}</td>
                <td className="font-mono text-xs">{e.action}</td>
                <td>{label(e.actor_type)}</td>
                <td className="text-xs text-muted">{e.target_type ? `${e.target_type} ${e.target_id?.slice(0, 8) ?? ""}` : "—"}</td>
                <td className="font-mono text-xs text-muted">{e.request_id?.slice(0, 12) ?? "—"}</td>
              </tr>
              {open === e.id && (
                <tr>
                  <td colSpan={5}>
                    <Json value={e.details} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      <div className="mt-3 flex items-center justify-between text-sm text-muted">
        <span>{total} events</span>
        <div className="flex gap-2">
          <Button variant="secondary" disabled={offset === 0} onClick={() => setOffset(offset - AUDIT_PAGE)}>
            Newer
          </Button>
          <Button variant="secondary" disabled={offset + AUDIT_PAGE >= total} onClick={() => setOffset(offset + AUDIT_PAGE)}>
            Older
          </Button>
        </div>
      </div>
    </div>
  );
}
