"use client";

import {
  Boxes,
  ClipboardCheck,
  FileText,
  LayoutDashboard,
  LogOut,
  Plug,
  RefreshCcw,
  Settings,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { label } from "@/lib/format";
import type { Me } from "@/lib/types";
import { ThemeToggle } from "./theme";
import { Loading } from "./ui";

const NAV = [
  { href: "/dashboard", text: "Dashboard", icon: LayoutDashboard },
  { href: "/projects", text: "Projects", icon: Boxes },
  { href: "/assessments", text: "Assessments", icon: ClipboardCheck },
  { href: "/findings", text: "Findings", icon: ShieldAlert },
  { href: "/retests", text: "Retesting", icon: RefreshCcw },
  { href: "/reports", text: "Reports", icon: FileText },
  { href: "/integrations", text: "Integrations", icon: Plug },
  { href: "/settings", text: "Settings", icon: Settings },
];

function OrganizationSwitch({ me }: { me: Me }) {
  const client = useQueryClient();
  async function switchTo(id: string) {
    await api("/auth/switch-organization", { method: "POST", body: { organization_id: id } });
    await client.invalidateQueries();
  }
  if (me.organizations.length < 2) {
    return <div className="truncate text-sm font-medium">{me.organizations[0]?.name}</div>;
  }
  return (
    <select
      aria-label="Organization"
      value={me.organization_id}
      onChange={(event) => switchTo(event.target.value)}
      className="w-full rounded-md border border-line bg-panel px-1 py-1 text-sm"
    >
      {me.organizations.map((org) => (
        <option key={org.id} value={org.id}>
          {org.name}
        </option>
      ))}
    </select>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const me = useApi<Me>("/auth/me");
  const signedOut = me.error instanceof ApiError && me.error.status === 401;

  useEffect(() => {
    if (signedOut) router.replace(`/login?next=${encodeURIComponent(path)}`);
  }, [signedOut, router, path]);

  async function signOut() {
    await api("/auth/logout", { method: "POST" }).catch(() => undefined);
    router.replace("/login");
  }

  if (!me.data) return <Loading />;
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-56 shrink-0 flex-col border-r border-line bg-panel md:flex">
        <Link href="/dashboard" className="flex items-center gap-2 px-4 py-4 font-semibold">
          <ShieldCheck size={20} className="text-accent" /> AgentSec
        </Link>
        <div className="px-3 pb-3">
          <OrganizationSwitch me={me.data} />
        </div>
        <nav className="flex flex-1 flex-col gap-0.5 px-2">
          {NAV.map(({ href, text, icon: Icon }) => (
            <Link
              key={href}
              href={href}
              className={`flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm ${path.startsWith(href) ? "bg-sunken font-medium text-text" : "text-muted hover:bg-sunken hover:text-text"}`}
            >
              <Icon size={16} /> {text}
            </Link>
          ))}
        </nav>
        <div className="flex items-center justify-between border-t border-line px-3 py-3">
          <div className="min-w-0">
            <div className="truncate text-sm">{me.data.display_name}</div>
            <div className="text-xs text-muted">{label(me.data.role)}</div>
          </div>
          <div className="flex">
            <ThemeToggle />
            <button onClick={signOut} aria-label="Sign out" className="rounded-md p-1.5 text-muted hover:bg-sunken hover:text-text">
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-line bg-panel px-4 py-2 md:hidden">
          <span className="font-semibold">AgentSec</span>
          <ThemeToggle />
        </header>
        <nav className="flex gap-1 overflow-x-auto border-b border-line px-2 py-1 md:hidden">
          {NAV.map(({ href, text }) => (
            <Link key={href} href={href} className={`shrink-0 rounded px-2 py-1 text-xs ${path.startsWith(href) ? "bg-sunken" : "text-muted"}`}>
              {text}
            </Link>
          ))}
        </nav>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 md:px-8">{children}</main>
      </div>
    </div>
  );
}
