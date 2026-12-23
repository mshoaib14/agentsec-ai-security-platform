"use client";

import Link from "next/link";
import { useParams, usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { ErrorBox, PageHeader } from "@/components/ui";
import { useApi } from "@/lib/hooks";
import type { Project } from "@/lib/types";

const SECTIONS = [
  { path: "", text: "Overview" },
  { path: "/architecture", text: "Architecture" },
  { path: "/threat-model", text: "Threat model" },
  { path: "/assessments", text: "Assessments" },
];

export default function ProjectLayout({ children }: { children: ReactNode }) {
  const { id } = useParams<{ id: string }>();
  const path = usePathname();
  const project = useApi<Project>(`/projects/${id}`);
  const base = `/projects/${id}`;
  return (
    <>
      <PageHeader
        title={project.data?.name ?? "Project"}
        subtitle={
          <Link href="/projects" className="hover:underline">
            Projects
          </Link>
        }
      />
      <ErrorBox error={project.error} />
      <nav className="mb-5 flex gap-1 border-b border-line">
        {SECTIONS.map((s) => {
          const active = path === base + s.path;
          return (
            <Link key={s.text} href={base + s.path} className={`-mb-px border-b-2 px-3 py-2 text-sm ${active ? "border-accent font-medium" : "border-transparent text-muted hover:text-text"}`}>
              {s.text}
            </Link>
          );
        })}
      </nav>
      {children}
    </>
  );
}
