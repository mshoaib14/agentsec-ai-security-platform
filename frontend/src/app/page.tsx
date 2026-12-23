import { ClipboardCheck, FileText, GitBranch, RefreshCcw, ShieldCheck, Waypoints } from "lucide-react";
import Link from "next/link";
import { ThemeToggle } from "@/components/theme";

const POINTS = [
  { icon: Waypoints, title: "Threat model first", text: "Map models, agents, tools and data stores, then get threats mapped to the OWASP LLM Top 10 and MITRE ATLAS." },
  { icon: ClipboardCheck, title: "Scoped, authorised tests", text: "41 checks across prompt injection, data leakage, tool misuse, RAG and more. Nothing runs outside the scope you approve." },
  { icon: ShieldCheck, title: "Findings with evidence", text: "Each finding carries the request, the response, the detection signals, a CVSS vector and a fix you can act on." },
  { icon: RefreshCcw, title: "Retest the fix", text: "Mark a finding fixed and retest it. AgentSec compares before and after and closes what is resolved." },
  { icon: FileText, title: "Reports for both audiences", text: "Management and technical reports in PDF or HTML, with coverage, residual risk and evidence where you allow it." },
  { icon: GitBranch, title: "In your pipeline", text: "Run the same checks from the agentsec CLI and fail a build on high-severity findings." },
];

export default function Landing() {
  return (
    <div className="min-h-screen">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-6 py-5">
        <span className="flex items-center gap-2 font-semibold">
          <ShieldCheck className="text-accent" size={20} /> AgentSec
        </span>
        <nav className="flex items-center gap-3 text-sm">
          <ThemeToggle />
          <Link href="/login" className="text-muted hover:text-text">
            Sign in
          </Link>
          <Link href="/register" className="rounded-md bg-accent px-3 py-1.5 font-medium text-accent-text">
            Get started
          </Link>
        </nav>
      </header>
      <section className="mx-auto max-w-4xl px-6 pt-16 pb-12 text-center">
        <h1 className="text-4xl font-semibold tracking-tight md:text-5xl">Find and fix what attackers would use against your AI application.</h1>
        <p className="mx-auto mt-5 max-w-2xl text-lg text-muted">
          AgentSec assesses LLM applications, RAG pipelines and tool-using agents: threat model, scoped red-team tests, evidence-backed findings, remediation and retest.
        </p>
        <div className="mt-8 flex justify-center gap-3">
          <Link href="/register" className="rounded-md bg-accent px-4 py-2 font-medium text-accent-text">
            Create an organization
          </Link>
          <Link href="/login" className="rounded-md border border-line px-4 py-2 font-medium">
            Sign in
          </Link>
        </div>
      </section>
      <section className="mx-auto grid max-w-6xl gap-4 px-6 pb-20 md:grid-cols-3">
        {POINTS.map(({ icon: Icon, title, text }) => (
          <div key={title} className="rounded-lg border border-line bg-panel p-5">
            <Icon size={18} className="text-accent" />
            <h2 className="mt-3 font-semibold">{title}</h2>
            <p className="mt-1.5 text-sm text-muted">{text}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
