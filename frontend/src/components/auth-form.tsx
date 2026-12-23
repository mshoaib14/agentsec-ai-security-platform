"use client";

import { ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api } from "@/lib/api";
import { Button, ErrorBox, Field, Input } from "./ui";

const MIN_PASSWORD = 12;

/** Only same-site paths, so a crafted ?next= cannot send someone elsewhere after signing in. */
export function safeNext(value: string | null): string {
  return value && value.startsWith("/") && !value.startsWith("//") && !value.startsWith("/\\") ? value : "/dashboard";
}

export function AuthForm({ mode }: { mode: "login" | "register" }) {
  const router = useRouter();
  const next = safeNext(useSearchParams().get("next"));
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const registering = mode === "register";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true);
    setError(null);
    try {
      await api(`/auth/${mode}`, { method: "POST", body });
      router.replace(next);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <form onSubmit={submit} className="flex w-full max-w-sm flex-col gap-4 rounded-lg border border-line bg-panel p-6">
        <div className="flex items-center gap-2 text-lg font-semibold">
          <ShieldCheck className="text-accent" /> {registering ? "Create your organization" : "Sign in to AgentSec"}
        </div>
        <ErrorBox error={error} />
        {registering && (
          <>
            <Field label="Organization">
              <Input name="organization_name" required maxLength={200} />
            </Field>
            <Field label="Your name">
              <Input name="display_name" required maxLength={120} autoComplete="name" />
            </Field>
          </>
        )}
        <Field label="Email">
          <Input name="email" type="email" required autoComplete="email" />
        </Field>
        <Field label="Password" hint={registering ? `At least ${MIN_PASSWORD} characters.` : undefined}>
          <Input name="password" type="password" required minLength={registering ? MIN_PASSWORD : 1} autoComplete={registering ? "new-password" : "current-password"} />
        </Field>
        <Button type="submit" disabled={busy}>
          {registering ? "Create organization" : "Sign in"}
        </Button>
        <p className="text-center text-sm text-muted">
          {registering ? "Already have an account? " : "New to AgentSec? "}
          <Link href={registering ? "/login" : "/register"} className="text-accent hover:underline">
            {registering ? "Sign in" : "Create an organization"}
          </Link>
        </p>
      </form>
    </div>
  );
}
