"use client";

import { Moon, Sun } from "lucide-react";

const KEY = "agentsec-theme";

// Runs before paint so the page never flashes the wrong theme.
export const THEME_SCRIPT = `try{document.documentElement.dataset.theme=localStorage.getItem("${KEY}")||"dark"}catch(e){document.documentElement.dataset.theme="dark"}`;

/** The theme lives on <html>; the icon follows it through CSS, so there is no state to keep in sync. */
export function ThemeToggle() {
  function toggle() {
    const root = document.documentElement;
    const next = root.dataset.theme === "light" ? "dark" : "light";
    root.dataset.theme = next;
    localStorage.setItem(KEY, next);
  }
  return (
    <button onClick={toggle} aria-label="Switch theme" className="rounded-md p-1.5 text-muted hover:bg-sunken hover:text-text">
      <Sun size={16} className="hidden dark:block" />
      <Moon size={16} className="block dark:hidden" />
    </button>
  );
}
