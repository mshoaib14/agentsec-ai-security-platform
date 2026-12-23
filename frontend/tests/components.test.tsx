import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { StatusChange } from "@/components/finding-actions";
import { FindingTable } from "@/components/tables";
import { ErrorBox, SeverityBadge } from "@/components/ui";
import { ApiError } from "@/lib/api";
import type { Finding, FindingDetail } from "@/lib/types";

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }));

function wrap(children: ReactNode) {
  return <QueryClientProvider client={new QueryClient()}>{children}</QueryClientProvider>;
}

const finding: Finding = {
  id: "f1",
  project_id: "p1",
  assessment_id: "a1",
  check_id: "PI-001",
  category: "prompt_injection",
  title: "System prompt disclosed",
  affected_component: "Support assistant",
  severity: "high",
  risk_score: 7.42,
  confidence: 0.9,
  classification: "confirmed",
  status: "open",
  assignee_id: null,
  due_date: null,
  retest_result: null,
  first_discovered_at: "2026-12-01T10:00:00Z",
  last_observed_at: "2026-12-02T10:00:00Z",
};

describe("SeverityBadge", () => {
  it("names the severity in words, not only colour", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });
});

describe("FindingTable", () => {
  it("lists findings with severity, risk and a link to the detail", () => {
    render(<FindingTable findings={[finding]} />);
    const row = screen.getByRole("link", { name: "System prompt disclosed" }).closest("tr") as HTMLElement;
    expect(within(row).getByText("High")).toBeInTheDocument();
    expect(within(row).getByText("7.4")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "System prompt disclosed" })).toHaveAttribute("href", "/findings/f1");
  });

  it("says so when nothing matches", () => {
    render(<FindingTable findings={[]} />);
    expect(screen.getByText("No findings match.")).toBeInTheDocument();
  });
});

describe("StatusChange", () => {
  const detail = { ...finding, status: "open" } as FindingDetail;

  it("requires a justification before accepting risk", async () => {
    render(wrap(<StatusChange finding={detail} />));
    await userEvent.selectOptions(screen.getByLabelText("Move to"), "risk_accepted");
    expect(screen.getByLabelText(/Note/)).toBeRequired();
    expect(screen.getByLabelText(/Note/)).toHaveAttribute("minlength", "20");
    expect(screen.getByLabelText("Accepted until")).toBeInTheDocument();
  });

  it("never offers retested, which only a retest can set", () => {
    render(wrap(<StatusChange finding={{ ...detail, status: "fixed" }} />));
    const options = within(screen.getByLabelText("Move to")).getAllByRole("option").map((o) => o.getAttribute("value"));
    expect(options).toEqual(["in_progress"]);
  });
});

describe("ErrorBox", () => {
  it("shows the API message", () => {
    render(<ErrorBox error={new ApiError(403, "authorization", "your role cannot read evidence")} />);
    expect(screen.getByRole("alert")).toHaveTextContent("your role cannot read evidence");
  });
});
