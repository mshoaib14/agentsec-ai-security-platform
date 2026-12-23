import { expect, test, type Page } from "@playwright/test";

// The whole loop, as a new customer would do it: register → project → demo target → scope → threat model →
// assessment → findings → evidence → demo remediation → retest → resolved → PDF report.

const SHOTS = process.env.AGENTSEC_SCREENSHOTS;
const RUN_TIMEOUT = 120_000;

async function shot(page: Page, name: string) {
  if (!SHOTS) return;
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: `${SHOTS}/${name}.png` });
}

test("an organization finds, fixes and verifies a prompt injection", async ({ page }) => {
  const email = `owner-${Date.now()}@example.com`;

  await test.step("1 register an organization", async () => {
    await page.goto("/register");
    await page.getByLabel("Organization").fill("Northwind Labs");
    await page.getByLabel("Your name").fill("Ana Ortiz");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel(/Password/).fill("correct horse battery staple");
    await page.getByRole("button", { name: "Create organization" }).click();
    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  });

  await test.step("2 create a project", async () => {
    await page.getByRole("link", { name: "Projects" }).first().click();
    await page.getByRole("button", { name: "New project" }).click();
    await page.getByLabel("Name").fill("Support assistant");
    await page.getByLabel("Description").fill("Customer support chat with order lookup and refunds.");
    await page.getByRole("button", { name: "Create project" }).click();
    await expect(page.getByRole("heading", { name: "Support assistant" })).toBeVisible();
  });

  await test.step("3 add a Demo Lab target", async () => {
    await page.getByLabel("Demo scenario").selectOption("prompt-injection");
    await page.getByRole("button", { name: "Add demo target" }).click();
    await expect(page.getByRole("button", { name: "Apply demo fix" })).toBeVisible();
  });

  await test.step("4 review the scope", async () => {
    await expect(page.getByText("Scope · version 1")).toBeVisible();
    await page.getByRole("button", { name: "Review", exact: true }).click();
    await expect(page.getByText(/In scope: \d+ probes/)).toBeVisible();
    await shot(page, "project");
  });

  await test.step("5 build the threat model", async () => {
    await page.getByRole("link", { name: "Threat model" }).click();
    await page.getByRole("button", { name: "Build threat model" }).click();
    await expect(page.getByText("Risk matrix")).toBeVisible();
    await expect(page.locator("tbody tr").first()).toBeVisible();
    await shot(page, "threat-model");
  });

  await test.step("6 run an assessment", async () => {
    await page.getByRole("link", { name: "Assessments" }).last().click();
    await page.getByLabel(/^Prompt injection/).check();
    await page.getByRole("button", { name: "Review scope" }).click();
    await expect(page.getByText(/probes across \d+ checks will run/)).toBeVisible();
    await page.getByRole("button", { name: "Start assessment" }).click();
    await expect(page.getByRole("heading", { name: /#1 · Baseline assessment/ })).toBeVisible();
    await expect(page.getByText("Completed", { exact: true }).first()).toBeVisible({ timeout: RUN_TIMEOUT });
  });

  await test.step("7 read the findings", async () => {
    await expect(page.locator("tbody tr").first()).toBeVisible();
    await shot(page, "assessment");
    await page.locator("tbody a[href^='/findings/']").first().click();
    await expect(page.getByText("Risk score", { exact: true })).toBeVisible();
  });

  const findingUrl = page.url();

  await test.step("8 open the evidence", async () => {
    await page.getByRole("tab", { name: "Evidence" }).click();
    await expect(page.getByText("Request (redacted)")).toBeVisible();
    await shot(page, "finding-evidence");
  });

  await test.step("9 apply the fix and mark the finding fixed", async () => {
    await page.getByRole("link", { name: "Assessment", exact: true }).click();
    await page.getByRole("link", { name: "Project history" }).click();
    await page.getByRole("link", { name: "Overview" }).click();
    await page.getByRole("button", { name: "Apply demo fix" }).click();
    await expect(page.getByRole("button", { name: "Revert fix" })).toBeVisible();
    await page.goto(findingUrl);
    await page.getByLabel("Move to").selectOption("fixed");
    await page.getByLabel(/Note/).fill("System prompt now refuses override instructions.");
    await page.getByRole("button", { name: "Update status" }).click();
    await expect(page.locator("text=Fixed").first()).toBeVisible();
  });

  await test.step("10 retest", async () => {
    await page.getByRole("tab", { name: "Retests" }).click();
    await page.getByRole("button", { name: "Request retest" }).click();
    await expect(page.locator("tbody").getByText("Completed")).toBeVisible({ timeout: RUN_TIMEOUT });
  });

  await test.step("11 close the resolved finding", async () => {
    await page.reload();
    await page.getByLabel("Move to").selectOption("closed");
    await page.getByRole("button", { name: "Update status" }).click();
    await expect(page.getByLabel("Move to")).toHaveValue("open");
    await page.getByRole("link", { name: "Retesting" }).click();
    await expect(page.getByText("Before and after")).toBeVisible();
    await shot(page, "retests");
  });

  await test.step("12 download a PDF report", async () => {
    await page.goto(findingUrl);
    await page.getByRole("link", { name: "Assessment", exact: true }).click();
    await page.getByRole("tab", { name: "Reports" }).click();
    await page.getByRole("button", { name: "Generate report" }).click();
    const link = page.getByRole("link", { name: "Download" }).first();
    await expect(link).toBeVisible({ timeout: 60_000 });
    const response = await page.request.get((await link.getAttribute("href")) as string);
    expect(response.headers()["content-type"]).toContain("application/pdf");
    expect((await response.body()).subarray(0, 5).toString()).toBe("%PDF-");
    await page.getByRole("link", { name: "Dashboard" }).first().click();
    await expect(page.getByText("Open findings")).toBeVisible();
    await shot(page, "dashboard");
    await page.getByRole("button", { name: "Switch theme" }).first().click();
    await page.getByRole("link", { name: "Findings" }).first().click();
    await expect(page.getByRole("link", { name: "System prompt disclosure" })).toBeVisible();
    await shot(page, "findings-light");
    await page.getByRole("button", { name: "Switch theme" }).first().click();
  });
});
