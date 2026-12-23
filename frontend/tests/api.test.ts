import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "@/lib/api";

function reply(status: number, body?: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  document.cookie = "agentsec_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
});

describe("api", () => {
  it("sends the CSRF cookie as a header on changes, never on reads", async () => {
    document.cookie = "agentsec_csrf=token-123";
    const fetch = vi.fn().mockImplementation(async () => reply(200, {}));
    vi.stubGlobal("fetch", fetch);
    await api("/projects", { method: "POST", body: { name: "x" } });
    await api("/projects");
    expect(fetch.mock.calls[0]![1].headers["X-CSRF-Token"]).toBe("token-123");
    expect(fetch.mock.calls[1]![1].headers["X-CSRF-Token"]).toBeUndefined();
  });

  it("turns the error envelope into an ApiError", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(reply(409, { error: { category: "conflict", message: "already a member", details: {} } })));
    const failure = await api("/organization/members", { method: "POST", body: {} }).catch((e) => e);
    expect(failure).toBeInstanceOf(ApiError);
    expect(failure).toMatchObject({ status: 409, category: "conflict", message: "already a member" });
  });

  it("refreshes an expired session once, then retries", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(reply(401, { error: { category: "authentication", message: "expired" } }))
      .mockResolvedValueOnce(reply(200, {}))
      .mockResolvedValueOnce(reply(200, { items: [] }));
    vi.stubGlobal("fetch", fetch);
    await expect(api("/findings")).resolves.toEqual({ items: [] });
    expect(fetch.mock.calls[1]![0]).toBe("/api/v1/auth/refresh");
  });

  it("does not loop when the refresh fails", async () => {
    const denied = () => reply(401, { error: { category: "authentication", message: "signed out" } });
    const fetch = vi.fn().mockImplementation(async () => denied());
    vi.stubGlobal("fetch", fetch);
    await expect(api("/findings")).rejects.toMatchObject({ status: 401 });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("drops empty query values", async () => {
    const fetch = vi.fn().mockImplementation(async () => reply(200, {}));
    vi.stubGlobal("fetch", fetch);
    await api("/findings", { query: { status: "", severity: "high", project_id: undefined } });
    expect(fetch.mock.calls[0]![0]).toBe("/api/v1/findings?severity=high");
  });
});
