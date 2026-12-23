import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthForm, safeNext } from "@/components/auth-form";

const replace = vi.fn();
let search = "";
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace, push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(search),
}));

afterEach(() => {
  vi.unstubAllGlobals();
  replace.mockReset();
  search = "";
});

describe("safeNext", () => {
  it.each(["https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)", null])("refuses %s", (value) => {
    expect(safeNext(value)).toBe("/dashboard");
  });

  it("keeps a path on this site", () => {
    expect(safeNext("/findings/123")).toBe("/findings/123");
  });
});

describe("AuthForm", () => {
  it("signs in and goes where the person was heading", async () => {
    search = "next=/findings";
    const fetch = vi.fn().mockResolvedValue(new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    render(<AuthForm mode="login" />);
    await userEvent.type(screen.getByLabelText("Email"), "ana@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "a long password");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(JSON.parse(fetch.mock.calls[0]![1].body)).toEqual({ email: "ana@example.com", password: "a long password" });
    expect(replace).toHaveBeenCalledWith("/findings");
  });

  it("shows the API's message when sign-in fails and stays on the page", async () => {
    const body = JSON.stringify({ error: { category: "authentication", message: "email or password is wrong" } });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(body, { status: 401 })));
    render(<AuthForm mode="login" />);
    await userEvent.type(screen.getByLabelText("Email"), "ana@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "wrong");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("email or password is wrong");
    expect(replace).not.toHaveBeenCalled();
  });

  it("asks for the organization and a 12-character password when registering", () => {
    render(<AuthForm mode="register" />);
    expect(screen.getByLabelText("Organization")).toBeRequired();
    expect(screen.getByLabelText(/Password/)).toHaveAttribute("minlength", "12");
  });
});
