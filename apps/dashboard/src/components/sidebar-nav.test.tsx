import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const pathname = vi.hoisted(() => ({ current: "/" }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname.current }));

import { SidebarNav } from "@/components/sidebar-nav";

describe("<SidebarNav />", () => {
  it("links every section of the dashboard", () => {
    render(<SidebarNav />);

    const links = within(screen.getByRole("navigation", { name: "Main" })).getAllByRole("link");
    expect(links.map((link) => [link.textContent, link.getAttribute("href")])).toEqual([
      ["Overview", "/"],
      ["Projects", "/projects"],
      ["API keys", "/api-keys"],
      ["Policies", "/policies"],
      ["Sessions", "/sessions"],
    ]);
  });

  it.each([
    ["/", "Overview"],
    ["/policies", "Policies"],
    ["/sessions/ses_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c", "Sessions"],
  ])("marks the current section for %s", (path, label) => {
    pathname.current = path;
    render(<SidebarNav />);

    const current = screen.getAllByRole("link", { current: "page" });
    expect(current.map((link) => link.textContent)).toEqual([label]);
  });
});
