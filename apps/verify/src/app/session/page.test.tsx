import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import SessionIndexPage from "@/app/session/page";
import { INVALID_LINK_TITLE } from "@/components/messages";

describe("/session", () => {
  it("shows the invalid-link content: a session page needs its bind in the URL", () => {
    render(<SessionIndexPage />);

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(INVALID_LINK_TITLE);
  });
});
