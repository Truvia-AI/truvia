import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SystemStatusPanel } from "@/components/system-status-panel";
import type { Readiness } from "@/lib/core-api";

const OK: Readiness = {
  status: "ok",
  service: "core-api",
  version: "0.1.0",
  checks: {
    postgres: { status: "ok", critical: true, latency_ms: 2 },
    redis: { status: "ok", critical: false, latency_ms: 0 },
    inference: { status: "ok", critical: false, latency_ms: 14, detectors: 0 },
  },
};

// The example payload from docs/api/v1.md.
const DEGRADED: Readiness = {
  ...OK,
  status: "degraded",
  checks: {
    ...OK.checks,
    inference: { status: "unavailable", critical: false, latency_ms: null, error: "unreachable" },
  },
};

function overall() {
  const element = screen.getByTestId("overall-status");
  return { text: element.textContent, tone: element.querySelector("[data-tone]")?.getAttribute("data-tone") };
}

function dependency(name: string) {
  const row = screen.getByRole("rowheader", { name }).closest("tr");
  if (row === null) throw new Error(`no row for ${name}`);
  return within(row);
}

describe("<SystemStatusPanel />", () => {
  it("shows an operational Core API and each dependency", () => {
    render(<SystemStatusPanel status={{ kind: "ready", readiness: OK }} />);

    expect(screen.getByRole("heading", { name: "System status" })).toBeInTheDocument();
    expect(overall()).toEqual({ text: "Operational", tone: "ok" });
    expect(screen.getByText("All dependencies are healthy.")).toBeInTheDocument();
    expect(screen.getByText(/Reported by/)).toHaveTextContent("Reported by core-api 0.1.0");

    const postgres = dependency("PostgreSQL");
    expect(postgres.getByText("Operational")).toBeInTheDocument();
    expect(postgres.getByText("Yes")).toBeInTheDocument();
    expect(postgres.getByText("2 ms")).toBeInTheDocument();

    const redis = dependency("Redis");
    expect(redis.getByText("No")).toBeInTheDocument();
    expect(redis.getByText("< 1 ms")).toBeInTheDocument();

    expect(dependency("Inference service").getByText("0 detectors")).toBeInTheDocument();
  });

  it("shows a degraded Core API and why the failing dependency is down", () => {
    render(<SystemStatusPanel status={{ kind: "ready", readiness: DEGRADED }} />);

    expect(overall()).toEqual({ text: "Degraded", tone: "warn" });
    expect(screen.getByText(/a non-critical dependency is failing/)).toBeInTheDocument();

    const inference = dependency("Inference service");
    expect(inference.getByText("Unavailable")).toBeInTheDocument();
    expect(inference.getByText("unreachable")).toBeInTheDocument();
    expect(inference.getByText("No")).toBeInTheDocument();
    expect(inference.getByText("Not measured")).toBeInTheDocument();
  });

  it("shows an unavailable Core API when a critical dependency fails", () => {
    const readiness: Readiness = {
      ...OK,
      status: "unavailable",
      checks: {
        ...OK.checks,
        postgres: { status: "unavailable", critical: true, latency_ms: null, error: "timeout" },
      },
    };
    render(<SystemStatusPanel status={{ kind: "ready", readiness }} />);

    expect(overall()).toEqual({ text: "Unavailable", tone: "bad" });
    expect(screen.getByText(/A critical dependency is failing/)).toBeInTheDocument();
    const postgres = dependency("PostgreSQL");
    expect(postgres.getByText("Unavailable")).toBeInTheDocument();
    expect(postgres.getByText("timeout")).toBeInTheDocument();
    expect(postgres.getByText("Yes")).toBeInTheDocument();
  });

  it("never shows an unrecognized status as healthy", () => {
    const readiness: Readiness = {
      ...OK,
      status: "maintenance",
      checks: { ...OK.checks, redis: { status: "starting", critical: false, latency_ms: 1 } },
    };
    render(<SystemStatusPanel status={{ kind: "ready", readiness }} />);

    expect(overall()).toEqual({ text: "Unknown (maintenance)", tone: "neutral" });
    expect(screen.getByText(/does not recognize/)).toBeInTheDocument();
    expect(dependency("Redis").getByText("Unknown (starting)")).toBeInTheDocument();
  });

  it("flags a dependency the Core API did not report and lists new ones", () => {
    const readiness: Readiness = {
      ...OK,
      checks: {
        postgres: OK.checks.postgres!,
        inference: OK.checks.inference!,
        object_storage: { status: "ok", critical: false, latency_ms: 5 },
      },
    };
    render(<SystemStatusPanel status={{ kind: "ready", readiness }} />);

    expect(dependency("Redis").getByText("Not reported")).toBeInTheDocument();
    expect(dependency("object_storage").getByText("5 ms")).toBeInTheDocument();
    const names = screen.getAllByRole("rowheader").map((cell) => cell.textContent);
    expect(names).toEqual(["PostgreSQL", "Redis", "Inference service", "object_storage"]);
  });

  it("explains a Core API that cannot be reached", () => {
    render(<SystemStatusPanel status={{ kind: "unreachable", reason: "unreachable" }} />);

    expect(overall()).toEqual({ text: "Unreachable", tone: "bad" });
    expect(screen.getByRole("heading", { name: "Core API unreachable" })).toBeInTheDocument();
    expect(screen.getByText(/could not connect to the Core API/)).toBeInTheDocument();
    expect(screen.getByText("TRUVIA_API_URL")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("explains a Core API that did not answer in time", () => {
    render(<SystemStatusPanel status={{ kind: "unreachable", reason: "timeout" }} />);

    expect(screen.getByRole("heading", { name: "Core API unreachable" })).toBeInTheDocument();
    expect(screen.getByText(/did not respond in time/)).toBeInTheDocument();
  });

  it("shows the code and request id of a Core API error", () => {
    render(
      <SystemStatusPanel
        status={{ kind: "error", status: 500, code: "internal_error", requestId: "req_0123" }}
      />,
    );

    expect(overall()).toEqual({ text: "Error", tone: "bad" });
    expect(screen.getByRole("heading", { name: "Core API error" })).toBeInTheDocument();
    expect(screen.getByText("500")).toBeInTheDocument();
    expect(screen.getByText("internal_error")).toBeInTheDocument();
    expect(screen.getByText("req_0123")).toBeInTheDocument();
    expect(screen.getByText(/Include the request ID/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows an unusable response without a request id", () => {
    render(
      <SystemStatusPanel status={{ kind: "error", status: 502, code: "bad_response", requestId: null }} />,
    );

    expect(screen.getByText(/could not use/)).toBeInTheDocument();
    expect(screen.getByText("bad_response")).toBeInTheDocument();
    expect(screen.queryByText("Request ID")).not.toBeInTheDocument();
  });
});
