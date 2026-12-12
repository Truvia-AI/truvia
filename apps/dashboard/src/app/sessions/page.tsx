import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";
import { InlineCode } from "@/components/inline-code";
import { SignInEmptyState } from "@/components/sign-in-empty-state";

export const metadata: Metadata = { title: "Sessions" };

export default function SessionsPage() {
  return (
    <>
      <PageHeader
        title="Sessions"
        description="A verification session is one attempt to verify one end user for one action. Your backend creates it and reads the decision server-side."
      />
      <SignInEmptyState>
        <p>
          Your backend creates sessions with <InlineCode>POST /v1/verification-sessions</InlineCode>.
          No verification engine is available yet, so completed sessions resolve to{" "}
          <InlineCode>unable_to_verify</InlineCode>.
        </p>
      </SignInEmptyState>
    </>
  );
}
