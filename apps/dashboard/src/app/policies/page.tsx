import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";
import { InlineCode } from "@/components/inline-code";
import { SignInEmptyState } from "@/components/sign-in-empty-state";

export const metadata: Metadata = { title: "Policies" };

export default function PoliciesPage() {
  return (
    <>
      <PageHeader
        title="Policies"
        description="A policy defines which checks a verification session runs and how their results become a decision. Every change publishes a new immutable version."
      />
      <SignInEmptyState>
        <p>
          Create and version policies through the API with <InlineCode>POST /v1/policies</InlineCode>,
          using the API key from <InlineCode>make bootstrap</InlineCode>.
        </p>
      </SignInEmptyState>
    </>
  );
}
