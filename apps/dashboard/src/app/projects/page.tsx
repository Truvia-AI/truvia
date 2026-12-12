import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";
import { InlineCode } from "@/components/inline-code";
import { SignInEmptyState } from "@/components/sign-in-empty-state";

export const metadata: Metadata = { title: "Projects" };

export default function ProjectsPage() {
  return (
    <>
      <PageHeader
        title="Projects"
        description="A project is one application, bound to a test or live environment. API keys, policies and verification sessions belong to a project."
      />
      <SignInEmptyState>
        <p>
          <InlineCode>make bootstrap</InlineCode> creates your first project together with its tenant
          and an API key.
        </p>
      </SignInEmptyState>
    </>
  );
}
