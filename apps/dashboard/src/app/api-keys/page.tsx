import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";
import { InlineCode } from "@/components/inline-code";
import { SignInEmptyState } from "@/components/sign-in-empty-state";

export const metadata: Metadata = { title: "API keys" };

export default function ApiKeysPage() {
  return (
    <>
      <PageHeader
        title="API keys"
        description="Secret API keys authenticate your backend to the Truvia API. Each key is scoped to one project and must never reach a browser."
      />
      <SignInEmptyState>
        <p>
          Until keys can be managed here, <InlineCode>make bootstrap</InlineCode> is the only way to
          get one.
        </p>
      </SignInEmptyState>
    </>
  );
}
