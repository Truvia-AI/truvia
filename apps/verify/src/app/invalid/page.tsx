import { InvalidLink } from "@/components/messages";

/** Where /s/[token] sends malformed, unknown and expired links. No details on purpose. */
export default function InvalidPage() {
  return <InvalidLink />;
}
