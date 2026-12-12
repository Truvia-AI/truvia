import { InvalidLink } from "@/components/messages";

/** A session page needs its bind in the URL (/session/<bind>); without one there is nothing to show. */
export default function SessionIndexPage() {
  return <InvalidLink />;
}
