"use client";

import { useActionState } from "react";
import { INITIAL_ACTION_STATE, type ActionState } from "@/app/session/action-state";

type ActionFormProps = {
  action: (state: ActionState, formData: FormData) => Promise<ActionState>;
  /** Ties the form to the session it was rendered for (see sessionBind). */
  bind: string;
  label: string;
  pendingLabel: string;
};

/** One-button form for a session Server Action. Works without JavaScript too. */
export function ActionForm({ action, bind, label, pendingLabel }: ActionFormProps) {
  const [state, formAction, pending] = useActionState(action, INITIAL_ACTION_STATE);

  return (
    <form action={formAction} className="flex flex-col gap-3">
      <input type="hidden" name="bind" value={bind} />
      <button
        type="submit"
        disabled={pending}
        className="rounded-lg bg-accent px-4 py-2.5 text-sm font-semibold text-accent-foreground transition-opacity hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:opacity-60"
      >
        {pending ? pendingLabel : label}
      </button>
      {state.notice ? (
        <p role="alert" className="text-sm text-notice">
          {state.notice}
        </p>
      ) : null}
    </form>
  );
}
