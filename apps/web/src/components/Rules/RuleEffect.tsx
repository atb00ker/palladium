import type { Review } from "@web/api";
import { ImpactBadge } from "@web/components/Rules/ImpactBadge";
import type { FC } from "react";

/** What the rule in the form would do, in the engine's words. */
export const RuleEffect: FC<{ review: Review }> = ({ review }) => (
  <section aria-label="Effect" className="rounded-lg bg-slate-100 px-4 py-3 dark:bg-slate-900">
    <div className="flex flex-wrap items-center gap-2">
      <p className="font-medium text-sm [overflow-wrap:anywhere]">{review.title}</p>
      {review.impact === "high" && <ImpactBadge />}
    </div>
    <p className="hint mt-1">{review.effect}</p>
  </section>
);
