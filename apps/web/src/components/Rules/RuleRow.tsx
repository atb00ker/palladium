import type { Review, Rule, StoredSet } from "@web/api";
import { InfoButton } from "@web/components/Learn/InfoButton";
import { ImpactBadge } from "@web/components/Rules/ImpactBadge";
import { OriginalStatement } from "@web/components/Rules/OriginalStatement";
import { SetContents } from "@web/components/Sets/SetContents";
import { isRestriction } from "@web/rules/changes";
import { findChoice } from "@web/rules/choices";
import type { FC, ReactNode } from "react";
import { LuFileQuestion } from "react-icons/lu";

type RuleRowProps = {
  rule: Rule;
  /** Missing until the engine has answered. */
  review: Review | undefined;
  change?: "added" | "removed";
  set?: StoredSet;
  source?: string;
  children?: ReactNode;
};

const CHANGE_CLASSES = {
  added: "bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-200",
  removed: "bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200",
};

/** One rule in plain language, with its actions as children. */
export const RuleRow: FC<RuleRowProps> = ({ rule, review, change, set, source, children }) => {
  const choice = findChoice(rule.kind);
  const Icon = choice?.icon ?? LuFileQuestion;
  return (
    <li className="flex items-start gap-3 px-4 py-3">
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-slate-500 dark:text-slate-400" />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span
            className={`break-words font-medium text-sm [overflow-wrap:anywhere] ${
              change === "removed" ? "text-slate-500 line-through dark:text-slate-400" : ""
            }`}
          >
            {review?.title ?? "Reading the Rule"}
          </span>
          {change && (
            <span
              className={`rounded-full px-2 py-0.5 font-medium text-xs ${CHANGE_CLASSES[change]}`}
            >
              {change === "added" ? "New" : "Removed"}
            </span>
          )}
          {review?.impact === "high" && change !== "removed" && <ImpactBadge />}
          {change === "removed" && isRestriction(rule) && (
            <ImpactBadge label="May Restore Access" />
          )}
        </div>
        {review && change !== "removed" && <p className="hint mt-1">{review.effect}</p>}
        {set && <SetContents set={set} change={change} />}
        <OriginalStatement source={source} />
      </div>
      <div className="flex shrink-0 items-center gap-1">
        {choice && <InfoButton topic={choice.label} />}
        {children}
      </div>
    </li>
  );
};
