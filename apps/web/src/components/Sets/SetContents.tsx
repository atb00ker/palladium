import type { StoredSet } from "@web/api";
import { isRestriction, ruleKey } from "@web/rules/changes";
import { usePreview } from "@web/state/usePreview";
import type { FC } from "react";

/** The contents of the exact set being reviewed. */
export const SetContents: FC<{ set: StoredSet; change?: "added" | "removed" }> = ({
  set,
  change,
}) => {
  const { preview, problem } = usePreview(set.rules);
  return (
    <details className="mt-1 text-sm" open={change === "added" || undefined}>
      <summary className="cursor-pointer font-medium">
        {set.rules.length} {set.rules.length === 1 ? "rule" : "rules"} in {set.name}
      </summary>
      <ul className="ml-4 mt-2 list-disc space-y-1">
        {set.rules.map((rule, index) => (
          <li key={ruleKey(rule)}>
            <p>
              {preview?.rules[index]?.title ?? "Reading the Rule"}
              {change === "removed" && isRestriction(rule) && (
                <strong className="ml-2">May restore access</strong>
              )}
            </p>
            {preview?.rules[index] && <p className="hint">{preview.rules[index].effect}</p>}
          </li>
        ))}
        {set.rules.length === 0 && <li>This set has no rules.</li>}
      </ul>
      {problem && <p className="hint">{problem}</p>}
    </details>
  );
};
