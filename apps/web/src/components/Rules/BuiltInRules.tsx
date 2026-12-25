import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

/** The rules an app came with, in plain language. */
export const BuiltInRules: FC<{ rules: string[] }> = ({ rules }) => (
  <div className="page-body">
    <Notice kind="info">
      These rules came with the application or your system. Palladium shows them and leaves them
      alone.
    </Notice>
    {rules.length > 0 ? (
      <ul className="row-list">
        {rules.map((rule, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: a fixed list that can repeat a line
          <li key={index} className="px-4 py-2.5 text-sm [overflow-wrap:anywhere]">
            {rule}
          </li>
        ))}
      </ul>
    ) : (
      <p className="hint">Open the source text to inspect these rules.</p>
    )}
  </div>
);
