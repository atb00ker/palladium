import type { FC } from "react";

/** AppArmor source with visible markers for ambiguous filename characters. */
export const PolicyText: FC<{ label: string; text: string; wrap?: boolean }> = ({
  label,
  text,
  wrap,
}) => {
  const visible = visiblePath(text);
  return (
    <>
      <section
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrolling area needs the keyboard
        tabIndex={0}
        aria-label={label}
        className={`max-h-[32rem] shrink-0 overflow-auto rounded-lg border border-line bg-slate-100 p-4 font-mono text-xs leading-relaxed dark:bg-slate-950 ${wrap ? "whitespace-pre-wrap [overflow-wrap:anywhere]" : "whitespace-pre"}`}
      >
        {visible}
      </section>
      {visible !== text && (
        <p className="hint">Hidden characters are labeled with their Unicode code points.</p>
      )}
    </>
  );
};

import { visiblePath } from "@web/rules/names";
