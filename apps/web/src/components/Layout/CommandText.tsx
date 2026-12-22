import type { FC } from "react";

/** A command that a person runs in a terminal. A click selects all of it. */
export const CommandText: FC<{ children: string }> = ({ children }) => (
  <code className="select-all rounded bg-slate-100 px-2 py-1 font-mono text-slate-900 text-xs [overflow-wrap:anywhere] dark:bg-slate-950 dark:text-slate-200">
    {children}
  </code>
);
