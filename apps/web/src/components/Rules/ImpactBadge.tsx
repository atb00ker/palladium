import type { FC } from "react";

export const ImpactBadge: FC<{ label?: string }> = ({ label = "High Impact" }) => (
  <span className="shrink-0 rounded-full bg-red-100 px-2 py-0.5 font-medium text-red-800 text-xs dark:bg-red-950 dark:text-red-200">
    {label}
  </span>
);
