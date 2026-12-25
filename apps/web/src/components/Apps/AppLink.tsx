import type { Status } from "@web/api";
import { appPath } from "@web/routes/path";
import { STATUS_LABELS } from "@web/rules/limits";
import type { FC } from "react";
import { LuEye } from "react-icons/lu";
import { NavLink } from "react-router-dom";

type AppLinkProps = {
  filename: string;
  title: string;
  icon?: string;
  onOpen?: () => void;
  programPath: string;
  status: Status | null;
  isReadOnly: boolean;
  hasChanges: boolean;
};

export const AppLink: FC<AppLinkProps> = ({
  filename,
  title,
  icon,
  onOpen,
  programPath,
  status,
  isReadOnly,
  hasChanges,
}) => (
  <NavLink
    to={appPath(filename)}
    onClick={onOpen}
    title={`${title}\n${programPath}`}
    className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
  >
    {icon ? (
      <img src={icon} className="size-6 shrink-0 rounded object-contain" alt="" />
    ) : (
      <AppInitial title={title} />
    )}
    <span className="min-w-0 flex-1">
      <span className="block truncate">{title}</span>
    </span>
    {status && status !== "on" && <span className="badge">{STATUS_LABELS[status]}</span>}
    {isReadOnly && (
      <span title="Read Only">
        <LuEye aria-hidden className="size-3.5 text-slate-400" />
        <span className="sr-only">Read Only</span>
      </span>
    )}
    {hasChanges && (
      <span className="size-2 shrink-0 rounded-full bg-amber-500" title="Pending Changes">
        <span className="sr-only">Pending Changes</span>
      </span>
    )}
  </NavLink>
);

const COLORS = [
  "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-100",
  "bg-violet-100 text-violet-800 dark:bg-violet-900 dark:text-violet-100",
  "bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-100",
  "bg-amber-100 text-amber-900 dark:bg-amber-900 dark:text-amber-100",
  "bg-rose-100 text-rose-800 dark:bg-rose-900 dark:text-rose-100",
];

/** The first letter of an app on a color of its own. */
export const AppInitial: FC<{ title: string; large?: boolean }> = ({ title, large }) => {
  const sum = [...title].reduce((total, letter) => total + (letter.codePointAt(0) ?? 0), 0);
  return (
    <span
      aria-hidden
      className={`flex shrink-0 items-center justify-center font-semibold ${large ? "size-14 rounded-xl text-2xl" : "size-6 rounded-md text-xs"} ${COLORS[sum % COLORS.length]}`}
    >
      {[...title][0]?.toUpperCase()}
    </span>
  );
};
