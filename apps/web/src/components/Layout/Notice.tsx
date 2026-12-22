import type { FC, ReactNode } from "react";
import { LuCircleCheck, LuInfo, LuOctagonAlert, LuTriangleAlert } from "react-icons/lu";

type NoticeKind = "info" | "success" | "warning" | "error";

const ICONS = {
  info: LuInfo,
  success: LuCircleCheck,
  warning: LuTriangleAlert,
  error: LuOctagonAlert,
};

const KIND_CLASSES: Record<NoticeKind, string> = {
  info: "border-blue-200 bg-blue-50 text-blue-950 dark:border-blue-900 dark:bg-blue-950/60 dark:text-blue-100",
  success:
    "border-green-200 bg-green-50 text-green-950 dark:border-green-900 dark:bg-green-950/60 dark:text-green-100",
  warning:
    "border-amber-300 bg-amber-50 text-amber-950 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-100",
  error:
    "border-red-200 bg-red-50 text-red-950 dark:border-red-900 dark:bg-red-950/60 dark:text-red-100",
};

type NoticeProps = {
  kind: NoticeKind;
  title?: string;
  children: ReactNode;
};

/** A message in the page. Errors are read out at once, the rest when there is a pause. */
export const Notice: FC<NoticeProps> = ({ kind, title, children }) => {
  const Icon = ICONS[kind];
  return (
    <div
      role={kind === "error" ? "alert" : "status"}
      className={`flex gap-3 rounded-lg border px-4 py-3 text-sm ${KIND_CLASSES[kind]}`}
    >
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div className="flex min-w-0 flex-1 flex-col items-start gap-1">
        {title && <strong className="font-semibold">{title}</strong>}
        {children}
      </div>
    </div>
  );
};
