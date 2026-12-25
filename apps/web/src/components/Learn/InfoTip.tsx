import { type FC, type ReactNode, useId, useState } from "react";
import { LuInfo } from "react-icons/lu";

/** Keeps a short explanation beside the control it describes. */
export const InfoTip: FC<{ label: string; children: ReactNode; above?: boolean }> = ({
  label,
  children,
  above,
}) => {
  const id = useId();
  const [isDismissed, setDismissed] = useState(false);

  return (
    <span
      className="group/tip relative inline-flex shrink-0"
      onPointerEnter={() => setDismissed(false)}
    >
      <button
        type="button"
        className="icon-button size-6"
        aria-label={label}
        aria-describedby={id}
        onFocus={() => setDismissed(false)}
        onClick={() => setDismissed(false)}
        onKeyDown={(event) => {
          if (event.key !== "Escape" || isDismissed) return;
          event.preventDefault();
          event.stopPropagation();
          setDismissed(true);
        }}
      >
        <LuInfo aria-hidden />
      </button>
      <span
        id={id}
        role="tooltip"
        className={`invisible absolute right-0 z-10 w-60 ${above ? "bottom-full pb-1" : "top-full pt-1"} ${
          isDismissed ? "" : "group-focus-within/tip:visible group-hover/tip:visible"
        }`}
      >
        <span className="block rounded-md border border-line bg-white p-3 text-left font-normal text-slate-700 text-xs leading-relaxed shadow-lg [overflow-wrap:anywhere] dark:bg-slate-900 dark:text-slate-200">
          {children}
        </span>
      </span>
    </span>
  );
};
