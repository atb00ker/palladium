import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { LESSONS } from "@web/rules/lessons";
import { type FC, useState } from "react";
import { LuCircleCheck, LuInfo, LuLightbulb, LuOctagonX } from "react-icons/lu";

type InfoButtonProps = {
  /** The label of a choice in Add Rule. */
  topic: string;
  className?: string;
};

/** Explains one permission: what it is, and what allowing and blocking it does. */
export const InfoButton: FC<InfoButtonProps> = ({ topic, className = "" }) => {
  const [isOpen, setOpen] = useState(false);
  const lesson = LESSONS[topic];
  if (!lesson) return null;
  return (
    <>
      <button
        type="button"
        className={`icon-button ${className}`}
        aria-label={`Learn About ${lesson.title}`}
        title="What Is This?"
        onClick={() => setOpen(true)}
      >
        <LuInfo aria-hidden />
      </button>
      {isOpen && (
        <Dialog
          title={lesson.title}
          onClose={() => setOpen(false)}
          className="max-w-lg"
          footer={<Button onClick={() => setOpen(false)}>Got It</Button>}
        >
          <p className="text-sm leading-relaxed">{lesson.what}</p>
          <dl className="grid gap-3 text-sm">
            <div className="rounded-lg border border-green-200 bg-green-50 p-4 dark:border-green-900 dark:bg-green-950/50">
              <dt className="mb-1 flex items-center gap-2 font-semibold text-green-900 dark:text-green-200">
                <LuCircleCheck aria-hidden /> When It Is Allowed
              </dt>
              <dd className="leading-relaxed">{lesson.allow}</dd>
            </div>
            <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-900 dark:bg-red-950/50">
              <dt className="mb-1 flex items-center gap-2 font-semibold text-red-900 dark:text-red-200">
                <LuOctagonX aria-hidden /> When It Is Blocked
              </dt>
              <dd className="leading-relaxed">{lesson.block}</dd>
            </div>
            <div className="flex gap-2 px-1">
              <dt>
                <LuLightbulb aria-hidden className="mt-0.5 text-amber-500" />
                <span className="sr-only">Tip</span>
              </dt>
              <dd className="leading-relaxed">{lesson.tip}</dd>
            </div>
            <div className="border-line border-t pt-3">
              <dt className="hint">How AppArmor Writes It</dt>
              <dd className="mt-1 font-mono text-xs [overflow-wrap:anywhere]">{lesson.term}</dd>
            </div>
          </dl>
        </Dialog>
      )}
    </>
  );
};
