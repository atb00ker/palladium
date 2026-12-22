import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

type ImpactConfirmationProps = {
  /** How many high-impact rules the change adds. */
  count: number;
  isAccepted: boolean;
  isDisabled: boolean;
  onChange: (isAccepted: boolean) => void;
};

/** The separate confirmation that the root helper asks for as well. */
export const ImpactConfirmation: FC<ImpactConfirmationProps> = ({
  count,
  isAccepted,
  isDisabled,
  onChange,
}) => (
  <Notice kind="warning" title="High-Impact Change">
    <p>These permissions can undo much of the protection the other rules give.</p>
    <label className="mt-1 flex items-start gap-2 font-medium">
      <input
        type="checkbox"
        className="mt-0.5 size-4 shrink-0 accent-blue-600"
        checked={isAccepted}
        disabled={isDisabled}
        onChange={(event) => onChange(event.target.checked)}
      />
      {count === 1
        ? "I understand the effect of the high-impact rule"
        : `I understand the effect of the ${count} high-impact rules`}
    </label>
  </Notice>
);
