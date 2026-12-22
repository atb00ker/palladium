import type { Fix } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { ImpactBadge } from "@web/components/Rules/ImpactBadge";
import { type FC, useState } from "react";

type FixDialogProps = {
  /** What a person calls the app. */
  app: string;
  /** What the app tried, following "tried to". */
  title: string;
  /** The smallest first. */
  fixes: Fix[];
  onPick: (fix: Fix) => void;
  onClose: () => void;
};

/** Asks how much to allow when there is more than one way. */
export const FixDialog: FC<FixDialogProps> = ({ app, title, fixes, onPick, onClose }) => {
  const [chosen, setChosen] = useState(0);
  const fix = fixes[chosen];

  return (
    <Dialog
      title="How Much Should It Be Allowed?"
      onClose={onClose}
      footer={
        <>
          <Button variant="white" onClick={onClose}>
            Keep Blocking
          </Button>
          <Button onClick={() => fix && onPick(fix)}>Continue to Review</Button>
        </>
      }
    >
      <p className="text-sm [overflow-wrap:anywhere]">
        {app} tried to {title}.
      </p>
      <fieldset className="flex flex-col gap-2">
        <legend className="sr-only">Ways to Allow It</legend>
        {fixes.map((item, index) => (
          <label
            key={JSON.stringify(item)}
            className="flex cursor-pointer items-start gap-3 rounded-lg border border-line p-3 has-checked:border-blue-500 has-checked:bg-blue-50 dark:has-checked:bg-blue-950/60"
          >
            <input
              type="radio"
              name="fix"
              className="mt-0.5 size-4 shrink-0 accent-blue-600"
              checked={index === chosen}
              onChange={() => setChosen(index)}
            />
            <span className="min-w-0 flex-1">
              {item.add.map(({ rule, review }) => (
                <span key={JSON.stringify(rule)} className="block">
                  <span className="flex flex-wrap items-center gap-2 font-medium text-sm">
                    <span className="[overflow-wrap:anywhere]">{review.title}</span>
                    {index === 0 && <span className="badge">Smallest</span>}
                    {review.impact === "high" && <ImpactBadge />}
                  </span>
                  <span className="hint mt-1 block">{review.effect}</span>
                </span>
              ))}
              {item.remove.map(({ rule, review }) => (
                <span key={JSON.stringify(rule)} className="hint block [overflow-wrap:anywhere]">
                  Replaces: {review.title}
                </span>
              ))}
            </span>
          </label>
        ))}
      </fieldset>
      <p className="hint">Nothing changes until you review and apply it.</p>
    </Dialog>
  );
};
