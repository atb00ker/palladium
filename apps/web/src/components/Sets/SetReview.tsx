import type { Review, Rule } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { RuleRow } from "@web/components/Rules/RuleRow";
import { findChanges, ruleKey } from "@web/rules/changes";
import { usePreview } from "@web/state/usePreview";
import type { FC, ReactNode } from "react";

type Props = {
  saved: Rule[];
  rules: Rule[];
  reviews: Review[];
  users: string[];
  action: string;
  isApplying: boolean;
  highImpact: number;
  isAccepted: boolean;
  onAccept: (value: boolean) => void;
  onSave: () => void;
  onClose: () => void;
  children?: ReactNode;
};

export const SetReview: FC<Props> = ({
  saved,
  rules,
  reviews,
  users,
  action,
  isApplying,
  highImpact,
  isAccepted,
  onAccept,
  onSave,
  onClose,
  children,
}) => {
  const { preview: before, problem } = usePreview(saved);

  return (
    <Dialog
      title="Review Rule Set"
      onClose={onClose}
      isLocked={isApplying}
      className="max-w-3xl"
      footer={
        <>
          {isApplying && (
            <p role="status" className="hint mr-auto">
              Waiting for administrator authorization.
            </p>
          )}
          <Button variant="white" onClick={onClose} disabled={isApplying}>
            Keep Editing
          </Button>
          <Button
            disabled={isApplying || !before || (highImpact > 0 && !isAccepted)}
            onClick={onSave}
          >
            {action}
          </Button>
        </>
      }
    >
      <SetReviewDetails
        saved={saved}
        rules={rules}
        previous={before?.rules}
        reviews={reviews}
        users={users}
      />
      {highImpact > 0 && (
        <ImpactConfirmation
          count={highImpact}
          isAccepted={isAccepted}
          isDisabled={isApplying}
          onChange={onAccept}
        />
      )}
      {problem && (
        <p role="alert" className="text-sm">
          {problem}
        </p>
      )}
      {children}
    </Dialog>
  );
};

export const SetReviewDetails: FC<
  Pick<Props, "saved" | "rules" | "reviews" | "users"> & { previous?: Review[] }
> = ({ saved, rules, reviews, users, previous }) => {
  const { added, removed } = findChanges(saved, rules);
  return (
    <>
      {users.length > 0 && (
        <section aria-label="Affected Apps">
          <h3 className="font-semibold text-sm">Affected Apps</h3>
          <p className="mt-1 text-sm [overflow-wrap:anywhere]">{users.join(", ")}</p>
        </section>
      )}
      {added.length > 0 || removed.length > 0 ? (
        <ul className="row-list shrink-0" aria-label="Changes">
          {added.map((rule) => (
            <RuleRow
              key={ruleKey(rule)}
              rule={rule}
              review={reviews[rules.indexOf(rule)]}
              change="added"
            />
          ))}
          {removed.map((rule) => (
            <RuleRow
              key={ruleKey(rule)}
              rule={rule}
              review={previous?.[saved.indexOf(rule)]}
              change="removed"
            />
          ))}
        </ul>
      ) : (
        <p className="hint">The contents of the set stay the same.</p>
      )}
    </>
  );
};
