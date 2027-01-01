import type { Review, Rule } from "@web/api";
import { RuleRow } from "@web/components/Rules/RuleRow";
import type { FC } from "react";
import { LuPencil, LuTrash2 } from "react-icons/lu";

type EditableRuleProps = {
  rule: Rule;
  review: Review | undefined;
  isNew: boolean;
  isDisabled: boolean;
  source?: string;
  onEdit: () => void;
  onRemove: () => void;
};

export const EditableRule: FC<EditableRuleProps> = ({
  rule,
  review,
  isNew,
  isDisabled,
  source,
  onEdit,
  onRemove,
}) => {
  const name = review?.title ?? "Rule";
  return (
    <RuleRow rule={rule} review={review} change={isNew ? "added" : undefined} source={source}>
      <button
        type="button"
        className="icon-button"
        aria-label={`Edit ${name}`}
        title="Edit"
        disabled={isDisabled}
        onClick={onEdit}
      >
        <LuPencil aria-hidden />
      </button>
      <button
        type="button"
        className="icon-button"
        aria-label={`Remove ${name}`}
        title="Remove"
        disabled={isDisabled}
        onClick={onRemove}
      >
        <LuTrash2 aria-hidden />
      </button>
    </RuleRow>
  );
};
