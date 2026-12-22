import type { FC } from "react";

type EmptyRulesProps = {
  isReadOnly: boolean;
  /** Whether the app may do everything that is not blocked. */
  isOpen: boolean;
};

export const EmptyRules: FC<EmptyRulesProps> = ({ isReadOnly, isOpen }) => {
  const text = isOpen
    ? "Nothing is blocked yet. Add a rule to block a folder, the internet and more."
    : "Add a rule to allow or block a folder, the internet and more.";
  return (
    <li className="px-4 py-10 text-center">
      <p className="font-medium text-sm">No Rules Yet</p>
      <p className="hint mt-1">
        {isReadOnly ? "Practice Mode shows how rules work without changing this machine." : text}
      </p>
    </li>
  );
};
