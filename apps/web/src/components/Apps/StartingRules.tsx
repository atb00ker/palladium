import type { StoredSet } from "@web/api";
import { SetContents } from "@web/components/Sets/SetContents";
import { newSetPath } from "@web/routes/path";
import type { FC } from "react";
import { Link } from "react-router-dom";

type StartingRulesProps = {
  sets: StoredSet[];
  /** Names of the chosen sets. */
  chosen: string[];
  onChange: (chosen: string[]) => void;
  /** Closes the dialog around this before another page opens. */
  onLeave: () => void;
};

export const StartingRules: FC<StartingRulesProps> = ({ sets, chosen, onChange, onLeave }) => (
  <fieldset className="flex flex-col gap-2">
    <legend className="mb-1 font-medium text-sm">Rules to Start With</legend>
    {sets.map((set) => (
      <div key={set.filename}>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-blue-600"
            checked={chosen.includes(set.name)}
            onChange={(event) =>
              onChange(
                event.target.checked
                  ? [...chosen, set.name]
                  : chosen.filter((name) => name !== set.name)
              )
            }
          />
          {set.name}
          {set.is_default && <span className="badge">Default</span>}
        </label>
        <div className="ml-6">
          <SetContents set={set} change={chosen.includes(set.name) ? "added" : undefined} />
        </div>
      </div>
    ))}
    {sets.length === 0 && (
      <p className="hint">
        No rule sets yet, so nothing is blocked until you add rules.{" "}
        <Link to={newSetPath("default")} onClick={onLeave} className="font-medium underline">
          Create Default Rules
        </Link>
      </p>
    )}
  </fieldset>
);
