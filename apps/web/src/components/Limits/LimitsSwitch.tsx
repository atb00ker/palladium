import type { Mode, Profile } from "@web/api";
import { SwitchDialog } from "@web/components/Limits/SwitchDialog";
import { MODES, STATUS_OF } from "@web/rules/limits";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useState } from "react";

type LimitsSwitchProps = {
  profile: Profile;
  /** What a person calls the app. */
  title: string;
  programPath: string;
};

/** On, Watch Only or Off. Each choice asks before it changes anything. */
export const LimitsSwitch: FC<LimitsSwitchProps> = ({ profile, title, programPath }) => {
  const { isApplying } = useProfiles();
  const [wanted, setWanted] = useState<Mode | null>(null);

  return (
    <>
      <fieldset
        aria-label="Limits"
        className="flex rounded-lg bg-slate-100 p-0.5 dark:bg-slate-800"
      >
        {MODES.map(({ mode, label, hint }) => {
          const isCurrent = profile.status === STATUS_OF[mode];
          const text = isCurrent && mode === "enforce" ? "Enforce Mode" : label;
          return (
            <button
              key={mode}
              type="button"
              title={hint}
              aria-pressed={isCurrent}
              disabled={isApplying}
              onClick={() => !isCurrent && setWanted(mode)}
              className={`rounded-md px-3 py-1 font-medium text-sm focus-visible:outline-2 focus-visible:outline-blue-500 disabled:opacity-60 ${
                isCurrent
                  ? "bg-white shadow-sm dark:bg-slate-600"
                  : "text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
              }`}
            >
              {text}
            </button>
          );
        })}
      </fieldset>
      {wanted && (
        <SwitchDialog
          profile={profile}
          title={title}
          programPath={programPath}
          mode={wanted}
          onClose={() => setWanted(null)}
        />
      )}
    </>
  );
};
