import type { OrphanRules, Overview } from "@web/api";
import Button from "@web/components/Button/Button";
import { Notice } from "@web/components/Layout/Notice";
import path, { appPath } from "@web/routes/path";
import { missingRules } from "@web/rules/changes";
import { profileTitle } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useId, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

export const RecoveryNotices: FC<{ overview: Overview }> = ({ overview }) => (
  <>
    {overview.set_problems.length > 0 && (
      <Notice kind="warning" title="Some Rule Sets Need Attention">
        <Link to={path.sets} className="font-medium underline">
          See Rule Set Problems
        </Link>
      </Notice>
    )}
    <OrphanRulesPanel overview={overview} />
  </>
);

const OrphanRulesPanel: FC<{ overview: Overview }> = ({ overview }) => {
  if (overview.orphan_rules.length === 0) return null;
  return (
    <section aria-label="Saved Rules to Recover" className="flex flex-col gap-3">
      <h2 className="font-semibold">Saved Rules to Recover</h2>
      {overview.orphan_rules.map((orphan) => (
        <Orphan key={orphan.filename} orphan={orphan} overview={overview} />
      ))}
    </section>
  );
};

const Orphan: FC<{ orphan: OrphanRules; overview: Overview }> = ({ orphan, overview }) => {
  const { drafts, saveDraft, isApplying } = useProfiles();
  const navigate = useNavigate();
  const id = useId();
  const [filename, setFilename] = useState("");
  const profiles = overview.profiles.filter((profile) => !profile.problem);
  const suggested = profiles.filter((profile) =>
    orphan.suggested_profiles.includes(profile.filename)
  );
  const others = profiles.filter(
    (profile) => !orphan.suggested_profiles.includes(profile.filename)
  );
  const groups = [
    ["Possible matches", suggested],
    ["Other applications", others],
  ] as const;
  const target = profiles.find((profile) => profile.filename === filename);
  const current = target ? (drafts[target.filename]?.rules ?? target.rules) : [];
  const additions = missingRules(orphan.rules, current);

  const review = () => {
    if (!target || additions.length === 0) return;
    saveDraft(target, [...current, ...additions]);
    navigate(appPath(target.filename), { state: { isReviewing: true } });
  };

  return (
    <Notice kind="warning" title="Saved Rules Without a Matching Profile">
      <p className="break-all font-mono text-xs">/etc/apparmor.d/local/{orphan.filename}</p>
      <p>
        No profile has this filename. Choose the application these rules belong to and review them
        before applying. The original file stays available.
      </p>
      {!overview.problem && profiles.length > 0 && (
        <div className="mt-2 flex flex-wrap items-end gap-2">
          <label htmlFor={id} className="flex min-w-0 flex-col gap-1 font-medium">
            Application to recover rules for
            <select
              id={id}
              value={filename}
              onChange={(event) => setFilename(event.target.value)}
              className="max-w-full rounded-md border border-line bg-white px-2 py-1 dark:bg-slate-900"
            >
              <option value="">Choose an application</option>
              {groups.map(
                ([label, group]) =>
                  group.length > 0 && (
                    <optgroup key={label} label={label}>
                      {group.map((profile) => (
                        <option key={profile.filename} value={profile.filename}>
                          {profileTitle(overview, profile)} ({profile.filename})
                        </option>
                      ))}
                    </optgroup>
                  )
              )}
            </select>
          </label>
          <Button
            variant="white"
            disabled={!target || additions.length === 0 || isApplying}
            onClick={review}
          >
            Review Saved Rules
          </Button>
          {target && additions.length === 0 && <p>This application already has these rules.</p>}
        </div>
      )}
    </Notice>
  );
};
