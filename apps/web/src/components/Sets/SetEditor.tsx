import {
  api,
  failureText,
  isCancelled,
  type Overview,
  type Rule,
  type RuleSet,
  type StoredSet,
} from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { AuthorizationStatus } from "@web/components/Limits/AuthorizationStatus";
import { SetReview } from "@web/components/Sets/SetReview";
import { SetRules } from "@web/components/Sets/SetRules";
import path from "@web/routes/path";
import { impactReviewKey, missingRules } from "@web/rules/changes";
import { setUsers } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useImpactAcceptance } from "@web/state/useImpactAcceptance";
import { usePreview } from "@web/state/usePreview";
import { type FC, useId, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

type SetEditorProps = {
  overview: Overview;
  /** The saved set, or nothing for a new one. */
  stored: StoredSet | null;
  start: RuleSet;
  isRestoring?: boolean;
};

type SetFailure = { isCancelled: boolean; text: string };

const FailureNotice: FC<{ failure: SetFailure | null }> = ({ failure }) =>
  failure && <Notice kind={failure.isCancelled ? "info" : "error"}>{failure.text}</Notice>;

export const SetEditor: FC<SetEditorProps> = ({ overview, stored, start, isRestoring }) => {
  const { saveSet, removeSet, isApplying, isPractice } = useProfiles();
  const [name, setName] = useState(start.name);
  const [isDefault, setDefault] = useState(start.is_default);
  const [rules, setRules] = useState<Rule[]>(start.rules);
  const [isRemoving, setRemoving] = useState(false);
  const [isReviewing, setReviewing] = useState(false);
  const [failure, setFailure] = useState<SetFailure | null>(null);
  const { preview, problem } = usePreview(rules);
  const navigate = useNavigate();

  const { title, action } = editorLabels(start.name, Boolean(stored), Boolean(isRestoring));
  const { users, problem: dependencyProblem } = affectedApps(
    overview,
    name.trim(),
    stored,
    isPractice
  );
  const previous = stored?.rules ?? [];
  const added = missingRules(rules, previous);
  const highImpact = added.filter((rule) => preview?.rules[rules.indexOf(rule)]?.impact === "high");
  const { isAccepted, setAccepted } = useImpactAcceptance(preview && impactReviewKey(highImpact));
  const isBlocked = Boolean(overview.problem ?? dependencyProblem) || isApplying;
  const isReady = !isBlocked && !problem && preview !== null && name.trim() !== "";

  const attempt = async (work: () => Promise<void>) => {
    setFailure(null);
    try {
      await work();
      navigate(path.sets);
    } catch (error) {
      setFailure({ isCancelled: isCancelled(error), text: failureText(error) });
    }
  };

  const save = () =>
    attempt(async () => {
      const saved = {
        set: { name: name.trim(), is_default: isDefault, rules },
        revision: stored?.revision ?? null,
        accept_high_impact: isAccepted,
      };
      if (!isPractice) await api.checkSet(saved);
      await saveSet(saved);
    });

  return (
    <>
      <div className="page-body">
        <PageTitle page={title} />
        <header className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="font-semibold text-xl">{title}</h1>
          {stored && users.length === 0 && (
            <Button variant="white" disabled={isBlocked} onClick={() => setRemoving(true)}>
              Delete Rule Set
            </Button>
          )}
        </header>
        <SetWarnings problem={overview.problem ?? dependencyProblem} />
        {!stored && <SetIdentity isRestoring={isRestoring} value={name} onChange={setName} />}
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-blue-600"
            checked={isDefault}
            onChange={(event) => setDefault(event.target.checked)}
          />
          Start every new application with these rules
        </label>
        <SetRules
          overview={overview}
          stored={stored}
          rules={rules}
          reviews={preview?.rules}
          isDisabled={isBlocked}
          onChange={setRules}
        />
        {problem && <Notice kind="error">{problem}</Notice>}
        {!isReviewing && <FailureNotice failure={failure} />}
      </div>
      <footer className="flex items-center justify-end gap-2 border-line border-t bg-white px-6 py-3 dark:bg-slate-900">
        <Link to={path.sets} className="px-3 py-1.5 font-medium text-sm">
          Cancel
        </Link>
        <Button disabled={!isReady} onClick={() => setReviewing(true)}>
          Review Rule Set
        </Button>
      </footer>
      {isReviewing && preview && (
        <SetReview
          saved={previous}
          rules={rules}
          reviews={preview.rules}
          users={users}
          action={action}
          isApplying={isApplying}
          highImpact={highImpact.length}
          isAccepted={isAccepted}
          onAccept={setAccepted}
          onSave={save}
          onClose={() => setReviewing(false)}
        >
          {isDefault !== (stored?.is_default ?? false) && (
            <p className="text-sm">
              {isDefault
                ? "New applications will start with this set."
                : "New applications will start without this set."}
            </p>
          )}
          <FailureNotice failure={failure} />
        </SetReview>
      )}
      {isRemoving && stored && (
        <ConfirmDialog
          title={`Delete ${stored.name}?`}
          description="No application uses this rule set. Deleting it changes nothing else."
          action="Delete Rule Set"
          cancel="Keep Rule Set"
          isLocked={isApplying}
          status={<AuthorizationStatus />}
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await attempt(() => removeSet(stored));
            setRemoving(false);
          }}
        />
      )}
    </>
  );
};

function affectedApps(
  overview: Overview,
  name: string,
  stored: StoredSet | null,
  isPractice: boolean
) {
  const filename =
    stored?.filename ?? overview.set_problems.find((set) => set.name === name)?.filename;
  if (!filename) return { users: [], problem: null };
  return {
    users: setUsers(overview, { filename, name }),
    problem:
      !isPractice && !Object.hasOwn(overview.set_users, filename)
        ? "Palladium could not read which applications use this set. Ask an administrator to check the profile files."
        : null,
  };
}

const SetWarnings: FC<{ problem: string | null }> = ({ problem }) =>
  problem && <Notice kind="warning">{problem}</Notice>;

function editorLabels(name: string, isExisting: boolean, isRestoring: boolean) {
  if (isRestoring) return { title: `Recreate ${name}`, action: "Recreate Rule Set" };
  return { title: isExisting ? name : "New Rule Set", action: "Save Rule Set" };
}

type NameFieldProps = { value: string; onChange: (value: string) => void };

const SetIdentity: FC<NameFieldProps & { isRestoring?: boolean }> = ({ isRestoring, ...name }) =>
  isRestoring ? (
    <Notice kind="warning" title="Enter the Rules Again">
      <p>
        Add the rules this set should contain. The saved set takes effect the next time AppArmor
        reloads the affected profiles.
      </p>
    </Notice>
  ) : (
    <NameField {...name} />
  );

const NameField: FC<NameFieldProps> = ({ value, onChange }) => {
  const id = useId();
  return (
    <div className="flex max-w-md flex-col gap-1.5">
      <label htmlFor={id} className="font-medium text-sm">
        Name
      </label>
      <input
        id={id}
        type="text"
        className="field"
        autoComplete="off"
        maxLength={60}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </div>
  );
};
