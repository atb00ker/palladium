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
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { SetRules } from "@web/components/Sets/SetRules";
import path from "@web/routes/path";
import { missingRules } from "@web/rules/changes";
import { setUsers } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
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

export const SetEditor: FC<SetEditorProps> = ({ overview, stored, start, isRestoring }) => {
  const { saveSet, removeSet, isApplying, isPractice } = useProfiles();
  const [name, setName] = useState(start.name);
  const [isDefault, setDefault] = useState(start.is_default);
  const [rules, setRules] = useState<Rule[]>(start.rules);
  const [isRemoving, setRemoving] = useState(false);
  const [isAccepted, setAccepted] = useState(false);
  const [failure, setFailure] = useState<{ isCancelled: boolean; text: string } | null>(null);
  const { preview, problem } = usePreview(rules);
  const navigate = useNavigate();

  const { title, action } = editorLabels(start.name, Boolean(stored), Boolean(isRestoring));
  const users = stored ? setUsers(overview, stored) : [];
  const added = missingRules(rules, stored?.rules ?? []);
  const highImpact = added.filter((rule) => preview?.rules[rules.indexOf(rule)]?.impact === "high");
  const isBlocked = Boolean(overview.problem) || isApplying;
  const isReady =
    !isBlocked && !problem && name.trim() !== "" && (highImpact.length === 0 || isAccepted);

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
        {overview.problem && <Notice kind="warning">{overview.problem}</Notice>}
        {!stored && <SetIdentity isRestoring={isRestoring} value={name} onChange={setName} />}
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-blue-600"
            checked={isDefault}
            onChange={(event) => setDefault(event.target.checked)}
          />
          Start every new app with these rules
        </label>
        <SetRules
          overview={overview}
          stored={stored}
          rules={rules}
          reviews={preview?.rules}
          isDisabled={isBlocked}
          onChange={setRules}
        />
        {highImpact.length > 0 && (
          <ImpactConfirmation
            count={highImpact.length}
            isAccepted={isAccepted}
            isDisabled={isApplying}
            onChange={setAccepted}
          />
        )}
        {problem && <Notice kind="error">{problem}</Notice>}
        {failure && (
          <Notice kind={failure.isCancelled ? "info" : "error"}>
            <p>{failure.text}</p>
          </Notice>
        )}
      </div>
      <footer className="flex items-center justify-end gap-2 border-line border-t bg-white px-6 py-3 dark:bg-slate-900">
        {isApplying && (
          <p role="status" className="hint mr-auto">
            Waiting for administrator authorization.
          </p>
        )}
        <Link to={path.sets} className="px-3 py-1.5 font-medium text-sm">
          Cancel
        </Link>
        <Button disabled={!isReady} onClick={save}>
          {action}
        </Button>
      </footer>
      {isRemoving && stored && (
        <ConfirmDialog
          title={`Delete ${stored.name}?`}
          description="No app uses this rule set. Deleting it changes nothing else."
          action="Delete Rule Set"
          cancel="Keep Rule Set"
          onClose={() => setRemoving(false)}
          onConfirm={() => {
            setRemoving(false);
            attempt(() => removeSet(stored));
          }}
        />
      )}
    </>
  );
};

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
