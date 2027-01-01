import {
  api,
  type Fragment,
  type FragmentEdit,
  type FragmentPreview,
  type FragmentTarget,
  failureText,
  type Preview,
  type Rule,
} from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { AuthorizationStatus } from "@web/components/Limits/AuthorizationStatus";
import { EditableRule } from "@web/components/Rules/EditableRule";
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { AffectedProfiles, ReviewFragmentFiles } from "@web/components/Rules/ReviewFragmentFiles";
import { RuleDialog } from "@web/components/Rules/RuleDialog";
import { RuleRow } from "@web/components/Rules/RuleRow";
import { permission, SharedPaths } from "@web/components/Rules/SharedPaths";
import { StatementAccessRows, statementAccess } from "@web/components/Rules/StatementAccessRows";
import { findChanges, ruleKey } from "@web/rules/changes";
import { capabilityLabel } from "@web/rules/fields";
import { visiblePath } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
import { usePreview } from "@web/state/usePreview";
import { useEffect, useState } from "react";
import { LuPlus } from "react-icons/lu";

type Props = { target: FragmentTarget; onApplied?: () => void };

export function FragmentEditor({ target, onApplied }: Props) {
  const { overview, isPractice, fragments, saveFragment } = useProfiles();
  const [fragment, setFragment] = useState<Fragment>();
  const [problem, setProblem] = useState("");
  const [version, setVersion] = useState(0);
  const key = JSON.stringify(target);
  // biome-ignore lint/correctness/useExhaustiveDependencies: a refresh or save invalidates the original policy
  useEffect(() => {
    if (isPractice) return;
    let current = true;
    api.fragment(JSON.parse(key)).then(
      (value) => {
        if (current) {
          setFragment(value);
          setProblem("");
        }
      },
      (reason) => {
        if (current) setProblem(failureText(reason));
      }
    );
    return () => {
      current = false;
    };
  }, [key, version, isPractice, overview]);
  if (!overview || isPractice) return null;
  const draft = fragments[key];
  const stale = draft && fragment && draft.revision !== fragment.revision;
  if (problem || stale)
    return (
      <Notice kind="warning">
        {problem || "The file changed. Discard this draft to read the current rules."}
        {draft && (
          <Button variant="white" onClick={() => saveFragment(key)}>
            Discard Draft
          </Button>
        )}
      </Notice>
    );
  if (!fragment) return <p className="hint">Reading rules…</p>;
  return (
    <Editor
      target={target}
      fragment={fragment}
      onApplied={() => {
        setFragment(undefined);
        setVersion((v) => v + 1);
        onApplied?.();
      }}
    />
  );
}

function section(target: FragmentTarget) {
  return "profile" in target
    ? { title: "Only This Profile", empty: "No additional rules for this profile." }
    : { title: "Shared Permissions", empty: "No individually editable rules." };
}

function Editor({ target, fragment, onApplied }: Props & { fragment: Fragment }) {
  const { overview, fragments, saveFragment, isApplying } = useProfiles();
  const [editing, setEditing] = useState<number>();
  const [reviewing, setReviewing] = useState(false);
  const key = JSON.stringify(target);
  const draft = fragments[key];
  const {
    rules,
    paths,
    capabilities,
    statements = [],
  } = draft ?? {
    rules: fragment.rules,
    paths: [],
    capabilities: [],
  };
  const { preview, problem } = usePreview(rules);
  const { preview: original } = usePreview(fragment.rules);
  if (!overview) return null;
  const disabled = !!overview.problem || isApplying;
  const changes = findChanges(fragment.rules, rules);
  const sources = new Map(
    fragment.rules.map((rule, index) => [ruleKey(rule), fragment.sources?.rules[index]])
  );
  const update = (
    next: Rule[],
    edits = paths,
    nextCapabilities = capabilities,
    nextStatements = statements
  ) => {
    const diff = findChanges(fragment.rules, next);
    const changed =
      diff.added.length +
      diff.removed.length +
      edits.length +
      nextCapabilities.length +
      nextStatements.length;
    saveFragment(
      key,
      changed
        ? {
            target,
            revision: fragment.revision,
            rules: next,
            paths: edits,
            capabilities: nextCapabilities,
            statements: nextStatements,
            accept_high_impact: false,
          }
        : undefined
    );
  };
  const count = rules.length + changes.removed.length;
  const rows = fragment.statements ?? [];
  const hasStatementRows = fragment.paths.length + fragment.capabilities.length + rows.length > 0;
  const { title, empty } = section(target);
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold text-sm">{title}</h2>
        <Button className="gap-2" disabled={disabled} onClick={() => setEditing(-1)}>
          <LuPlus aria-hidden />
          Add Rule
        </Button>
      </div>
      {overview.problem && <Notice kind="warning">{overview.problem}</Notice>}
      {problem && <Notice kind="error">{problem}</Notice>}
      {(!hasStatementRows || count > 0) && (
        <ul className="row-list">
          {count === 0 && <li className="hint px-4 py-5">{empty}</li>}
          {rules.map((rule, i) => (
            <EditableRule
              key={ruleKey(rule)}
              rule={rule}
              review={preview?.rules[i]}
              isNew={changes.added.includes(rule)}
              isDisabled={disabled}
              source={sources.get(ruleKey(rule))}
              onEdit={() => setEditing(i)}
              onRemove={() => update(rules.filter((_, index) => index !== i))}
            />
          ))}
          {changes.removed.map((rule) => (
            <RuleRow
              key={ruleKey(rule)}
              rule={rule}
              review={original?.rules[fragment.rules.indexOf(rule)]}
              change="removed"
              source={sources.get(ruleKey(rule))}
            />
          ))}
        </ul>
      )}
      {fragment.paths.length > 0 && (
        <SharedPaths
          fragment={fragment}
          edits={paths}
          disabled={disabled}
          change={(next) => update(rules, next)}
        />
      )}
      <StatementAccessRows
        title="Capability Statements"
        revision={fragment.revision}
        rows={fragment.capabilities.map(({ name, access }) => ({
          title: capabilityLabel(name),
          access,
        }))}
        sources={fragment.sources?.capabilities}
        edits={capabilities}
        disabled={disabled}
        onChange={(next) => update(rules, paths, next)}
      />
      <StatementAccessRows
        title="Other AppArmor Statements"
        revision={fragment.revision}
        rows={rows}
        sources={fragment.sources?.statements}
        edits={statements}
        disabled={disabled}
        onChange={(next) => update(rules, paths, capabilities, next)}
      />
      {draft && (
        <div className="sticky bottom-0 flex shrink-0 items-center justify-end gap-2 rounded-lg border border-line bg-white p-2 shadow-md dark:bg-slate-800">
          <Button variant="white" disabled={isApplying} onClick={() => saveFragment(key)}>
            Discard
          </Button>
          <Button disabled={disabled || !preview || !original} onClick={() => setReviewing(true)}>
            Review Changes
          </Button>
        </div>
      )}
      {editing !== undefined && (
        <RuleDialog
          overview={overview}
          isSet
          isOpen={false}
          original={rules[editing] ?? null}
          others={rules.filter((_, index) => index !== editing)}
          onClose={() => setEditing(undefined)}
          onSave={(rule) => {
            update(
              editing === -1
                ? [...rules, rule]
                : rules.map((item, i) => (i === editing ? rule : item))
            );
            setEditing(undefined);
          }}
        />
      )}
      {draft && reviewing && (
        <Review
          edit={draft}
          original={fragment}
          before={original}
          after={preview}
          onClose={() => setReviewing(false)}
          onApplied={() => {
            saveFragment(key);
            setReviewing(false);
            onApplied?.();
          }}
        />
      )}
    </>
  );
}

function Review({
  edit,
  original,
  before,
  after,
  onClose,
  onApplied,
}: {
  edit: FragmentEdit;
  original: Fragment;
  before: Preview | null;
  after: Preview | null;
  onClose: () => void;
  onApplied: () => void;
}) {
  const { applyChange, isApplying } = useProfiles();
  const [plan, setPlan] = useState<FragmentPreview>();
  const [error, setError] = useState("");
  const [accepted, setAccepted] = useState(false);
  const { added, removed } = findChanges(original.rules, edit.rules);
  const addedReview = (rule: Rule) => after?.rules[edit.rules.indexOf(rule)];
  const high =
    added.filter((rule) => addedReview(rule)?.impact === "high").length +
    (plan?.confirmations ?? 0);
  useEffect(() => {
    let current = true;
    api.previewFragment(edit).then(
      (result) => {
        if (current) setPlan(result);
      },
      (reason) => {
        if (current) setError(failureText(reason));
      }
    );
    return () => {
      current = false;
    };
  }, [edit]);
  const apply = async () => {
    setError("");
    try {
      await applyChange({ fragment: { ...edit, accept_high_impact: accepted } });
      onApplied();
    } catch (reason) {
      setError(failureText(reason));
    }
  };
  return (
    <Dialog
      title="Review Changes"
      className="max-w-2xl"
      isLocked={isApplying}
      onClose={onClose}
      footer={
        <>
          {isApplying && <AuthorizationStatus />}
          <Button variant="white" disabled={isApplying} onClick={onClose}>
            Cancel
          </Button>
          <Button
            disabled={
              isApplying ||
              !plan ||
              !after ||
              (removed.length > 0 && !before) ||
              (high > 0 && !accepted)
            }
            onClick={apply}
          >
            Apply Changes
          </Button>
        </>
      }
    >
      {"shared" in edit.target && (
        <p className="font-medium text-sm">Shared rules · {edit.target.shared.name}</p>
      )}
      {!plan && !error && (
        <p role="status" className="hint">
          Checking profiles with AppArmor…
        </p>
      )}
      {plan && <AffectedProfiles users={plan.users} />}
      <ul className="row-list">
        {added.map((rule) => (
          <RuleRow key={ruleKey(rule)} rule={rule} review={addedReview(rule)} change="added" />
        ))}
        {removed.map((rule) => (
          <RuleRow
            key={ruleKey(rule)}
            rule={rule}
            review={before?.rules[original.rules.indexOf(rule)]}
            change="removed"
          />
        ))}
        {edit.capabilities.map(({ index, access }) => (
          <li key={`capability-${index}`} className="px-4 py-3 text-sm">
            <p>{capabilityLabel(original.capabilities[index].name)}</p>
            <p className="hint">
              {statementAccess(original.capabilities[index].access)} → {statementAccess(access)}
            </p>
          </li>
        ))}
        {edit.statements?.map(({ index, access }) => {
          const row = original.statements?.[index];
          if (!row) return null;
          return (
            <li key={`statement-${index}`} className="px-4 py-3 text-sm [overflow-wrap:anywhere]">
              <p>{visiblePath(row.title)}</p>
              <p className="hint">
                {statementAccess(row.access)} → {statementAccess(access)}
              </p>
            </li>
          );
        })}
        {edit.paths.map(({ index, access }) => (
          <li key={index} className="px-4 py-3 text-sm">
            <p className="[overflow-wrap:anywhere]">
              {original.paths[index].owner && "Owner only · "}
              {visiblePath(original.paths[index].path)}
            </p>
            <p className="hint">
              {permission(original, original.paths[index].access)} → {permission(original, access)}
            </p>
          </li>
        ))}
      </ul>
      {high > 0 && (
        <ImpactConfirmation
          count={high}
          isAccepted={accepted}
          isDisabled={isApplying}
          onChange={setAccepted}
        />
      )}
      {plan && <ReviewFragmentFiles files={plan.files} />}
      {error && <Notice kind="error">{error}</Notice>}
    </Dialog>
  );
}
