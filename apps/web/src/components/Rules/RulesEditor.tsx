import type { Overview, Profile, Rule } from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import { InfoTip } from "@web/components/Learn/InfoTip";
import { EditableRule } from "@web/components/Rules/EditableRule";
import { EditorNotices } from "@web/components/Rules/EditorNotices";
import { EmptyRules } from "@web/components/Rules/EmptyRules";
import { ReviewDialog } from "@web/components/Rules/ReviewDialog";
import { RuleDialog } from "@web/components/Rules/RuleDialog";
import { RuleRow } from "@web/components/Rules/RuleRow";
import { countChanges, findChanges } from "@web/rules/changes";
import { profilePath, profileTitle } from "@web/rules/names";
import { isStale } from "@web/state/drafts";
import { useProfiles } from "@web/state/ProfilesProvider";
import { usePreview } from "@web/state/usePreview";
import { type FC, type ReactNode, useRef, useState } from "react";
import { LuPlus, LuUndo2 } from "react-icons/lu";

type RulesEditorProps = {
  overview: Overview;
  profile: Profile;
  /** Why the rules cannot be changed. */
  problem: string | null;
  /** Whether a fix was just picked, so the review comes next. */
  isReviewing: boolean;
  /** Notices about the app. */
  children: ReactNode;
};

type Open = { dialog: "rule"; index: number | null } | { dialog: "review" | "discard" };

export const RulesEditor: FC<RulesEditorProps> = ({
  overview,
  profile,
  problem,
  isReviewing,
  children,
}) => {
  const { drafts, saveDraft, discardDraft, isPractice } = useProfiles();
  const [open, setOpen] = useState<Open | null>(isReviewing ? { dialog: "review" } : null);
  /** The rules before the last change here, once it is applied. */
  const [before, setBefore] = useState<Rule[] | null>(null);
  const addButton = useRef<HTMLButtonElement>(null);

  const draft = drafts[profile.filename];
  const rules = draft?.rules ?? profile.rules;
  const changes = findChanges(profile.rules, rules);
  const count = countChanges(changes);
  const { preview, problem: refusal } = usePreview(rules);
  const { preview: saved } = usePreview(profile.rules);
  const hasMoved = isStale(profile, draft);
  const isEditable = !problem && !hasMoved;

  const save = (next: Rule[]) => {
    setBefore(null);
    saveDraft(profile, next);
  };

  const remove = (index: number) => {
    save(rules.filter((_, position) => position !== index));
    // The button that had the focus is gone.
    addButton.current?.focus();
  };

  return (
    <>
      <div className="page-body">
        {children}
        <EditorNotices
          problem={problem}
          hasMoved={hasMoved}
          onUndo={
            before &&
            (() => {
              save(before);
              setOpen({ dialog: "review" });
            })
          }
          isPractice={isPractice}
        />
        <div className="flex flex-wrap items-center justify-end gap-3">
          <div className="flex items-center gap-2">
            <InfoTip label="About Rules for This Application">
              {profile.app
                ? "This application can do everything except what you block here. Blocks also cover the programs it starts, for every user of this machine."
                : "These rules apply alongside built-in rules, for every user. A block wins over an allow."}
            </InfoTip>
            <Button
              ref={addButton}
              className="gap-1.5"
              disabled={!isEditable}
              onClick={() => setOpen({ dialog: "rule", index: null })}
            >
              <LuPlus aria-hidden /> Add Rule
            </Button>
          </div>
        </div>
        {refusal && <Notice kind="error">{refusal}</Notice>}
        <ul className="row-list" aria-label="Your Rules">
          {rules.map((rule, index) => (
            <EditableRule
              key={JSON.stringify(rule)}
              rule={rule}
              review={preview?.rules[index]}
              isNew={changes.added.includes(rule)}
              isDisabled={!isEditable}
              onEdit={() => setOpen({ dialog: "rule", index })}
              onRemove={() => remove(index)}
            />
          ))}
          {changes.removed.map((rule) => {
            const review = saved?.rules[profile.rules.indexOf(rule)];
            return (
              <RuleRow key={JSON.stringify(rule)} rule={rule} review={review} change="removed">
                <button
                  type="button"
                  className="icon-button"
                  aria-label={`Restore ${review?.title ?? "Rule"}`}
                  title="Restore"
                  disabled={!isEditable}
                  onClick={() => save([...rules, rule])}
                >
                  <LuUndo2 aria-hidden />
                </button>
              </RuleRow>
            );
          })}
          {rules.length + changes.removed.length === 0 && (
            <EmptyRules isReadOnly={problem !== null} isOpen={profile.app !== null} />
          )}
        </ul>
      </div>
      {count > 0 && (
        <footer className="flex flex-wrap items-center justify-end gap-2 border-line border-t bg-white px-6 py-3 dark:bg-slate-900">
          <p role="status" className="mr-auto text-sm">
            {count === 1 ? "1 pending change" : `${count} pending changes`}
          </p>
          <Button variant="white" onClick={() => setOpen({ dialog: "discard" })}>
            Discard
          </Button>
          <Button disabled={!isEditable} onClick={() => setOpen({ dialog: "review" })}>
            Review Changes
          </Button>
        </footer>
      )}
      {open?.dialog === "rule" && (
        <RuleDialog
          overview={overview}
          original={open.index === null ? null : (rules[open.index] ?? null)}
          others={rules.filter((_, index) => index !== open.index)}
          isOpen={profile.app !== null}
          onClose={() => setOpen(null)}
          onSave={(rule) => {
            save(
              open.index === null
                ? [...rules, rule]
                : rules.map((item, index) => (index === open.index ? rule : item))
            );
            setOpen(null);
          }}
        />
      )}
      {open?.dialog === "review" && draft && (
        <ReviewDialog
          profile={profile}
          title={profileTitle(overview, profile)}
          programPath={profilePath(overview, profile)}
          draft={draft}
          sets={overview.sets}
          onClose={() => setOpen(null)}
          onApplied={() => {
            setOpen(null);
            setBefore(profile.rules);
          }}
        />
      )}
      {open?.dialog === "discard" && (
        <ConfirmDialog
          title="Discard Pending Changes?"
          description="This brings back the rules saved for this application."
          action="Discard Changes"
          onClose={() => setOpen(null)}
          onConfirm={() => {
            discardDraft(profile.filename);
            setOpen(null);
          }}
        />
      )}
    </>
  );
};
