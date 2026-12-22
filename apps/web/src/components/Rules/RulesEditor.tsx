import type { Overview, Profile, Rule } from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import { EditorNotices } from "@web/components/Rules/EditorNotices";
import { ReviewDialog } from "@web/components/Rules/ReviewDialog";
import { RuleDialog } from "@web/components/Rules/RuleDialog";
import { RuleRow } from "@web/components/Rules/RuleRow";
import { countChanges, findChanges } from "@web/rules/changes";
import { isStale } from "@web/state/drafts";
import { useProfiles } from "@web/state/ProfilesProvider";
import { usePreview } from "@web/state/usePreview";
import { type FC, useRef, useState } from "react";
import { LuPencil, LuPlus, LuTrash2, LuUndo2 } from "react-icons/lu";

type RulesEditorProps = {
  overview: Overview;
  profile: Profile;
  /** Why the rules cannot be changed. */
  problem: string | null;
};

type Open = { dialog: "rule"; index: number | null } | { dialog: "review" | "discard" };

export const RulesEditor: FC<RulesEditorProps> = ({ overview, profile, problem }) => {
  const { drafts, saveDraft, discardDraft, isPractice } = useProfiles();
  const [open, setOpen] = useState<Open | null>(null);
  const [isApplied, setApplied] = useState(false);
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
    setApplied(false);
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
        <EditorNotices
          problem={problem}
          hasMoved={hasMoved}
          isApplied={isApplied}
          isPractice={isPractice}
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="hint max-w-xl">
            Rules you add on top of this profile. They apply to every user, and a block from another
            rule still wins over an allow.
          </p>
          <Button
            ref={addButton}
            className="gap-1.5"
            disabled={!isEditable}
            onClick={() => setOpen({ dialog: "rule", index: null })}
          >
            <LuPlus aria-hidden /> Add Rule
          </Button>
        </div>
        {refusal && <Notice kind="error">{refusal}</Notice>}
        <ul className="row-list" aria-label="Your Rules">
          {rules.map((rule, index) => {
            const review = preview?.rules[index];
            const name = review?.title ?? "Rule";
            return (
              <RuleRow
                key={JSON.stringify(rule)}
                rule={rule}
                review={review}
                change={changes.added.includes(rule) ? "added" : undefined}
              >
                <button
                  type="button"
                  className="icon-button"
                  aria-label={`Edit ${name}`}
                  title="Edit"
                  disabled={!isEditable}
                  onClick={() => setOpen({ dialog: "rule", index })}
                >
                  <LuPencil aria-hidden />
                </button>
                <button
                  type="button"
                  className="icon-button"
                  aria-label={`Remove ${name}`}
                  title="Remove"
                  disabled={!isEditable}
                  onClick={() => remove(index)}
                >
                  <LuTrash2 aria-hidden />
                </button>
              </RuleRow>
            );
          })}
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
            <li className="px-4 py-10 text-center">
              <p className="font-medium text-sm">No Rules Yet</p>
              <p className="hint mt-1">
                {problem
                  ? "Practice Mode shows how rules work without changing this machine."
                  : "Add a rule to allow or block a file, a program, the network and more."}
              </p>
            </li>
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
          draft={draft}
          onClose={() => setOpen(null)}
          onApplied={() => {
            setOpen(null);
            setApplied(true);
          }}
        />
      )}
      {open?.dialog === "discard" && (
        <ConfirmDialog
          title="Discard Pending Changes?"
          description="This brings back the rules saved for this profile."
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
