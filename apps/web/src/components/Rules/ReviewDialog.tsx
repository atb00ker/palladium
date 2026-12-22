import { api, failureText, isCancelled, type Profile, type Rule } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { CheckNotice, type CheckState } from "@web/components/Rules/CheckNotice";
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { RuleRow } from "@web/components/Rules/RuleRow";
import { findChanges, missingRules } from "@web/rules/changes";
import type { Draft } from "@web/state/drafts";
import { useProfiles } from "@web/state/ProfilesProvider";
import { usePreview } from "@web/state/usePreview";
import { type FC, useCallback, useEffect, useState } from "react";

type ReviewDialogProps = {
  profile: Profile;
  /** What a person calls the app. */
  title: string;
  draft: Draft;
  onApplied: () => void;
  onClose: () => void;
};

export const ReviewDialog: FC<ReviewDialogProps> = ({
  profile,
  title,
  draft,
  onApplied,
  onClose,
}) => {
  const { isPractice, applyDraft, isApplying } = useProfiles();
  const { added, removed } = findChanges(profile.rules, draft.rules);
  const { preview, problem } = usePreview(draft.rules);
  const { preview: before } = usePreview(profile.rules);
  const [check, setCheck] = useState<CheckState>({ state: "running" });
  const [isAccepted, setAccepted] = useState(false);
  const [failure, setFailure] = useState<{ isCancelled: boolean; text: string } | null>(null);

  const runCheck = useCallback(async () => {
    setCheck({ state: "running" });
    try {
      if (!isPractice) {
        await api.check({
          filename: profile.filename,
          revision: draft.revision,
          rules: draft.rules,
          accept_high_impact: false,
        });
      }
      setCheck({ state: "passed" });
    } catch (error) {
      setCheck({ state: "failed", reason: failureText(error) });
    }
  }, [isPractice, profile.filename, draft]);

  useEffect(() => {
    runCheck();
  }, [runCheck]);

  const addedReview = (rule: Rule) => preview?.rules[draft.rules.indexOf(rule)];
  const highImpact = added.filter((rule) => addedReview(rule)?.impact === "high");
  const isReady =
    preview !== null && check.state === "passed" && (highImpact.length === 0 || isAccepted);

  const apply = async () => {
    setFailure(null);
    try {
      await applyDraft(profile, isAccepted);
      onApplied();
    } catch (error) {
      setFailure({ isCancelled: isCancelled(error), text: failureText(error) });
    }
  };

  return (
    <Dialog
      title="Review Changes"
      isLocked={isApplying}
      onClose={onClose}
      className="max-w-3xl"
      footer={
        <>
          {isApplying && (
            <p role="status" className="hint mr-auto">
              Waiting for administrator authorization.
            </p>
          )}
          <Button variant="white" onClick={onClose} disabled={isApplying}>
            Keep Editing
          </Button>
          <Button onClick={apply} disabled={!isReady || isApplying}>
            {isPractice ? "Apply Practice Changes" : "Apply Changes"}
          </Button>
        </>
      }
    >
      <p className="text-sm">
        {isPractice
          ? `Updates the example ${title} until you close Palladium.`
          : `Changes what ${title} can do, for every user of this machine. Other rules it came with still apply.`}
      </p>
      <ul className="row-list shrink-0" aria-label="Changes">
        {added.map((rule) => (
          <RuleRow
            key={JSON.stringify(rule)}
            rule={rule}
            review={addedReview(rule)}
            change="added"
          />
        ))}
        {removed.map((rule) => (
          <RuleRow
            key={JSON.stringify(rule)}
            rule={rule}
            review={before?.rules[profile.rules.indexOf(rule)]}
            change="removed"
          />
        ))}
      </ul>
      {removed.length > 0 && (
        <p className="hint">
          Removing a rule brings back what the other rules decide. Removing a block can restore
          access.
        </p>
      )}
      {highImpact.length > 0 && (
        <ImpactConfirmation
          count={highImpact.length}
          isAccepted={isAccepted}
          isDisabled={isApplying}
          onChange={setAccepted}
        />
      )}
      <details>
        <summary className="cursor-pointer font-medium text-sm">Generated AppArmor Rules</summary>
        <div className="mt-2 flex flex-col">
          <PolicyText
            label="Generated AppArmor Rules"
            text={preview?.policy || "# This app will have no Palladium rules."}
          />
          {missingRules(draft.rules, added).length > 0 && (
            <p className="hint mt-2">Includes the rules that stay as they are.</p>
          )}
        </div>
      </details>
      {problem && <Notice kind="error">{problem}</Notice>}
      {!isPractice && !failure && <CheckNotice check={check} onRetry={runCheck} />}
      {failure && (
        <Notice
          kind={failure.isCancelled ? "info" : "error"}
          title={failure.isCancelled ? undefined : "The Change Needs Attention"}
        >
          <p>{failure.text}</p>
        </Notice>
      )}
    </Dialog>
  );
};
