import {
  api,
  failureText,
  isCancelled,
  type Profile,
  type Request,
  type Rule,
  type StoredSet,
} from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { AuthorizationStatus } from "@web/components/Limits/AuthorizationStatus";
import { CheckNotice, type CheckState, editOutcome } from "@web/components/Rules/CheckNotice";
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { RuleRow } from "@web/components/Rules/RuleRow";
import {
  findChanges,
  impactReviewKey,
  missingRules,
  ruleSetFor,
  selectedSetRevisions,
} from "@web/rules/changes";
import type { Draft } from "@web/state/drafts";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useImpactAcceptance } from "@web/state/useImpactAcceptance";
import { usePreview } from "@web/state/usePreview";
import { type FC, useCallback, useEffect, useMemo, useState } from "react";

type ReviewDialogProps = {
  profile: Profile;
  /** What a person calls the app. */
  title: string;
  programPath: string;
  draft: Draft;
  sets: StoredSet[];
  onApplied: () => void;
  onClose: () => void;
};

export const ReviewDialog: FC<ReviewDialogProps> = ({
  profile,
  title,
  programPath,
  draft,
  sets,
  onApplied,
  onClose,
}) => {
  const { isPractice, applyDraft, isApplying } = useProfiles();
  const revisions = JSON.stringify(selectedSetRevisions(draft.rules, sets));
  const request = useMemo(
    (): Request => ({
      filename: profile.filename,
      revision: draft.revision,
      rules: draft.rules,
      set_revisions: JSON.parse(revisions),
      accept_high_impact: false,
    }),
    [profile.filename, draft, revisions]
  );
  const { added, removed } = findChanges(profile.rules, draft.rules);
  const { preview, problem } = usePreview(draft.rules, revisions);
  const { preview: before } = usePreview(
    profile.rules,
    JSON.stringify(selectedSetRevisions(profile.rules, sets))
  );
  const { check, runCheck } = useRuleCheck(request, isPractice);
  const [failure, setFailure] = useState<{ isCancelled: boolean; text: string } | null>(null);

  const addedReview = (rule: Rule) => preview?.rules[draft.rules.indexOf(rule)];
  const highImpact = added.filter((rule) => addedReview(rule)?.impact === "high");
  const { isAccepted, setAccepted } = useImpactAcceptance(
    preview && impactReviewKey(highImpact, sets)
  );
  const isReady =
    preview !== null && check.state === "passed" && (highImpact.length === 0 || isAccepted);

  const apply = async () => {
    setFailure(null);
    try {
      await applyDraft(profile, { ...request, accept_high_impact: isAccepted });
      onApplied();
    } catch (error) {
      setFailure({ isCancelled: isCancelled(error), text: failureText(error) });
    }
  };

  return (
    <Dialog
      title="Review Changes"
      details={
        <>
          <span className="mb-1 block font-medium">{programPath}</span>
          Other rules the application came with still apply.
        </>
      }
      isLocked={isApplying}
      onClose={onClose}
      className="max-w-3xl"
      footer={
        <>
          {isApplying && <AuthorizationStatus />}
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
          : `Changes limits for ${title} for every user.`}
      </p>
      <ul className="row-list shrink-0" aria-label="Changes">
        {added.map((rule) => (
          <RuleRow
            key={JSON.stringify(rule)}
            rule={rule}
            review={addedReview(rule)}
            change="added"
            set={ruleSetFor(rule, sets)}
          />
        ))}
        {removed.map((rule) => (
          <RuleRow
            key={JSON.stringify(rule)}
            rule={rule}
            review={before?.rules[profile.rules.indexOf(rule)]}
            change="removed"
            set={ruleSetFor(rule, sets)}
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
      <PolicyPreview
        policy={preview?.policy}
        hasUnchanged={missingRules(draft.rules, added).length > 0}
      />
      {problem && <Notice kind="error">{problem}</Notice>}
      {!isPractice && !failure && (
        <CheckNotice check={check} outcome={editOutcome(profile.status)} onRetry={runCheck} />
      )}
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

const PolicyPreview: FC<{ policy?: string; hasUnchanged: boolean }> = ({
  policy,
  hasUnchanged,
}) => (
  <details>
    <summary className="cursor-pointer font-medium text-sm">Generated AppArmor Rules</summary>
    <div className="mt-2 flex flex-col">
      <PolicyText
        label="Generated AppArmor Rules"
        text={policy || "# This application will have no Palladium rules."}
      />
      {hasUnchanged && <p className="hint mt-2">Includes the rules that stay as they are.</p>}
    </div>
  </details>
);

function useRuleCheck(request: Request, isPractice: boolean) {
  const [validation, setValidation] = useState<{ request: Request; check: CheckState } | null>(
    null
  );
  const check: CheckState =
    validation?.request === request ? validation.check : { state: "running" };

  const runCheck = useCallback(async () => {
    setValidation({ request, check: { state: "running" } });
    const finish = (check: CheckState) =>
      setValidation((current) => (current?.request === request ? { request, check } : current));
    try {
      if (!isPractice) await api.check(request);
      finish({ state: "passed" });
    } catch (error) {
      finish({ state: "failed", reason: failureText(error) });
    }
  }, [isPractice, request]);

  useEffect(() => {
    runCheck();
  }, [runCheck]);

  return { check, runCheck };
}
