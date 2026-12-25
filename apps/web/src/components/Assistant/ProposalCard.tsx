import { failureText, isCancelled, type Proposal } from "@web/api";
import Button from "@web/components/Button/Button";
import { Notice } from "@web/components/Layout/Notice";
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { RuleRow } from "@web/components/Rules/RuleRow";
import { impactReviewKey, ruleKey, ruleSetFor } from "@web/rules/changes";
import { useAssistant } from "@web/state/AssistantProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useImpactAcceptance } from "@web/state/useImpactAcceptance";
import { type FC, useState } from "react";

export const ProposalCard: FC<{ proposal: Proposal }> = ({ proposal }) => {
  const { applyProposal, dismissProposal } = useAssistant();
  const { isApplying, overview } = useProfiles();
  const sets = overview?.sets ?? [];
  const [isWaiting, setWaiting] = useState(false);
  const [failure, setFailure] = useState<{ isCancelled: boolean; text: string } | null>(null);
  const impactful = proposal.added.filter(({ review }) => review.impact === "high");
  const highImpact = impactful.length;
  const { isAccepted, setAccepted } = useImpactAcceptance(
    impactReviewKey(
      impactful.map(({ rule }) => rule),
      sets
    )
  );
  const isReady = !proposal.problem && !isApplying && (highImpact === 0 || isAccepted);

  const attempt = async (work: () => Promise<void>) => {
    setFailure(null);
    setWaiting(true);
    try {
      await work();
    } catch (error) {
      setFailure({ isCancelled: isCancelled(error), text: failureText(error) });
    } finally {
      setWaiting(false);
    }
  };

  return (
    <li className="card flex flex-col gap-3">
      <div>
        <h3 className="font-semibold [overflow-wrap:anywhere]">{proposal.title}</h3>
        <p className="mt-1 text-sm [overflow-wrap:anywhere]">{proposal.reason}</p>
        <p className="hint mt-1">Proposed by {proposal.source}</p>
      </div>
      {proposal.added.length + proposal.removed.length > 0 && (
        <ul className="row-list" aria-label="Changes">
          {proposal.added.map(({ rule, review }) => (
            <RuleRow
              key={ruleKey(rule)}
              rule={rule}
              review={review}
              change="added"
              set={ruleSetFor(rule, sets)}
            />
          ))}
          {proposal.removed.map(({ rule, review }) => (
            <RuleRow
              key={ruleKey(rule)}
              rule={rule}
              review={review}
              change="removed"
              set={ruleSetFor(rule, sets)}
            />
          ))}
        </ul>
      )}
      {proposal.removed.length > 0 && <p className="hint">Removing a block can restore access.</p>}
      {proposal.reaches.length > 0 && (
        <p className="text-sm [overflow-wrap:anywhere]">
          {`Also changes ${proposal.reaches.join(", ")}.`}
        </p>
      )}
      {highImpact > 0 && !proposal.problem && (
        <ImpactConfirmation
          count={highImpact}
          isAccepted={isAccepted}
          isDisabled={isApplying}
          onChange={setAccepted}
        />
      )}
      {proposal.problem && <Notice kind="warning">{proposal.problem}</Notice>}
      {failure && (
        <Notice kind={failure.isCancelled ? "info" : "error"}>
          <p>{failure.text}</p>
        </Notice>
      )}
      <div className="flex items-center justify-end gap-2">
        {isWaiting && isApplying && (
          <p role="status" className="hint mr-auto">
            Waiting for administrator authorization.
          </p>
        )}
        <Button
          variant="white"
          disabled={isApplying}
          onClick={() => attempt(() => dismissProposal(proposal))}
        >
          Dismiss
        </Button>
        <Button
          disabled={!isReady}
          onClick={() => attempt(() => applyProposal(proposal, isAccepted))}
        >
          Apply
        </Button>
      </div>
    </li>
  );
};
