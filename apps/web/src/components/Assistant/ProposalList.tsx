import { ProposalCard } from "@web/components/Assistant/ProposalCard";
import { useAssistant } from "@web/state/AssistantProvider";
import type { FC } from "react";

/** What an AI asks for. Nothing of it happens until a person applies it here. */
export const ProposalList: FC = () => {
  const { proposals } = useAssistant();
  if (proposals.length === 0) return null;
  return (
    <section aria-labelledby="proposals" className="flex flex-col gap-3">
      <div>
        <h2 id="proposals" className="font-semibold">
          Waiting for Your Review
        </h2>
        <p className="hint">Nothing here has happened yet. Read it, then apply or dismiss it.</p>
      </div>
      <ul className="flex flex-col gap-3">
        {proposals.map((proposal) => (
          <ProposalCard key={proposal.id} proposal={proposal} />
        ))}
      </ul>
    </section>
  );
};
