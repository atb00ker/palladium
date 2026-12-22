import {
  type AssistantSettings,
  type AssistantStatus,
  api,
  failureText,
  isCancelled,
  type Proposal,
} from "@web/api";
import { log } from "@web/logging";
import { confirmChange } from "@web/rules/proposals";
import { useProfiles } from "@web/state/ProfilesProvider";
import {
  createContext,
  type FC,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

export type Entry = { from: "person" | "assistant" | "failure"; text: string };

type AssistantContextValue = {
  /** `null` until the first answer. */
  status: AssistantStatus | null;
  entries: Entry[];
  isBusy: boolean;
  /** What the assistant looked at for the current question. */
  steps: string[];
  ask: (question: string) => Promise<void>;
  stop: () => void;
  startOver: () => Promise<void>;
  configure: (settings: AssistantSettings, key: string | null) => Promise<void>;
  forget: () => Promise<void>;
  /** Changes that an AI asks for. Empty in Practice Mode. */
  proposals: Proposal[];
  applyProposal: (proposal: Proposal, acceptHighImpact: boolean) => Promise<void>;
  dismissProposal: (proposal: Proposal) => Promise<void>;
};

const AssistantContext = createContext<AssistantContextValue | null>(null);
const NONE: Proposal[] = [];

/** Holds the conversation and the proposals, so both survive a change of page. */
export const AssistantProvider: FC<{ children: ReactNode }> = ({ children }) => {
  const { isPractice, overview, applyChange } = useProfiles();
  const [status, setStatus] = useState<AssistantStatus | null>(null);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [steps, setSteps] = useState<string[]>([]);
  const [isBusy, setBusy] = useState(false);
  const [waiting, setWaiting] = useState<Proposal[]>(NONE);

  const refresh = useCallback(async () => {
    try {
      setWaiting(await api.proposals());
    } catch (error) {
      log("warn", "web.proposals.load.failed", { error: failureText(error) });
    }
  }, []);

  useEffect(() => {
    api.assistantStatus().then(setStatus, (error) => {
      log("warn", "web.assistant.status.failed", { error: failureText(error) });
    });
  }, []);

  // Another program may have left a proposal, and each change can make others out of date.
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new overview means a change
  useEffect(() => {
    refresh();
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [refresh, overview]);

  const value = useMemo<AssistantContextValue>(() => {
    const say = (entry: Entry) => setEntries((current) => [...current, entry]);
    const reset = (next: AssistantStatus) => {
      setStatus(next);
      setEntries([]);
    };
    const dismissProposal = async (proposal: Proposal) => {
      await api.dismissProposal(proposal.id);
      await refresh();
    };
    return {
      status,
      entries,
      isBusy,
      steps,
      ask: async (question) => {
        say({ from: "person", text: question });
        setSteps([]);
        setBusy(true);
        try {
          const answer = await api.askAssistant(question, (step) =>
            setSteps((current) => (current.at(-1) === step ? current : [...current, step]))
          );
          say({ from: "assistant", text: answer });
        } catch (error) {
          say({ from: isCancelled(error) ? "assistant" : "failure", text: failureText(error) });
        } finally {
          setBusy(false);
          await refresh();
        }
      },
      stop: () => {
        api.stopAssistant();
      },
      startOver: async () => {
        await api.resetAssistant();
        setEntries([]);
      },
      configure: async (settings, key) => reset(await api.configureAssistant(settings, key)),
      forget: async () => reset(await api.forgetAssistant()),
      proposals: isPractice ? NONE : waiting,
      applyProposal: async (proposal, acceptHighImpact) => {
        await applyChange(confirmChange(proposal.change, acceptHighImpact));
        await dismissProposal(proposal);
      },
      dismissProposal,
    };
  }, [status, entries, isBusy, steps, waiting, isPractice, applyChange, refresh]);

  return <AssistantContext.Provider value={value}>{children}</AssistantContext.Provider>;
};

export function useAssistant(): AssistantContextValue {
  const value = useContext(AssistantContext);
  if (!value) {
    throw new Error("useAssistant needs an AssistantProvider");
  }
  return value;
}
