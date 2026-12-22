import Button from "@web/components/Button/Button";
import { Notice } from "@web/components/Layout/Notice";
import { type Entry, useAssistant } from "@web/state/AssistantProvider";
import { type FC, useEffect, useRef } from "react";
import { LuLoaderCircle } from "react-icons/lu";

const IDEAS = [
  "Which of my apps can still read my SSH keys?",
  "Block the internet for one of my apps.",
  "What does the user namespaces permission do?",
];

type ConversationProps = { onPick: (question: string) => void };

export const Conversation: FC<ConversationProps> = ({ onPick }) => {
  const { entries, isBusy, steps } = useAssistant();
  const end = useRef<HTMLDivElement>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: each new line scrolls into view
  useEffect(() => {
    end.current?.scrollIntoView({ block: "nearest" });
  }, [entries, steps]);

  if (entries.length === 0) {
    return (
      <section aria-label="Ideas" className="flex flex-col items-start gap-2">
        <p className="text-sm">
          Ask about your apps in your own words. The assistant can look at your rules and propose
          changes. You decide about each one.
        </p>
        {IDEAS.map((idea) => (
          <Button key={idea} variant="white" onClick={() => onPick(idea)}>
            {idea}
          </Button>
        ))}
      </section>
    );
  }

  return (
    <section aria-label="Conversation" aria-live="polite" className="flex flex-col gap-3">
      {entries.map((entry, index) => (
        // Entries are only ever added at the end.
        // biome-ignore lint/suspicious/noArrayIndexKey: the position never changes
        <Line key={index} entry={entry} />
      ))}
      {isBusy && (
        <p className="hint flex items-center gap-2">
          <LuLoaderCircle aria-hidden className="size-4 animate-spin" />
          {steps.at(-1) ?? "Thinking"}
        </p>
      )}
      <div ref={end} />
    </section>
  );
};

const Line: FC<{ entry: Entry }> = ({ entry }) => {
  if (entry.from === "failure") return <Notice kind="error">{entry.text}</Notice>;
  const isPerson = entry.from === "person";
  return (
    <p
      className={`max-w-[85%] whitespace-pre-wrap rounded-xl px-4 py-2.5 text-sm [overflow-wrap:anywhere] ${
        isPerson
          ? "self-end bg-blue-600 text-white"
          : "self-start border border-line bg-white dark:bg-slate-800"
      }`}
    >
      <span className="sr-only">{isPerson ? "You: " : "Assistant: "}</span>
      {entry.text}
    </p>
  );
};
