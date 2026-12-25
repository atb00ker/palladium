import { Conversation } from "@web/components/Assistant/Conversation";
import { McpHelp } from "@web/components/Assistant/McpHelp";
import { ProposalList } from "@web/components/Assistant/ProposalList";
import { findProvider } from "@web/components/Assistant/providers";
import { SetupForm } from "@web/components/Assistant/SetupForm";
import Button from "@web/components/Button/Button";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { useAssistant } from "@web/state/AssistantProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, type SyntheticEvent, useState } from "react";
import { LuSendHorizontal, LuSettings2, LuSquare } from "react-icons/lu";
import { useLocation } from "react-router-dom";

const AssistantPage: FC = () => {
  const { isPractice } = useProfiles();
  const { status, entries, isBusy, startOver } = useAssistant();
  const [isSettingUp, setSettingUp] = useState(false);
  const location = useLocation();
  // Another page can suggest a question. The person sends it.
  const [question, setQuestion] = useState<string>(location.state?.question ?? "");
  const settings = status?.settings;

  if (isPractice) {
    return (
      <div className="page-body">
        <PageTitle page="Assistant" />
        <h1 className="font-semibold text-xl">Assistant</h1>
        <Notice kind="info">
          The assistant works with the applications on this machine. Leave Practice Mode to use it.
        </Notice>
      </div>
    );
  }

  const isChatting = Boolean(settings) && !isSettingUp;
  return (
    <>
      <div className="page-body">
        <PageTitle page="Assistant" />
        <header className="flex flex-wrap items-center gap-2">
          <div className="mr-auto">
            <h1 className="font-semibold text-xl">Assistant</h1>
            <p className="hint">
              {settings
                ? `${findProvider(settings.provider)?.label} · ${settings.model}`
                : "Connect your own AI provider and change your rules by asking."}
            </p>
          </div>
          {isChatting && (
            <>
              <Button
                variant="white"
                disabled={isBusy || entries.length === 0}
                onClick={() => startOver()}
              >
                New Conversation
              </Button>
              <Button
                variant="white"
                className="gap-1.5"
                disabled={isBusy}
                onClick={() => setSettingUp(true)}
              >
                <LuSettings2 aria-hidden /> Settings
              </Button>
            </>
          )}
        </header>
        {isChatting && status?.has_key && !status.is_key_saved && (
          <Notice kind="warning">
            Your desktop has no password store, so the key is forgotten when you close Palladium.
          </Notice>
        )}
        {isChatting && <Conversation onPick={setQuestion} />}
        <ProposalList />
        {status && !isChatting && <SetupForm onDone={() => setSettingUp(false)} />}
        {!isChatting && <McpHelp />}
      </div>
      {isChatting && <QuestionForm question={question} onChange={setQuestion} />}
    </>
  );
};

type QuestionFormProps = { question: string; onChange: (question: string) => void };

const QuestionForm: FC<QuestionFormProps> = ({ question, onChange }) => {
  const { isBusy, ask, stop } = useAssistant();

  const send = () => {
    const text = question.trim();
    if (!text || isBusy) return;
    onChange("");
    ask(text);
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    send();
  };

  return (
    <form
      onSubmit={submit}
      className="flex items-end gap-2 border-line border-t bg-white px-6 py-3 dark:bg-slate-900"
    >
      <textarea
        aria-label="Your Question"
        placeholder="What should this machine allow?"
        className="field field-sizing-content max-h-40 min-h-9 resize-none"
        rows={1}
        maxLength={4000}
        value={question}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
            event.preventDefault();
            send();
          }
        }}
      />
      {isBusy ? (
        <Button variant="white" className="h-9 gap-1.5" onClick={stop}>
          <LuSquare aria-hidden /> Stop
        </Button>
      ) : (
        <Button type="submit" className="h-9 gap-1.5" disabled={question.trim() === ""}>
          <LuSendHorizontal aria-hidden /> Send
        </Button>
      )}
    </form>
  );
};

export default AssistantPage;
