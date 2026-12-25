import type { Blocked, Fix } from "@web/api";
import { FixDialog } from "@web/components/Blocked/FixDialog";
import Button from "@web/components/Button/Button";
import { InfoButton } from "@web/components/Learn/InfoButton";
import path, { appPath, setPath } from "@web/routes/path";
import { timeAgo, withFix } from "@web/rules/blocked";
import { findChoice } from "@web/rules/choices";
import { visiblePath } from "@web/rules/names";
import { useAssistant } from "@web/state/AssistantProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useState } from "react";
import { LuFileQuestion, LuSparkles } from "react-icons/lu";
import { Link, useNavigate } from "react-router-dom";

type BlockedRowProps = {
  item: Blocked;
  /** What a person calls the app. */
  app: string;
};

/** One thing an app tried, why it was stopped and what a person can do about it. */
export const BlockedRow: FC<BlockedRowProps> = ({ item, app }) => {
  const { overview, drafts, saveDraft, isPractice } = useProfiles();
  const { status } = useAssistant();
  const [isChoosing, setChoosing] = useState(false);
  const navigate = useNavigate();
  const choice = findChoice(item.kind);
  const Icon = choice?.icon ?? LuFileQuestion;
  const profile = overview?.profiles.find(({ filename }) => filename === item.filename);
  const individual =
    profile?.declarations?.filter((entry) => entry.label === item.profile).length === 1;
  const [first, ...others] = item.fixes;

  /** Puts the fix with the pending changes of the app and opens their review. */
  const pick = (fix: Fix) => {
    if (!profile) return;
    saveDraft(profile, withFix(drafts[profile.filename]?.rules ?? profile.rules, fix));
    navigate(appPath(profile.filename), { state: { isReviewing: true } });
  };

  const ask = () => {
    const verb = item.was_allowed ? "would block" : "blocked";
    const question = `${app} tried to ${item.title}, and its rules ${verb} it. Why might it need this, and is it safe to allow?`;
    navigate(path.assistant, { state: { question } });
  };

  return (
    <li className="flex items-start gap-3 px-4 py-3">
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-slate-500 dark:text-slate-400" />
      <div className="min-w-0 flex-1">
        <p className="font-medium text-sm [overflow-wrap:anywhere]">
          Tried to {visiblePath(item.title)}
        </p>
        <p className="hint mt-1">
          {[
            item.was_allowed ? "Would have been blocked" : "Blocked",
            item.count > 1 && `${item.count} times`,
            timeAgo(item.last, Date.now()),
          ]
            .filter(Boolean)
            .join(" · ")}
        </p>
        <p className="hint">
          {individual && item.filename ? (
            <Link
              className="font-medium text-blue-700 hover:underline dark:text-blue-300 [overflow-wrap:anywhere]"
              to={appPath(item.filename, item.profile)}
            >
              Your Rules · {visiblePath(item.profile)}
            </Link>
          ) : (
            <CauseText cause={item.cause} />
          )}
        </p>
        {item.note && <p className="hint mt-1 max-w-2xl">{item.note}</p>}
      </div>
      <div className="flex shrink-0 flex-wrap items-center justify-end gap-1">
        {choice && <InfoButton topic={choice.label} />}
        {!isPractice && status?.settings && (
          <button
            type="button"
            className="icon-button"
            aria-label="Ask the Assistant"
            title="Ask the Assistant"
            onClick={ask}
          >
            <LuSparkles aria-hidden />
          </button>
        )}
        {first && !overview?.problem && (
          <Button
            variant="white"
            onClick={() => (others.length > 0 ? setChoosing(true) : pick(first))}
          >
            Allow
          </Button>
        )}
      </div>
      {isChoosing && (
        <FixDialog
          app={app}
          title={visiblePath(item.title)}
          fixes={item.fixes}
          onClose={() => setChoosing(false)}
          onPick={pick}
        />
      )}
    </li>
  );
};

const CauseText: FC<{ cause: Blocked["cause"] }> = ({ cause }) => {
  if (cause.by === "rule") return "Because of a rule you added.";
  if (cause.by === "profile") return "The rules this application came with do not allow it.";
  return (
    <>
      Because of the rule set{" "}
      <Link to={setPath(cause.filename)} className="font-medium underline">
        {cause.name}
      </Link>
      . Changing it affects every application that uses it.
    </>
  );
};
