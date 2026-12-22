import { failureText, isCancelled } from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { RulesEditor } from "@web/components/Rules/RulesEditor";
import path from "@web/routes/path";
import { profileTitle } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useState } from "react";
import { Navigate, useParams } from "react-router-dom";

const TABS = ["Your Rules", "Built-In Rules", "Source Text"] as const;

const AppPage: FC = () => {
  const { filename } = useParams();
  const { overview, isPractice, removeApp, isApplying } = useProfiles();
  const [isRemoving, setRemoving] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [tab, setTab] = useState<(typeof TABS)[number]>("Your Rules");

  if (!overview) return null;
  const profile = overview.profiles.find((item) => item.filename === filename);
  if (!profile) return <Navigate to={path.home} replace />;
  const problem = profile.problem ?? overview.problem;
  const title = profileTitle(overview, profile);

  const remove = async () => {
    setRemoving(false);
    setFailure(null);
    try {
      await removeApp(profile);
    } catch (error) {
      if (!isCancelled(error)) setFailure(failureText(error));
    }
  };

  return (
    <>
      <PageTitle page={title} />
      <header className="border-line border-b bg-white px-6 pt-5 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h1 className="font-semibold text-xl [overflow-wrap:anywhere]">{title}</h1>
          {problem && <span className="badge">Read Only</span>}
          {profile.app && !problem && (
            <Button
              variant="white"
              className="ml-auto"
              disabled={isApplying}
              onClick={() => setRemoving(true)}
            >
              Remove All Limits
            </Button>
          )}
        </div>
        <p className="hint mt-1 [overflow-wrap:anywhere]">
          {profile.app ?? `/etc/apparmor.d/${profile.filename}`}
        </p>
        <nav aria-label="Rules" className="-mb-px mt-3 flex gap-5">
          {TABS.map((name) => (
            <button
              key={name}
              type="button"
              aria-current={tab === name ? "page" : undefined}
              onClick={() => setTab(name)}
              className={`border-b-2 pt-1 pb-2.5 font-medium text-sm focus-visible:outline-2 focus-visible:outline-blue-500 ${
                tab === name
                  ? "border-blue-600 text-blue-700 dark:border-blue-400 dark:text-blue-300"
                  : "border-transparent text-slate-600 hover:border-slate-300 dark:text-slate-300"
              }`}
            >
              {name}
            </button>
          ))}
        </nav>
      </header>
      {failure && (
        <div className="px-6 pt-5">
          <Notice kind="error" title="The App Was Not Removed">
            <p>{failure}</p>
          </Notice>
        </div>
      )}
      {isRemoving && (
        <ConfirmDialog
          title={`Remove All Limits From ${title}?`}
          description="Palladium forgets this app and its rules, and it can do everything again. The app itself stays installed."
          action="Remove All Limits"
          cancel="Keep Limits"
          onClose={() => setRemoving(false)}
          onConfirm={remove}
        />
      )}
      {tab === "Your Rules" && (
        <RulesEditor
          key={`${isPractice}-${profile.filename}`}
          overview={overview}
          profile={profile}
          problem={problem}
        />
      )}
      {tab === "Built-In Rules" && (
        <div className="page-body">
          <Notice kind="info">
            These rules came with the app or your system. Palladium shows them and leaves them
            alone.
          </Notice>
          {profile.existing.length > 0 ? (
            <ul className="row-list">
              {profile.existing.map((rule, index) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: a fixed list that can repeat a line
                <li key={index} className="px-4 py-2.5 text-sm [overflow-wrap:anywhere]">
                  {rule}
                </li>
              ))}
            </ul>
          ) : (
            <p className="hint">Open the source text to inspect these rules.</p>
          )}
        </div>
      )}
      {tab === "Source Text" && (
        <div className="page-body">
          <p className="hint">
            What AppArmor reads for this app, as written. Palladium keeps this text unchanged,
            including anything it cannot explain.
          </p>
          <PolicyText
            label="Source Text"
            text={profile.sources || "# This file cannot be shown."}
          />
        </div>
      )}
    </>
  );
};

export default AppPage;
