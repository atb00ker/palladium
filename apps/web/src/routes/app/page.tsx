import { failureText, isCancelled } from "@web/api";
import { AppTabs, type Tab } from "@web/components/Apps/AppTabs";
import { BlockedTab } from "@web/components/Blocked/BlockedTab";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { AuthorizationStatus } from "@web/components/Limits/AuthorizationStatus";
import { LimitsNotice } from "@web/components/Limits/LimitsNotice";
import { LimitsSwitch } from "@web/components/Limits/LimitsSwitch";
import { RestartNotice } from "@web/components/Limits/RestartNotice";
import { BuiltInRules } from "@web/components/Rules/BuiltInRules";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { RulesEditor } from "@web/components/Rules/RulesEditor";
import { SetProblems } from "@web/components/Sets/SetProblems";
import path from "@web/routes/path";
import { profilePath, profileTitle } from "@web/rules/names";
import { useActivity } from "@web/state/ActivityProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useState } from "react";
import { Navigate, useLocation, useParams } from "react-router-dom";

/** Starts over for each visit, so a fix picked elsewhere opens its review. */
const AppPage: FC = () => <AppView key={useLocation().key} />;

const AppView: FC = () => {
  const { filename } = useParams();
  const location = useLocation();
  const { activity } = useActivity();
  const { overview, isPractice, removeApp, isApplying } = useProfiles();
  const [isRemoving, setRemoving] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("Your Rules");

  if (!overview) return null;
  const profile = overview.profiles.find((item) => item.filename === filename);
  if (!profile) return <Navigate to={path.home} replace />;
  const problem = profile.problem ?? overview.problem;
  const title = profileTitle(overview, profile);
  const programPath = profilePath(overview, profile);
  const blocked = activity?.blocked?.filter((item) => item.filename === filename).length ?? 0;

  const remove = async () => {
    setFailure(null);
    try {
      await removeApp(profile);
    } catch (error) {
      if (!isCancelled(error)) setFailure(failureText(error));
    } finally {
      setRemoving(false);
    }
  };

  return (
    <>
      <PageTitle page={title} />
      <header className="border-line border-b bg-white px-6 pt-5 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h1 className="font-semibold text-xl [overflow-wrap:anywhere]">{title}</h1>
          {problem && <span className="badge">Read Only</span>}
          {!problem && (
            <div className="ml-auto flex flex-wrap items-center gap-2">
              <LimitsSwitch profile={profile} title={title} programPath={programPath} />
              {profile.app && (
                <Button variant="white" disabled={isApplying} onClick={() => setRemoving(true)}>
                  Remove App
                </Button>
              )}
            </div>
          )}
        </div>
        <p className="hint mt-1 [overflow-wrap:anywhere]">{programPath}</p>
        <AppTabs current={tab} blocked={blocked} onChange={setTab} />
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
          title={`Remove ${title} From Palladium?`}
          description={`Palladium removes its profile for ${programPath} and forgets the rules. The app stays installed.`}
          action="Remove App"
          cancel="Keep App"
          isLocked={isApplying}
          status={<AuthorizationStatus />}
          onClose={() => setRemoving(false)}
          onConfirm={remove}
        />
      )}
      {tab === "Your Rules" && (
        <RulesEditor
          key={String(isPractice)}
          overview={overview}
          profile={profile}
          problem={problem}
          isReviewing={location.state?.isReviewing === true}
        >
          <LimitsNotice status={profile.status} />
          <SetProblems overview={overview} filename={profile.filename} />
          <RestartNotice filename={profile.filename} />
        </RulesEditor>
      )}
      {tab === "Blocked" && <BlockedTab title={title} filename={profile.filename} />}
      {tab === "Built-In Rules" && <BuiltInRules rules={profile.existing} />}
      {tab === "Source Text" && (
        <div className="page-body">
          <p className="hint">The profile and local rules AppArmor reads for this app.</p>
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
