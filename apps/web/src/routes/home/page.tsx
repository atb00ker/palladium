import { AddAppsDialog } from "@web/components/Apps/AddAppsDialog";
import { AppChecklist } from "@web/components/Apps/AppChecklist";
import { AppLink } from "@web/components/Apps/AppLink";
import { RecoveryNotices } from "@web/components/Apps/OrphanRules";
import { ProposalList } from "@web/components/Assistant/ProposalList";
import { BlockedCard } from "@web/components/Blocked/BlockedCard";
import Button from "@web/components/Button/Button";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { RestartNotice } from "@web/components/Limits/RestartNotice";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import path, { newSetPath } from "@web/routes/path";
import { isLimiting, profilePath, profileTitle } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useState } from "react";
import { LuPlus, LuShieldCheck, LuShieldQuestion } from "react-icons/lu";
import { Link, useNavigate } from "react-router-dom";

const HomePage: FC = () => {
  const { overview, isPractice, isLoading, refresh, drafts } = useProfiles();
  const [chosen, setChosen] = useState<string[]>([]);
  const navigate = useNavigate();
  const [isAdding, setAdding] = useState(false);

  if (!overview && isLoading) {
    return (
      <>
        <PageTitle />
        <AppLoading />
      </>
    );
  }
  if (!overview) {
    return (
      <section className="m-auto flex flex-col items-center gap-3 p-8 text-center">
        <PageTitle />
        <LuShieldQuestion aria-hidden className="size-10 text-slate-400" />
        <h1 className="font-semibold text-xl">Your Apps Could Not Be Read</h1>
        <Button onClick={() => refresh()}>Try Again</Button>
      </section>
    );
  }

  const inactive = overview.profiles.filter((profile) => !isLimiting(overview, profile));
  const open = overview.applications.unprotected.filter((item) => item.origin === "user");
  const defaults = overview.sets.filter((set) => set.is_default);
  const picked = chosen.filter((item) => open.some((app) => app.path === item));

  return (
    <div className="page-body">
      <PageTitle />
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h1 className="font-semibold text-xl">Overview</h1>
          {!overview.problem && !isPractice && (
            <span className="hint inline-flex items-center gap-1.5">
              <LuShieldCheck aria-hidden className="size-4 text-green-700 dark:text-green-400" />
              AppArmor Is On
            </span>
          )}
        </div>
        {!overview.problem && (
          <Button className="gap-1.5" onClick={() => setAdding(true)}>
            <LuPlus aria-hidden /> Add Any App
          </Button>
        )}
      </header>
      {overview.problem && (
        <Notice kind="warning" title="Rules Cannot Be Applied Here">
          <p>{overview.problem}</p>
          <div className="flex flex-wrap gap-2">
            <Button variant="white" onClick={() => navigate(path.system)}>
              See What Is Missing
            </Button>
          </div>
        </Notice>
      )}
      <RestartNotice />
      <RecoveryNotices overview={overview} />
      <ProposalList />
      <BlockedCard />
      {open.length > 0 && !overview.problem && (
        <section aria-labelledby="open" className="flex flex-col gap-3">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 id="open" className="font-semibold">
                Your Apps Without Rules
              </h2>
            </div>
            <div className="flex gap-2">
              <Button
                variant="white"
                onClick={() =>
                  setChosen(picked.length === open.length ? [] : open.map((item) => item.path))
                }
              >
                {picked.length === open.length ? "Choose None" : "Choose All"}
              </Button>
              <Button disabled={picked.length === 0} onClick={() => setAdding(true)}>
                {picked.length > 1 ? `Add ${picked.length} Apps` : "Add App"}
              </Button>
            </div>
          </div>
          <AppChecklist
            label="Your Apps Without Rules"
            applications={open}
            chosen={picked}
            onChange={setChosen}
          />
        </section>
      )}
      {inactive.length > 0 && (
        <details className="card">
          <summary className="cursor-pointer font-medium text-sm">
            Profiles Without Effect ({inactive.length})
          </summary>
          <ul className="mt-2">
            {inactive.map((profile) => (
              <li key={profile.filename}>
                <AppLink
                  filename={profile.filename}
                  title={profileTitle(overview, profile)}
                  programPath={profilePath(overview, profile)}
                  status={profile.status}
                  hasChanges={profile.filename in drafts}
                  isReadOnly={Boolean(profile.problem ?? overview.problem)}
                />
              </li>
            ))}
          </ul>
        </details>
      )}
      {!overview.problem && (
        <Link
          to={defaults.length > 0 ? path.sets : newSetPath("default")}
          className="self-start font-medium text-blue-700 text-sm underline dark:text-blue-300"
        >
          {defaults.length > 0 ? "Default Rules" : "Set Default Rules"}
        </Link>
      )}
      {isAdding && (
        <AddAppsDialog
          overview={overview}
          chosen={picked}
          onClose={() => {
            setAdding(false);
            setChosen([]);
          }}
        />
      )}
    </div>
  );
};

export default HomePage;
