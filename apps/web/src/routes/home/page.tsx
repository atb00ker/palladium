import { AddAppsDialog } from "@web/components/Apps/AddAppsDialog";
import { AppChecklist } from "@web/components/Apps/AppChecklist";
import { RecoveryNotices } from "@web/components/Apps/OrphanRules";
import { ProposalList } from "@web/components/Assistant/ProposalList";
import { BlockedCard } from "@web/components/Blocked/BlockedCard";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { RestartNotice } from "@web/components/Limits/RestartNotice";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import path, { newSetPath } from "@web/routes/path";
import { isLimiting, profileOrigin } from "@web/rules/names";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, type ReactNode, useState } from "react";
import { LuLayers, LuPlus, LuShieldAlert, LuShieldCheck, LuShieldQuestion } from "react-icons/lu";
import { Link, useNavigate } from "react-router-dom";

const HomePage: FC = () => {
  const { overview, isPractice, isLoading, setPractice, refresh } = useProfiles();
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

  const limited = overview.profiles.filter((profile) => isLimiting(overview, profile));
  const yours = limited.filter((profile) => profileOrigin(overview, profile) === "user").length;
  const open = overview.applications.unprotected.filter((item) => item.origin === "user");
  const defaults = overview.sets.filter((set) => set.is_default);
  const picked = chosen.filter((item) => open.some((app) => app.path === item));

  return (
    <div className="page-body">
      <PageTitle />
      <Status problem={overview.problem} isPractice={isPractice}>
        {overview.problem ? (
          <div className="flex flex-wrap gap-2">
            <Button variant="white" onClick={() => navigate(path.system)}>
              See What Is Missing
            </Button>
            <Button variant="white" onClick={() => setPractice(true)}>
              Try Practice Mode
            </Button>
          </div>
        ) : (
          <Button variant="white" className="gap-1.5" onClick={() => setAdding(true)}>
            <LuPlus aria-hidden /> Add Any App
          </Button>
        )}
      </Status>
      <RestartNotice />
      <RecoveryNotices overview={overview} />
      <ProposalList />
      <BlockedCard />
      {(overview.profiles.length > 0 || !overview.problem) && (
        <div className="grid gap-4 sm:grid-cols-3">
          <Count value={yours} label="Your Apps With Rules" />
          <Count value={open.length} label="Your Apps Without Rules" />
          <Count value={limited.length - yours} label="System Apps With Rules" />
        </div>
      )}
      {(defaults.length > 0 || !overview.problem) && (
        <section className="card flex flex-wrap items-center gap-4" aria-label="Default Rules">
          <LuLayers aria-hidden className="size-6 shrink-0 text-blue-600 dark:text-blue-400" />
          <div className="min-w-0 flex-1">
            <h2 className="font-semibold">Default Rules</h2>
            <p className="hint">
              {defaults.length > 0
                ? `New apps start with ${defaults.map((set) => set.name).join(", ")}.`
                : "Choose once what no new app should touch, such as your keys and passwords."}
            </p>
          </div>
          <Link
            to={defaults.length > 0 ? path.sets : newSetPath("default")}
            className="font-medium text-blue-700 text-sm underline dark:text-blue-300"
          >
            {defaults.length > 0 ? "See Rule Sets" : "Create Default Rules"}
          </Link>
        </section>
      )}
      {open.length > 0 && !overview.problem && (
        <section aria-labelledby="open" className="flex flex-col gap-3">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 id="open" className="font-semibold">
                Your Apps Without Rules
              </h2>
              <p className="hint">
                Apps you installed that can still reach all of your files and the internet.
              </p>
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

type StatusProps = { problem: string | null; isPractice: boolean; children: ReactNode };

const Status: FC<StatusProps> = ({ problem, isPractice, children }) => {
  const Icon = problem ? LuShieldAlert : LuShieldCheck;
  return (
    <section
      aria-label="Status"
      className={`flex flex-wrap items-center gap-4 rounded-xl p-6 text-white ${
        problem
          ? "bg-gradient-to-br from-amber-600 to-orange-700"
          : "bg-gradient-to-br from-blue-600 to-indigo-700"
      }`}
    >
      <Icon aria-hidden className="size-12 shrink-0" />
      <div className="min-w-56 flex-1">
        <h1 className="font-semibold text-xl">
          {problem ? "Rules Cannot Be Applied Here" : isPractice ? "Try It Out" : "AppArmor Is On"}
        </h1>
        <p className="mt-1 max-w-xl text-sm text-white/90">
          {problem ??
            "Decide what each app may touch: your files, the internet and the rest of your system. Pick an app and add a rule. The small i explains every permission."}
        </p>
      </div>
      {children}
    </section>
  );
};

const Count: FC<{ value: number; label: string }> = ({ value, label }) => (
  <div className="card">
    <p className="font-semibold text-3xl tabular-nums">{value}</p>
    <p className="hint mt-1">{label}</p>
  </div>
);

export default HomePage;
