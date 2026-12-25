import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { InfoButton } from "@web/components/Learn/InfoButton";
import { SetProblems } from "@web/components/Sets/SetProblems";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import path, { newSetPath, setPath } from "@web/routes/path";
import { setUsers } from "@web/rules/names";
import { templates } from "@web/rules/templates";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";
import { LuChevronRight, LuPlus } from "react-icons/lu";
import { Link, Navigate } from "react-router-dom";

const SetsPage: FC = () => {
  const { overview, isLoading } = useProfiles();
  if (!overview) return isLoading ? <AppLoading /> : <Navigate to={path.home} replace />;
  const names = new Set(overview.sets.map((set) => set.name));

  return (
    <div className="page-body">
      <PageTitle page="Rule Sets" />
      <header>
        <div className="flex items-center gap-1">
          <h1 className="font-semibold text-xl">Rule Sets</h1>
          <InfoButton topic="Rule Set" />
        </div>
        <p className="hint max-w-2xl">
          Write rules once and use them in many apps. Changing a set changes every app that follows
          it. Sets marked as default are chosen for each app you add.
        </p>
      </header>
      {overview.problem && <Notice kind="warning">{overview.problem}</Notice>}
      <SetProblems overview={overview} />
      {overview.sets.length > 0 && (
        <ul aria-label="Rule Sets" className="grid gap-4 lg:grid-cols-2">
          {overview.sets.map((set) => {
            const users = setUsers(overview, set);
            return (
              <li key={set.filename}>
                <Link to={setPath(set.filename)} className="card-link">
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-2 font-semibold">
                      {set.name}
                      {set.is_default && <span className="badge">Default</span>}
                    </span>
                    <span className="hint mt-1 block">
                      {set.rules.length === 1 ? "1 rule" : `${set.rules.length} rules`}
                      {" · "}
                      {users.length > 0 ? `Used by ${users.join(", ")}` : "Not used yet"}
                    </span>
                  </span>
                  <LuChevronRight aria-hidden className="shrink-0 text-slate-400" />
                </Link>
              </li>
            );
          })}
        </ul>
      )}
      {!overview.problem && (
        <section aria-labelledby="create" className="flex flex-col gap-3">
          <h2 id="create" className="font-semibold">
            Create a Rule Set
          </h2>
          <ul className="grid gap-4 lg:grid-cols-2">
            {templates(overview.home)
              .filter(({ set }) => !names.has(set.name))
              .map(({ id, description, set }) => (
                <li key={id}>
                  <Link to={newSetPath(id)} className="card-link border-dashed">
                    <LuPlus aria-hidden className="shrink-0 text-blue-600 dark:text-blue-400" />
                    <span>
                      <span className="block font-medium text-sm">{set.name || "Empty Set"}</span>
                      <span className="hint block">{description}</span>
                    </span>
                  </Link>
                </li>
              ))}
          </ul>
        </section>
      )}
    </div>
  );
};

export default SetsPage;
