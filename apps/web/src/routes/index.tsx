import { Notice } from "@web/components/Layout/Notice";
import AbstractionPage from "@web/routes/abstraction/page";
import AppPage from "@web/routes/app/page";
import AppsPage from "@web/routes/apps/page";
import AssistantPage from "@web/routes/assistant/page";
import BlockedPage from "@web/routes/blocked/page";
import FirewallPage from "@web/routes/firewall/page";
import HomePage from "@web/routes/home/page";
import path from "@web/routes/path";
import SetPage from "@web/routes/set/page";
import SetsPage from "@web/routes/sets/page";
import SystemPage from "@web/routes/system/page";
import { useProfiles } from "@web/state/ProfilesProvider";
import { Navigate, Route, Routes } from "react-router-dom";

export function AppRouter() {
  const { failure } = useProfiles();
  return (
    <>
      {failure && (
        <div className="p-4 pb-0">
          <Notice kind="error" title="Your Applications Could Not Be Refreshed">
            <p>{failure}</p>
          </Notice>
        </div>
      )}
      <Routes>
        <Route path={path.home} element={<HomePage />} />
        <Route path={path.apps} element={<AppsPage />} />
        <Route path={path.app} element={<AppPage />} />
        <Route path={path.firewall} element={<FirewallPage />} />
        <Route path={path.blocked} element={<BlockedPage />} />
        <Route path={path.abstraction} element={<AbstractionPage />} />
        <Route path={path.sets} element={<SetsPage />} />
        <Route path={path.set} element={<SetPage />} />
        <Route path={path.assistant} element={<AssistantPage />} />
        <Route path={path.system} element={<SystemPage />} />
        <Route path={path.other} element={<Navigate to={path.home} replace />} />
      </Routes>
    </>
  );
}
