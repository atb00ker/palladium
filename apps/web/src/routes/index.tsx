import { Notice } from "@web/components/Layout/Notice";
import HomePage from "@web/routes/home/page";
import path from "@web/routes/path";
import ProfilePage from "@web/routes/profile/page";
import SystemPage from "@web/routes/system/page";
import { useProfiles } from "@web/state/ProfilesProvider";
import { Navigate, Route, Routes } from "react-router-dom";

export function AppRouter() {
  const { failure } = useProfiles();
  return (
    <>
      {failure && (
        <div className="p-4 pb-0">
          <Notice kind="error" title="Profiles Could Not Be Refreshed">
            <p>{failure}</p>
          </Notice>
        </div>
      )}
      <Routes>
        <Route path={path.home} element={<HomePage />} />
        <Route path={path.profile} element={<ProfilePage />} />
        <Route path={path.system} element={<SystemPage />} />
        <Route path={path.other} element={<Navigate to={path.home} replace />} />
      </Routes>
    </>
  );
}
