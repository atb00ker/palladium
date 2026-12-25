import { Sidebar } from "@web/components/Apps/Sidebar";
import { CloseGuard } from "@web/components/Layout/CloseGuard";
import { AppGroupsProvider } from "@web/state/AppGroups";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC, ReactNode } from "react";

export const Layout: FC<{ children: ReactNode }> = ({ children }) => {
  const { isPractice } = useProfiles();
  return (
    <div className="flex h-full flex-col">
      {isPractice && (
        <p className="border-amber-300 border-b bg-amber-100 px-4 py-2 text-amber-950 text-sm dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100">
          <strong className="font-semibold">Practice Mode</strong> Explore example applications.
          Nothing on this machine changes.
        </p>
      )}
      <AppGroupsProvider isPractice={isPractice}>
        <div className="flex min-h-0 flex-1">
          <Sidebar />
          <main className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">{children}</main>
        </div>
      </AppGroupsProvider>
      <CloseGuard />
    </div>
  );
};
