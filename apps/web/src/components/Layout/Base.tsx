import { CloseGuard } from "@web/components/Layout/CloseGuard";
import { Sidebar } from "@web/components/Profiles/Sidebar";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC, ReactNode } from "react";

export const Layout: FC<{ children: ReactNode }> = ({ children }) => {
  const { isPractice } = useProfiles();
  return (
    <div className="flex h-screen flex-col">
      {isPractice && (
        <p className="border-amber-300 border-b bg-amber-100 px-4 py-2 text-amber-950 text-sm dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100">
          <strong className="font-semibold">Practice Mode</strong> Explore example profiles. Nothing
          on this machine changes.
        </p>
      )}
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <main className="flex min-w-0 flex-1 flex-col">{children}</main>
      </div>
      <CloseGuard />
    </div>
  );
};
