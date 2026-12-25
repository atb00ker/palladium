import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";

export const AuthorizationStatus: FC = () => {
  const { authorization } = useProfiles();
  return (
    <p role="status" className="hint mr-auto [overflow-wrap:anywhere]">
      {authorization ?? "Preparing authorization."}
    </p>
  );
};
