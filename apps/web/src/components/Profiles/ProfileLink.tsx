import type { Profile } from "@web/api";
import { profilePath } from "@web/routes/path";
import type { FC } from "react";
import { NavLink } from "react-router-dom";

type ProfileLinkProps = {
  profile: Profile;
  hasChanges: boolean;
  isPractice: boolean;
};

export const ProfileLink: FC<ProfileLinkProps> = ({ profile, hasChanges, isPractice }) => (
  <NavLink
    to={profilePath(profile.filename)}
    title={profile.name}
    className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
  >
    <span className="min-w-0 flex-1">
      <span className="block truncate">{profile.name}</span>
      {!isPractice && profile.filename !== profile.name && (
        <span className="hint block truncate">{profile.filename}</span>
      )}
    </span>
    {hasChanges && (
      <span className="size-2 shrink-0 rounded-full bg-amber-500" title="Pending Changes">
        <span className="sr-only">Pending Changes</span>
      </span>
    )}
  </NavLink>
);
