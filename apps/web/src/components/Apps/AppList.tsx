import type { Overview, Profile } from "@web/api";
import { AppLink } from "@web/components/Apps/AppLink";
import type { OriginChoice } from "@web/components/Apps/OriginFilter";
import { isLimiting, profileOrigin, profilePath, profileTitle } from "@web/rules/names";
import type { Drafts } from "@web/state/drafts";
import type { FC } from "react";

type AppListProps = {
  overview: Overview;
  drafts: Drafts;
  origin: OriginChoice;
  query: string;
};

/** The apps with rules: yours, the system's, and the profiles that limit nothing here. */
export const AppList: FC<AppListProps> = ({ overview, drafts, origin, query }) => {
  const words = query.trim().toLowerCase();
  const found = overview.profiles
    .filter((profile) =>
      `${profileTitle(overview, profile)} ${profile.name} ${profile.filename}`
        .toLowerCase()
        .includes(words)
    )
    .filter((profile) => origin === "all" || profileOrigin(overview, profile) === origin);
  const active = found.filter((profile) => isLimiting(overview, profile));
  const idle = found.filter((profile) => !isLimiting(overview, profile));
  const of = (group: string) =>
    active.filter((profile) => profileOrigin(overview, profile) === group);
  const groups = [
    { label: "Your Apps", profiles: of("user") },
    { label: "System Apps", profiles: of("system") },
  ].filter((group) => group.profiles.length > 0);

  const links = (profiles: Profile[]) => (
    <ul>
      {profiles.map((profile) => (
        <li key={profile.filename}>
          <AppLink
            filename={profile.filename}
            title={profileTitle(overview, profile)}
            programPath={profilePath(overview, profile)}
            status={profile.status}
            isReadOnly={Boolean(overview.problem ?? profile.problem)}
            hasChanges={profile.filename in drafts}
          />
        </li>
      ))}
    </ul>
  );

  return (
    <nav aria-label="Apps" className="min-h-0 flex-1 overflow-y-auto px-2">
      {groups.map((group) => (
        <section key={group.label} aria-label={group.label} className="mb-3">
          <h2 className="group-title">
            {group.label} <span className="font-normal">{group.profiles.length}</span>
          </h2>
          {links(group.profiles)}
        </section>
      ))}
      {idle.length > 0 && (
        <details className="mb-3" open={words !== "" || undefined}>
          <summary className="group-title cursor-pointer">
            Without Effect <span className="font-normal">{idle.length}</span>
          </summary>
          <p className="hint px-2 pb-2">
            Rule files for apps you do not have, or that allow everything.
          </p>
          {links(idle)}
        </details>
      )}
      {found.length === 0 && (
        <p className="hint px-2 py-1">{words ? "No matching apps." : "No apps here yet."}</p>
      )}
    </nav>
  );
};
