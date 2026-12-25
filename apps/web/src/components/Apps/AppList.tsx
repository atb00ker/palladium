import type { Overview, Profile } from "@web/api";
import { AppLink } from "@web/components/Apps/AppLink";
import type { OriginChoice } from "@web/components/Apps/OriginFilter";
import { isLimiting, profilePath } from "@web/rules/names";
import { useAppGroups } from "@web/state/AppGroups";
import type { Drafts } from "@web/state/drafts";
import type { FC } from "react";

type AppListProps = {
  overview: Overview;
  drafts: Drafts;
  origin: OriginChoice;
  query: string;
};

/** The apps managed in the sidebar. */
export const AppList: FC<AppListProps> = ({ overview, drafts, origin, query }) => {
  const { group, title, icon } = useAppGroups();
  const words = query.trim().toLowerCase();
  const found = overview.profiles
    .filter((profile) => isLimiting(overview, profile))
    .filter((profile) => {
      const names = [title(overview, profile), profile.name, profile.filename];
      for (const declaration of profile.declarations ?? []) {
        names.push(declaration.label, ...declaration.attachments);
      }
      return names.join(" ").toLowerCase().includes(words);
    })
    .filter((profile) => origin === "all" || group(overview, profile) === origin);
  const of = (origin: string) => found.filter((profile) => group(overview, profile) === origin);
  const groups = [
    { label: "Your Applications", profiles: of("user") },
    { label: "System Applications", profiles: of("system") },
  ].filter((group) => group.profiles.length > 0);

  const links = (profiles: Profile[]) => (
    <ul>
      {profiles.map((profile) => (
        <li key={profile.filename}>
          <AppLink
            filename={profile.filename}
            title={title(overview, profile)}
            icon={icon(profile) ?? overview.applications.subjects[profile.filename]?.icon}
            programPath={profilePath(overview, profile)}
            status={profile.status}
            isReadOnly={Boolean(
              overview.problem || (profile.problem && !profile.declarations?.length)
            )}
            hasChanges={profile.filename in drafts}
          />
        </li>
      ))}
    </ul>
  );

  return (
    <nav aria-label="Applications" className="sidebar-app-list min-h-0 flex-1 px-2">
      {groups.map((group) => (
        <section key={group.label} aria-label={group.label} className="mb-3">
          <h2 className="group-title">
            {group.label} <span className="font-normal">{group.profiles.length}</span>
          </h2>
          {links(group.profiles)}
        </section>
      ))}
      {found.length === 0 && (
        <p className="hint px-2 py-1">
          {words ? "No matching applications." : "No applications here yet."}
        </p>
      )}
    </nav>
  );
};
