import type { Overview } from "@web/api";
import { Notice } from "@web/components/Layout/Notice";
import { restoreSetPath } from "@web/routes/path";
import { profileTitle } from "@web/rules/names";
import type { FC } from "react";
import { Link } from "react-router-dom";

export const SetProblems: FC<{ overview: Overview; filename?: string }> = ({
  overview,
  filename,
}) => {
  const problems = overview.set_problems.filter(
    (set) => !filename || set.profiles.includes(filename)
  );
  return problems.map((set) => {
    const users = set.profiles.map((file) => {
      const profile = overview.profiles.find((item) => item.filename === file);
      return profile ? profileTitle(overview, profile) : file;
    });
    return (
      <Notice
        key={set.filename}
        kind="warning"
        title={`${set.name ?? set.filename} ${set.missing ? "Is Missing" : "Needs Review"}`}
      >
        <p className="break-all font-mono text-xs">
          /etc/apparmor.d/abstractions/palladium/{set.filename}
        </p>
        <p>{set.reason}</p>
        {set.missing && (
          <p>AppArmor can fail to load the affected profiles when it next reloads the rules.</p>
        )}
        {!filename && users.length > 0 && <p>Used by {users.join(", ")}.</p>}
        {set.missing && set.name && !overview.problem && (
          <Link to={restoreSetPath(set.filename)} className="font-medium underline">
            Recreate Rule Set
          </Link>
        )}
      </Notice>
    );
  });
};
