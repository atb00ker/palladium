import type { RuleSet, StoredSet } from "@web/api";
import { SetEditor } from "@web/components/Sets/SetEditor";
import path from "@web/routes/path";
import { templates } from "@web/rules/templates";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";
import { Navigate, useParams, useSearchParams } from "react-router-dom";

const SetPage: FC = () => {
  const { filename } = useParams();
  const [search] = useSearchParams();
  const { overview, isPractice } = useProfiles();
  if (!overview) return <Navigate to={path.home} replace />;

  const template = search.get("from");
  const stored: StoredSet | null =
    template === null ? (overview.sets.find((set) => set.filename === filename) ?? null) : null;
  const start: RuleSet | undefined =
    stored ?? templates(overview.home).find((item) => item.id === template)?.set;
  if (!start) return <Navigate to={path.sets} replace />;

  return (
    <SetEditor
      key={`${isPractice}-${filename}-${template}-${stored?.revision}`}
      overview={overview}
      stored={stored}
      start={start}
    />
  );
};

export default SetPage;
