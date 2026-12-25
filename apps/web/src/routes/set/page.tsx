import type { RuleSet, StoredSet } from "@web/api";
import { SetEditor } from "@web/components/Sets/SetEditor";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import path from "@web/routes/path";
import { templates } from "@web/rules/templates";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";
import { Navigate, useParams, useSearchParams } from "react-router-dom";

const SetPage: FC = () => {
  const { filename } = useParams();
  const [search] = useSearchParams();
  const { overview, isPractice, isLoading } = useProfiles();
  if (!overview) return isLoading ? <AppLoading /> : <Navigate to={path.home} replace />;

  const template = search.get("from");
  const missing = search.has("restore")
    ? overview.set_problems.find((set) => set.filename === filename && set.missing)
    : undefined;
  const stored: StoredSet | null =
    template === null ? (overview.sets.find((set) => set.filename === filename) ?? null) : null;
  const start: RuleSet | undefined =
    stored ??
    (missing?.name
      ? { name: missing.name, is_default: false, rules: [] }
      : templates(overview.home).find((item) => item.id === template)?.set);
  if (!start) return <Navigate to={path.sets} replace />;

  return (
    <SetEditor
      key={`${isPractice}-${filename}-${template}-${stored?.revision}`}
      overview={overview}
      stored={stored}
      start={start}
      isRestoring={Boolean(missing?.name) && !stored}
    />
  );
};

export default SetPage;
