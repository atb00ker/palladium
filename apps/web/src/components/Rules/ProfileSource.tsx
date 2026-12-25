import type { Profile } from "@web/api";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { STATUS_LABELS } from "@web/rules/limits";
import { visiblePath } from "@web/rules/names";
import type { FC } from "react";
import { useSearchParams } from "react-router-dom";

export const ProfileSource: FC<{ profile: Profile }> = ({ profile }) => {
  const [params, setParams] = useSearchParams();
  const labels = profile.declarations ?? [];
  const counts = new Map<string, number>();
  for (const { label } of labels) counts.set(label, (counts.get(label) ?? 0) + 1);
  const declarations = labels.filter(({ label }) => counts.get(label) === 1);
  const declaration = declarations.find(({ label }) => label === params.get("profile"));
  return (
    <div className="page-body">
      {declarations.length > 0 && (
        <label className="flex flex-col items-start gap-1 font-medium text-sm">
          Profile in {visiblePath(profile.filename)}
          <select
            className="field max-w-xl"
            value={declaration?.label ?? ""}
            onChange={(event) => {
              const next = new URLSearchParams(params);
              if (event.target.value) next.set("profile", event.target.value);
              else next.delete("profile");
              setParams(next, { replace: true });
            }}
          >
            <option value="">Entire File</option>
            {declarations.map(({ label }) => (
              <option key={label} value={label}>
                {visiblePath(label)}
              </option>
            ))}
          </select>
        </label>
      )}
      {declaration && (
        <div className="flex flex-wrap items-baseline gap-2">
          <span className="badge">
            {declaration.status === "inactive" ? "Not Loaded" : STATUS_LABELS[declaration.status]}
          </span>
          {declaration.attachments.length > 0 && (
            <p className="hint [overflow-wrap:anywhere]">
              {declaration.attachments.map(visiblePath).join(", ")}
            </p>
          )}
        </div>
      )}
      <PolicyText
        label="Source Text"
        text={declaration?.text ?? (profile.sources || "# This file cannot be shown.")}
      />
    </div>
  );
};
