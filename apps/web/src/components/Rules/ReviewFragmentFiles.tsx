import type { FragmentPreview } from "@web/api";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { MODES } from "@web/rules/limits";
import { visiblePath } from "@web/rules/names";
import { LuChevronRight } from "react-icons/lu";

export function AffectedProfiles({ users }: { users: FragmentPreview["users"] }) {
  return (
    <section>
      <h3 className="mb-2 font-medium text-sm">Affected Profiles ({users.length})</h3>
      <ul className="row-list">
        {users.map((user) => (
          <li
            key={user.label}
            className="flex items-center justify-between gap-3 px-3 py-2 text-sm"
          >
            <span className="[overflow-wrap:anywhere]">{visiblePath(user.label)}</span>
            <span className="badge shrink-0">
              {MODES.find((item) => item.mode === user.mode)?.label}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ReviewFragmentFiles({
  files,
  expanded = false,
}: {
  files: FragmentPreview["files"];
  expanded?: boolean;
}) {
  return files.map((file) => (
    <details key={file.name} open={expanded || undefined}>
      <summary className="nav-link group cursor-pointer list-none [overflow-wrap:anywhere]">
        <LuChevronRight className="size-4 shrink-0 group-open:rotate-90" aria-hidden />
        {visiblePath(file.name)}
      </summary>
      {file.before && (
        <>
          <p className="hint">Current</p>
          <PolicyText label="Current Policy" text={file.before} />
        </>
      )}
      <p className="hint">Proposed</p>
      <PolicyText label="Proposed Policy" text={file.after} />
    </details>
  ));
}
