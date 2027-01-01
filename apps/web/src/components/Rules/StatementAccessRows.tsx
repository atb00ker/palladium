import type { CapabilityAccess, CapabilityEdit } from "@web/api";
import { OriginalStatement } from "@web/components/Rules/OriginalStatement";
import { visiblePath } from "@web/rules/names";

export function statementAccess(access: CapabilityAccess | null) {
  if (access === null) return "Removed";
  return access === "allow" ? "Allow" : "Block";
}

export function StatementAccessRows({
  title,
  revision,
  rows,
  sources,
  edits,
  disabled,
  onChange,
}: {
  title: string;
  revision: string;
  rows: { title: string; access: CapabilityAccess }[];
  sources?: string[];
  edits: CapabilityEdit[];
  disabled: boolean;
  onChange: (edits: CapabilityEdit[]) => void;
}) {
  if (!rows.length) return null;
  function update(index: number, access: CapabilityAccess | null) {
    const rest = edits.filter((edit) => edit.index !== index);
    onChange(access === rows[index].access ? rest : [...rest, { index, access }]);
  }
  return (
    <section>
      <h3 className="mb-2 font-semibold text-sm">{title}</h3>
      <ul className="row-list">
        {rows.map(({ title, access }, index) => {
          const edit = edits.find((entry) => entry.index === index);
          const label = visiblePath(title);
          return (
            <li
              key={JSON.stringify([revision, index, label])}
              className="flex flex-wrap items-start gap-3 px-4 py-3"
            >
              <div className="min-w-0 flex-1">
                <p className="font-medium text-sm [overflow-wrap:anywhere]">{label}</p>
                <OriginalStatement source={sources?.[index]} />
              </div>
              <select
                className="field w-auto"
                aria-label={`Permission for ${label}, statement ${index + 1}`}
                value={edit ? (edit.access ?? "remove") : access}
                disabled={disabled}
                onChange={(event) => {
                  const value = event.currentTarget.value;
                  if (value === "allow" || value === "block") update(index, value);
                  if (value === "remove") update(index, null);
                }}
              >
                <option value="allow">Allow</option>
                <option value="block">Block</option>
                <option value="remove">Remove Statement</option>
              </select>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
