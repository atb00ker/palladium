import type { CapabilityAccess, CapabilityEdit, Fragment } from "@web/api";
import { OriginalStatement } from "@web/components/Rules/OriginalStatement";
import { capabilityLabel } from "@web/rules/fields";

export function capabilityAccess(access: CapabilityAccess | null) {
  if (access === null) return "Removed";
  return access === "allow" ? "Allow" : "Block";
}

export function SharedCapabilities({
  fragment,
  edits,
  disabled,
  onChange,
}: {
  fragment: Fragment;
  edits: CapabilityEdit[];
  disabled: boolean;
  onChange: (edits: CapabilityEdit[]) => void;
}) {
  if (!fragment.capabilities?.length) return null;
  function update(index: number, access: CapabilityAccess | null) {
    const rest = edits.filter((edit) => edit.index !== index);
    onChange(access === fragment.capabilities[index].access ? rest : [...rest, { index, access }]);
  }
  return (
    <section>
      <h3 className="mb-2 font-semibold text-sm">Capability Statements</h3>
      <ul className="row-list">
        {fragment.capabilities.map(({ name, access }, index) => {
          const edit = edits.find((entry) => entry.index === index);
          const title = capabilityLabel(name);
          return (
            <li
              key={JSON.stringify([fragment.revision, index, name])}
              className="flex flex-wrap items-start gap-3 px-4 py-3"
            >
              <div className="min-w-0 flex-1">
                <p className="font-medium text-sm">{title}</p>
                <OriginalStatement source={fragment.sources?.capabilities[index]} />
              </div>
              <select
                className="field w-auto"
                aria-label={`Permission for ${title}, statement ${index + 1}`}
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
