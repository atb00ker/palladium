import type { Fragment, FragmentEdit } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { OriginalStatement } from "@web/components/Rules/OriginalStatement";
import { visiblePath } from "@web/rules/names";
import { useState } from "react";
import { LuCheck, LuFile, LuFolder, LuPencil, LuSearch, LuTrash2, LuUndo2 } from "react-icons/lu";

type Props = {
  fragment: Fragment;
  edits: FragmentEdit["paths"];
  disabled: boolean;
  change: (edits: FragmentEdit["paths"]) => void;
};

function pathScope(path: string) {
  if (path.endsWith("/**")) return "All contents, including subfolders";
  if (path.endsWith("/*")) return "Direct contents";
  if (path.endsWith("/")) return "Folder only";
  return "";
}

export function permission(fragment: Fragment, access: string | null) {
  return fragment.choices.find((choice) => choice.access === access)?.title ?? "Removed";
}

export function SharedPaths({ fragment, edits, disabled, change }: Props) {
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<number>();
  const [selected, select] = useState("");
  const rows = fragment.paths
    .map((row, index) => ({ ...row, index }))
    .filter(({ path, access }) =>
      `${path} ${permission(fragment, access)}`.toLowerCase().includes(query.trim().toLowerCase())
    );
  function update(index: number, access: string | null) {
    const rest = edits.filter((edit) => edit.index !== index);
    change(access === fragment.paths[index].access ? rest : [...rest, { index, access }]);
  }
  return (
    <section>
      <div className="mb-2 flex items-center justify-between gap-3">
        <h3 className="font-semibold text-sm">Path Rules ({rows.length})</h3>
        <label className="relative w-72 max-w-[60%]">
          <LuSearch aria-hidden className="absolute left-3 top-2.5 size-4 text-slate-500" />
          <input
            type="search"
            className="field pl-9"
            aria-label="Search path rules"
            placeholder="Find a path or permission"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </label>
      </div>
      <ul className="row-list">
        {rows.length === 0 && <li className="hint px-4 py-3">No matching path rules.</li>}
        {rows.map(({ path, index, access, owner }) => {
          const edit = edits.find((item) => item.index === index);
          const removed = edit?.access === null;
          const Icon = edit ? LuUndo2 : LuTrash2;
          const action = edit ? "Restore" : "Remove";
          const label = visiblePath(path);
          const scope = pathScope(path);
          const Kind = scope ? LuFolder : LuFile;
          return (
            <li key={JSON.stringify([index, path])} className="flex items-center gap-1 px-3 py-2">
              <Kind
                aria-hidden
                className="mx-1 mr-2 size-4 shrink-0 text-slate-500 dark:text-slate-400"
              />
              <div className="min-w-0 flex-1">
                <p className={`text-sm [overflow-wrap:anywhere] ${removed ? "line-through" : ""}`}>
                  {label}
                </p>
                <p className="hint">
                  {[scope, owner && "Owner only", permission(fragment, edit?.access ?? access)]
                    .filter(Boolean)
                    .join(" · ")}
                </p>
                <OriginalStatement source={fragment.sources?.paths[index]} />
              </div>
              {edit && <span className="badge">{removed ? "Removed" : "Changed"}</span>}
              {!removed && (
                <button
                  className="icon-button"
                  type="button"
                  aria-label={`Edit ${label}`}
                  title="Edit"
                  disabled={disabled}
                  onClick={() => {
                    select(edit?.access ?? access);
                    setEditing(index);
                  }}
                >
                  <LuPencil aria-hidden />
                </button>
              )}
              <button
                className="icon-button"
                type="button"
                aria-label={`${action} ${label}`}
                title={action}
                disabled={disabled}
                onClick={() => update(index, edit ? access : null)}
              >
                <Icon aria-hidden />
              </button>
            </li>
          );
        })}
      </ul>
      {editing !== undefined && (
        <Dialog
          title="Edit Path Access"
          onClose={() => setEditing(undefined)}
          footer={
            <>
              <Button variant="white" onClick={() => setEditing(undefined)}>
                Cancel
              </Button>
              <Button
                disabled={disabled}
                onClick={() => {
                  update(editing, selected);
                  setEditing(undefined);
                }}
              >
                Save to Draft
              </Button>
            </>
          }
        >
          <p className="font-medium text-sm [overflow-wrap:anywhere]">
            {fragment.paths[editing].owner && "Owner only · "}
            {visiblePath(fragment.paths[editing].path)}
          </p>
          <div className="row-list">
            {fragment.choices.map(({ access, title }) => (
              <button
                key={access}
                type="button"
                aria-pressed={selected === access}
                className="nav-link w-full justify-between px-3 py-2 aria-pressed:bg-blue-50 aria-pressed:text-blue-800 dark:aria-pressed:bg-blue-950 dark:aria-pressed:text-blue-100"
                onClick={() => select(access)}
              >
                {title}
                {selected === access && <LuCheck aria-hidden />}
              </button>
            ))}
          </div>
        </Dialog>
      )}
    </section>
  );
}
