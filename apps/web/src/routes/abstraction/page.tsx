import { type AbstractionSource, api, failureText } from "@web/api";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { FragmentEditor } from "@web/components/Rules/FragmentEditor";
import { FragmentSourceEditor } from "@web/components/Rules/FragmentSourceEditor";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { abstractionPath, appPath, setPath } from "@web/routes/path";
import { visiblePath } from "@web/rules/names";
import { useEffect, useState } from "react";
import { LuChevronRight, LuLayers } from "react-icons/lu";
import { Link, useParams } from "react-router-dom";

function AbstractionView({ name }: { name: string }) {
  const [version, setVersion] = useState(0);
  const [source, setSource] = useState<AbstractionSource>();
  const [error, setError] = useState("");
  // biome-ignore lint/correctness/useExhaustiveDependencies: read the source after a save
  useEffect(() => {
    let current = true;
    api.abstraction(name).then(
      (result) => {
        if (current) {
          setSource(result);
          setError("");
        }
      },
      (reason) => {
        if (current) setError(failureText(reason));
      }
    );
    return () => {
      current = false;
    };
  }, [name, version]);

  return (
    <div className="page-body">
      <PageTitle page={visiblePath(name)} />
      <header className="flex items-center gap-3">
        <LuLayers aria-hidden className="size-5 text-blue-600 dark:text-blue-300" />
        <div>
          <h1 className="font-semibold text-xl [overflow-wrap:anywhere]">
            {visiblePath(name.charAt(0).toUpperCase() + name.slice(1))}
          </h1>
          <p className="hint">abstractions/{visiblePath(name)}</p>
        </div>
      </header>
      {error && <Notice kind="warning">{error}</Notice>}
      {!source && !error && <p role="status">Reading shared rules…</p>}
      {source && (
        <>
          <details>
            <summary className="nav-link group cursor-pointer list-none">
              <LuChevronRight className="size-4 group-open:rotate-90" aria-hidden />
              Used By ({source.users.length})
            </summary>
            {source.users.length > 0 ? (
              <ul className="row-list">
                {source.users.map(({ filename, label }) => (
                  <li key={JSON.stringify([filename, label])}>
                    <Link className="nav-link gap-3 px-4 py-2.5" to={appPath(filename, label)}>
                      <span className="min-w-0 flex-1 truncate">{visiblePath(label)}</span>
                      <LuChevronRight aria-hidden className="size-4 text-slate-400" />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="hint">No referring profiles found.</p>
            )}
          </details>
          {source.includes.length > 0 && (
            <section>
              <h2 className="font-semibold">Included Rules</h2>
              <ul className="flex flex-wrap gap-2">
                {source.includes.map((include) => (
                  <li key={include}>
                    <Link
                      className="nav-link gap-3 px-4 py-2.5"
                      to={
                        include.startsWith("palladium/")
                          ? setPath(include.slice(10))
                          : abstractionPath(include)
                      }
                    >
                      {visiblePath(include)}
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          )}
          <details>
            <summary className="nav-link group cursor-pointer list-none">
              <LuChevronRight className="size-4 group-open:rotate-90" aria-hidden />
              Source Text
            </summary>
            <div className="my-2">
              <FragmentSourceEditor
                target={{ shared: { name } }}
                onApplied={() => setVersion((n) => n + 1)}
              />
            </div>
            <PolicyText label="Abstraction Source" text={source.text} />
          </details>
          <FragmentEditor
            target={{ shared: { name } }}
            onApplied={() => setVersion((n) => n + 1)}
          />
        </>
      )}
    </div>
  );
}

export default function AbstractionPage() {
  const { name = "" } = useParams();
  return <AbstractionView key={name} name={name} />;
}
