import { type AbstractionSource, api, failureText } from "@web/api";
import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { PolicyText } from "@web/components/Rules/PolicyText";
import { abstractionPath, appPath, setPath } from "@web/routes/path";
import { visiblePath } from "@web/rules/names";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

function AbstractionView({ name }: { name: string }) {
  const [source, setSource] = useState<AbstractionSource>();
  const [error, setError] = useState("");
  useEffect(() => {
    let current = true;
    api.abstraction(name).then(
      (result) => {
        if (current) setSource(result);
      },
      (reason) => {
        if (current) setError(failureText(reason));
      }
    );
    return () => {
      current = false;
    };
  }, [name]);

  return (
    <div className="page-body">
      <PageTitle page={visiblePath(name)} />
      <h1 className="font-semibold text-xl">{visiblePath(name)}</h1>
      {error && <Notice kind="warning">{error}</Notice>}
      {!source && !error && <p role="status">Reading shared rules…</p>}
      {source && (
        <>
          <section>
            <h2 className="font-semibold">Used By ({source.users.length})</h2>
            {source.users.length > 0 ? (
              <ul>
                {source.users.map(({ filename, label }) => (
                  <li key={JSON.stringify([filename, label])}>
                    <Link
                      className="nav-link"
                      to={`${appPath(filename)}?profile=${encodeURIComponent(label)}`}
                    >
                      {visiblePath(label)}
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="hint">No referring profiles found.</p>
            )}
          </section>
          {source.includes.length > 0 && (
            <section>
              <h2 className="font-semibold">Included Rules</h2>
              <ul className="flex flex-wrap gap-2">
                {source.includes.map((include) => (
                  <li key={include}>
                    <Link
                      className="nav-link"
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
          <PolicyText label="Abstraction Source" text={source.text} />
        </>
      )}
    </div>
  );
}

export default function AbstractionPage() {
  const { name = "" } = useParams();
  return <AbstractionView key={name} name={name} />;
}
