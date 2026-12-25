import { api, failureText, type Preview, type Rule } from "@web/api";
import { useEffect, useState } from "react";

type Result = { preview: Preview | null; problem: string | null };

const EMPTY: Result = { preview: null, problem: null };

/** The engine's account of the current rule payload. */
export function usePreview(rules: Rule[] | null, revision = ""): Result {
  const [answer, setAnswer] = useState<{
    request: string;
    revision: string;
    result: Result;
  } | null>(null);
  // The rules as text, so an equal list built again does not ask again.
  const request = rules && JSON.stringify(rules);

  useEffect(() => {
    if (request === null) return;
    let isCurrent = true;
    api.review(JSON.parse(request)).then(
      (preview) =>
        isCurrent && setAnswer({ request, revision, result: { preview, problem: null } }),
      (error) =>
        isCurrent &&
        setAnswer({ request, revision, result: { preview: null, problem: failureText(error) } })
    );
    return () => {
      isCurrent = false;
    };
  }, [request, revision]);

  return answer?.request === request && answer.revision === revision ? answer.result : EMPTY;
}
