import { api, failureText, type Preview, type Rule } from "@web/api";
import { useEffect, useState } from "react";

type Result = { preview: Preview | null; problem: string | null };

const EMPTY: Result = { preview: null, problem: null };

/** The engine's account of `rules`. Keeps the previous one until the next arrives. */
export function usePreview(rules: Rule[] | null): Result {
  const [result, setResult] = useState(EMPTY);
  // The rules as text, so an equal list built again does not ask again.
  const request = rules && JSON.stringify(rules);

  useEffect(() => {
    if (request === null) {
      setResult(EMPTY);
      return;
    }
    let isCurrent = true;
    api.review(JSON.parse(request)).then(
      (preview) => isCurrent && setResult({ preview, problem: null }),
      (error) => isCurrent && setResult({ preview: null, problem: failureText(error) })
    );
    return () => {
      isCurrent = false;
    };
  }, [request]);

  return result;
}
