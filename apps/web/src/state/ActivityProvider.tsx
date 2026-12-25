import { type Activity, api, failureText } from "@web/api";
import { log } from "@web/logging";
import { practiceActivity } from "@web/rules/practice";
import { useProfiles } from "@web/state/ProfilesProvider";
import {
  createContext,
  type FC,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

type ActivityContextValue = {
  /** `null` until the first answer. */
  activity: Activity | null;
};

const ActivityContext = createContext<ActivityContextValue | null>(null);

/** Holds what was blocked lately. It stays in memory and is read again when the window is used. */
export const ActivityProvider: FC<{ children: ReactNode }> = ({ children }) => {
  const { isPractice, overview } = useProfiles();
  const [system, setSystem] = useState<Activity | null>(null);
  const generation = useRef(0);

  const refresh = useCallback(async () => {
    const request = ++generation.current;
    try {
      const current = await api.activity();
      if (generation.current === request) setSystem(current);
    } catch (error) {
      if (generation.current !== request) return;
      setSystem({ blocked: null, log_problem: "activity_unavailable", restart: [] });
      log("warn", "web.activity.load.failed", { error: failureText(error) });
    }
  }, []);

  // Changed rules can solve what was blocked.
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new overview means a change
  useEffect(() => {
    if (isPractice) return;
    refresh();
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, [refresh, isPractice, overview]);

  const value = useMemo(
    () => ({ activity: isPractice && overview ? practiceActivity(overview) : system }),
    [isPractice, overview, system]
  );
  return <ActivityContext.Provider value={value}>{children}</ActivityContext.Provider>;
};

export function useActivity(): ActivityContextValue {
  const value = useContext(ActivityContext);
  if (!value) {
    throw new Error("useActivity needs an ActivityProvider");
  }
  return value;
}
