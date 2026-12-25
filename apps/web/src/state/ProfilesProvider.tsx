import {
  type Addition,
  api,
  type Change,
  type FragmentEdit,
  failureText,
  type Mode,
  type Overview,
  type Profile,
  type Request,
  type Rule,
  type SavedSet,
  type StoredSet,
} from "@web/api";
import { log } from "@web/logging";
import { switchRequest } from "@web/rules/limits";
import { PRACTICE, protectApps, releaseApp, storeSet, switchLimits } from "@web/rules/practice";
import { type Drafts, removeDraft, replaceProfile, updateDraft } from "@web/state/drafts";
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

type ProfilesContextValue = {
  isPractice: boolean;
  setPractice: (isPractice: boolean) => void;
  /** `null` until the first answer. */
  overview: Overview | null;
  isLoading: boolean;
  /** Why the last refresh failed. */
  failure: string | null;
  authorization: string | null;
  drafts: Drafts;
  fragments: Record<string, FragmentEdit>;
  saveFragment: (key: string, edit?: FragmentEdit) => void;
  refresh: () => Promise<void>;
  saveDraft: (profile: Profile, rules: Rule[]) => void;
  discardDraft: (filename: string) => void;
  /** Applies the draft of a profile. Rejects with the engine's reason. */
  applyDraft: (profile: Profile, request: Request) => Promise<void>;
  /** Gives apps a profile with these rules. Rejects with the engine's reason, as do the others. */
  addApps: (addition: Addition) => Promise<void>;
  removeApp: (profile: Profile) => Promise<void>;
  /** Turns the limits of an app on or off, or only watches it. */
  switchApp: (profile: Profile, mode: Mode) => Promise<void>;
  saveSet: (saved: SavedSet) => Promise<void>;
  removeSet: (set: StoredSet) => Promise<void>;
  /** Makes a change on this machine that a person reviewed elsewhere. */
  applyChange: (change: Change) => Promise<void>;
  /** Whether an installed profile has pending changes or a change is being applied. */
  hasPendingWork: boolean;
  isApplying: boolean;
};

const ProfilesContext = createContext<ProfilesContextValue | null>(null);

/** Holds the profiles and pending changes, apart for practice and for this machine. */
export const ProfilesProvider: FC<{ children: ReactNode }> = ({ children }) => {
  const [isPractice, setPractice] = useState(false);
  const [practice, setPracticeOverview] = useState(PRACTICE);
  const [system, setSystemOverview] = useState<Overview | null>(null);
  const [practiceDrafts, setPracticeDrafts] = useState<Drafts>({});
  const [fragments, setFragments] = useState<Record<string, FragmentEdit>>({});
  const [systemDrafts, setSystemDrafts] = useState<Drafts>({});
  const [isLoading, setLoading] = useState(true);
  const [isApplying, setApplying] = useState(false);
  const [authorization, setAuthorization] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const refreshGeneration = useRef(0);

  const refresh = useCallback(async () => {
    const generation = ++refreshGeneration.current;
    setLoading(true);
    try {
      const current = await api.overview();
      if (generation !== refreshGeneration.current) return;
      setSystemOverview(current);
      setFailure(null);
    } catch (error) {
      if (generation !== refreshGeneration.current) return;
      log("warn", "web.profiles.load.failed", { error: failureText(error) });
      setFailure(failureText(error));
    } finally {
      if (generation === refreshGeneration.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    const refreshOnFocus = () => {
      if (!isApplying && !isPractice) void refresh();
    };
    window.addEventListener("focus", refreshOnFocus);
    return () => window.removeEventListener("focus", refreshOnFocus);
  }, [isApplying, isPractice, refresh]);

  const overview = isPractice ? practice : system;
  const drafts = isPractice ? practiceDrafts : systemDrafts;
  const setDrafts = isPractice ? setPracticeDrafts : setSystemDrafts;

  const value = useMemo<ProfilesContextValue>(() => {
    const startApplying = () => {
      ++refreshGeneration.current;
      setLoading(false);
      setApplying(true);
    };
    const describe = async (change: Change) => {
      const summary = await api.authorization(change);
      setAuthorization(summary);
      return summary;
    };
    const applyDraft = async (profile: Profile, request: Request) => {
      startApplying();
      try {
        const applied = isPractice
          ? { ...profile, rules: request.rules }
          : await api.apply(request, await describe({ edit: request }));
        if (isPractice) {
          setPracticeOverview((current) => replaceProfile(current, applied));
        } else {
          setSystemOverview((current) => current && replaceProfile(current, applied));
        }
        setDrafts((current) => removeDraft(current, profile.filename));
      } finally {
        setAuthorization(null);
        setApplying(false);
      }
    };
    const change = async (request: Change, rehearse: (current: Overview) => Overview) => {
      startApplying();
      try {
        if (isPractice) {
          setPracticeOverview(rehearse);
        } else {
          await api.change(request, await describe(request));
          await refresh();
        }
      } finally {
        setAuthorization(null);
        setApplying(false);
      }
    };
    return {
      isPractice,
      setPractice,
      overview,
      isLoading: isLoading && !isPractice,
      failure: isPractice ? null : failure,
      authorization,
      drafts,
      refresh,
      saveDraft: (profile, rules) => setDrafts((current) => updateDraft(current, profile, rules)),
      discardDraft: (filename) => setDrafts((current) => removeDraft(current, filename)),
      applyDraft,
      addApps: (addition) =>
        change({ add: addition }, (current) =>
          protectApps(current, addition.paths, addition.rules)
        ),
      removeApp: async (profile) => {
        await change(
          { remove: { filename: profile.filename, revision: profile.revision } },
          (current) => releaseApp(current, profile)
        );
        setDrafts((current) => removeDraft(current, profile.filename));
      },
      switchApp: (profile, mode) =>
        change({ switch: switchRequest(profile, mode) }, (current) =>
          switchLimits(current, profile, mode)
        ),
      saveSet: (saved) => change({ save_set: saved }, (current) => storeSet(current, saved.set)),
      removeSet: (set) =>
        change({ remove_set: { filename: set.filename, revision: set.revision } }, (current) => ({
          ...current,
          sets: current.sets.filter((item) => item.filename !== set.filename),
        })),
      applyChange: (request) => change(request, (current) => current),
      fragments,
      saveFragment: (key, edit) =>
        setFragments((current) => {
          const next = { ...current };
          if (edit) next[key] = edit;
          else delete next[key];
          return next;
        }),
      hasPendingWork:
        isApplying || Object.keys(fragments).length > 0 || Object.keys(systemDrafts).length > 0,
      isApplying,
    };
  }, [
    isPractice,
    overview,
    isLoading,
    failure,
    authorization,
    drafts,
    systemDrafts,
    fragments,
    refresh,
    isApplying,
    setDrafts,
  ]);

  return <ProfilesContext.Provider value={value}>{children}</ProfilesContext.Provider>;
};

export function useProfiles(): ProfilesContextValue {
  const value = useContext(ProfilesContext);
  if (!value) {
    throw new Error("useProfiles needs a ProfilesProvider");
  }
  return value;
}
