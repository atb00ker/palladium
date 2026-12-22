import { api, failureText, type Overview, type Profile, type Rule } from "@web/api";
import { log } from "@web/logging";
import { PRACTICE } from "@web/rules/practice";
import { type Drafts, removeDraft, replaceProfile, updateDraft } from "@web/state/drafts";
import {
  createContext,
  type FC,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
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
  drafts: Drafts;
  refresh: () => Promise<void>;
  saveDraft: (profile: Profile, rules: Rule[]) => void;
  discardDraft: (filename: string) => void;
  /** Applies the draft of a profile. Rejects with the engine's reason. */
  applyDraft: (profile: Profile, acceptHighImpact: boolean) => Promise<void>;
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
  const [systemDrafts, setSystemDrafts] = useState<Drafts>({});
  const [isLoading, setLoading] = useState(true);
  const [isApplying, setApplying] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setSystemOverview(await api.overview());
      setFailure(null);
    } catch (error) {
      log("warn", "web.profiles.load.failed", { error: failureText(error) });
      setFailure(failureText(error));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const overview = isPractice ? practice : system;
  const drafts = isPractice ? practiceDrafts : systemDrafts;
  const setDrafts = isPractice ? setPracticeDrafts : setSystemDrafts;

  const value = useMemo<ProfilesContextValue>(() => {
    const applyDraft = async (profile: Profile, acceptHighImpact: boolean) => {
      const draft = drafts[profile.filename];
      if (!draft) return;
      setApplying(true);
      try {
        const applied = isPractice
          ? { ...profile, rules: draft.rules }
          : await api.apply({
              filename: profile.filename,
              revision: draft.revision,
              rules: draft.rules,
              accept_high_impact: acceptHighImpact,
            });
        if (isPractice) {
          setPracticeOverview((current) => replaceProfile(current, applied));
        } else {
          setSystemOverview((current) => current && replaceProfile(current, applied));
        }
        setDrafts((current) => removeDraft(current, profile.filename));
      } finally {
        setApplying(false);
      }
    };
    return {
      isPractice,
      setPractice,
      overview,
      isLoading: isLoading && !isPractice,
      failure: isPractice ? null : failure,
      drafts,
      refresh,
      saveDraft: (profile, rules) => setDrafts((current) => updateDraft(current, profile, rules)),
      discardDraft: (filename) => setDrafts((current) => removeDraft(current, filename)),
      applyDraft,
      hasPendingWork: isApplying || Object.keys(systemDrafts).length > 0,
      isApplying,
    };
  }, [
    isPractice,
    overview,
    isLoading,
    failure,
    drafts,
    systemDrafts,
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
