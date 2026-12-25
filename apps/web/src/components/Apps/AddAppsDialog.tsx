import { type Application, api, failureText, isCancelled, type Overview } from "@web/api";
import { AppChecklist } from "@web/components/Apps/AppChecklist";
import { AppLink } from "@web/components/Apps/AppLink";
import { type OriginChoice, OriginFilter } from "@web/components/Apps/OriginFilter";
import { StartingRules } from "@web/components/Apps/StartingRules";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { AuthorizationStatus } from "@web/components/Limits/AuthorizationStatus";
import { ImpactConfirmation } from "@web/components/Rules/ImpactConfirmation";
import { appPath } from "@web/routes/path";
import { selectedSetRevisions } from "@web/rules/changes";
import { baseName, profilePath } from "@web/rules/names";
import { practiceProfile } from "@web/rules/practice";
import { useAppGroups } from "@web/state/AppGroups";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useImpactAcceptance } from "@web/state/useImpactAcceptance";
import { usePreview } from "@web/state/usePreview";
import { type FC, type SyntheticEvent, useId, useState } from "react";
import { useNavigate } from "react-router-dom";

type AddAppsDialogProps = {
  overview: Overview;
  /** The programs picked before the dialog opened. */
  chosen: string[];
  onClose: () => void;
};

/** Picks programs from the menu or by path, and the rule sets they start with. */
export const AddAppsDialog: FC<AddAppsDialogProps> = ({ overview, chosen: initial, onClose }) => {
  const { addApps, isApplying, isPractice } = useProfiles();
  const groups = useAppGroups();
  const [showConfigured, setShowConfigured] = useState(false);
  const [chosen, setChosen] = useState(initial);
  const [extra, setExtra] = useState<Application[]>([]);
  const [path, setPath] = useState("");
  const [origin, setOrigin] = useState<OriginChoice>(() => (initial.length ? "all" : "user"));
  const [sets, setSets] = useState(
    overview.sets.filter((set) => set.is_default).map((set) => set.name)
  );
  const [problem, setProblem] = useState<{ isCancelled: boolean; text: string } | null>(null);
  const navigate = useNavigate();
  const id = useId();

  const rules = sets.map((name) => ({ kind: "set", name }));
  const revisions = selectedSetRevisions(rules, overview.sets);
  const { preview } = usePreview(rules, JSON.stringify(revisions));
  const impactful = sets.filter((_, index) => preview?.rules[index]?.impact === "high");
  const highImpact = impactful.length;
  const { isAccepted, setAccepted } = useImpactAcceptance(
    preview && JSON.stringify(impactful.map((name) => [name, revisions[name]]).sort())
  );
  const isReady = chosen.length > 0 && !isApplying && !!preview && (highImpact === 0 || isAccepted);

  const known = [...extra, ...overview.applications.unprotected];
  const shown = [
    ...known.filter((item) => initial.includes(item.path)),
    ...known.filter((item) => !initial.includes(item.path)),
  ].filter((item) => extra.includes(item) || origin === "all" || item.origin === origin);
  const fail = (error: unknown) =>
    setProblem({ isCancelled: isCancelled(error), text: failureText(error) });

  const include = (program: string) => {
    setProblem(null);
    if (!known.some((item) => item.path === program)) {
      setExtra([{ name: baseName(program), path: program, origin: "user" }, ...extra]);
    }
    if (!chosen.includes(program)) setChosen([...chosen, program]);
    setPath("");
  };

  const addPath = async (event: SyntheticEvent) => {
    event.preventDefault();
    const typed = path.trim();
    if (!typed) return;
    try {
      const program = isPractice ? typed : await api.resolve(typed);
      if (program === null) {
        setProblem({ isCancelled: false, text: `There is no program at ${typed}.` });
      } else {
        include(program);
      }
    } catch (error) {
      fail(error);
    }
  };

  const browse = async () => {
    try {
      const picked = await api.pick("file");
      if (picked !== null) include(picked);
    } catch (error) {
      fail(error);
    }
  };

  const save = async () => {
    setProblem(null);
    const addition = {
      paths: chosen,
      rules,
      set_revisions: revisions,
      accept_high_impact: isAccepted,
    };
    try {
      if (!isPractice) await api.checkAddition(addition);
      await addApps(addition);
      onClose();
      const [only] = chosen;
      if (chosen.length === 1 && only && isPractice) {
        navigate(appPath(practiceProfile(only, []).filename));
      }
    } catch (error) {
      fail(error);
    }
  };

  return (
    <Dialog
      title="Add Applications"
      details="Adding an application creates an AppArmor profile. Rules you add can limit what the application does."
      isLocked={isApplying}
      onClose={onClose}
      className="max-w-2xl"
      footer={
        <>
          {isApplying ? (
            <AuthorizationStatus />
          ) : (
            <p role="status" className="hint mr-auto">
              {chosen.length} chosen
            </p>
          )}
          <Button variant="white" onClick={onClose} disabled={isApplying}>
            Cancel
          </Button>
          <Button onClick={save} disabled={!isReady}>
            {chosen.length > 1 ? `Add ${chosen.length} Applications` : "Add Application"}
          </Button>
        </>
      }
    >
      <form onSubmit={addPath} className="flex flex-col gap-1.5">
        <label htmlFor={id} className="font-medium text-sm">
          Any Program or AppImage
        </label>
        <div className="flex gap-2">
          <input
            id={id}
            type="text"
            className="field"
            spellCheck={false}
            autoComplete="off"
            placeholder="/home/you/Apps/Example.AppImage"
            value={path}
            onChange={(event) => setPath(event.target.value)}
          />
          {path.trim() ? (
            <Button type="submit" variant="white" className="shrink-0">
              Choose
            </Button>
          ) : (
            <Button variant="white" className="shrink-0" onClick={browse}>
              Browse
            </Button>
          )}
        </div>
      </form>
      <section aria-label="Installed Applications" className="flex flex-col gap-2">
        <div className="flex items-center justify-between gap-3">
          <h3 className="font-medium text-sm">Installed Applications</h3>
          <div className="w-52">
            <OriginFilter value={origin} onChange={setOrigin} />
          </div>
        </div>
        <div className="flex gap-1">
          <button
            type="button"
            className={`nav-link ${!showConfigured ? "nav-link-active" : ""}`}
            aria-pressed={!showConfigured}
            onClick={() => setShowConfigured(false)}
          >
            Without Rules
          </button>
          <button
            type="button"
            className={`nav-link ${showConfigured ? "nav-link-active" : ""}`}
            aria-pressed={showConfigured}
            onClick={() => setShowConfigured(true)}
          >
            All Applications
          </button>
        </div>
        {shown.length > 0 ? (
          <div className="max-h-56 overflow-y-auto">
            <AppChecklist
              label="Installed Applications"
              applications={shown}
              chosen={chosen}
              onChange={setChosen}
            />
          </div>
        ) : (
          <p className="hint">No applications without rules in this group.</p>
        )}
        {showConfigured && (
          <ul aria-label="Applications With Rules" className="row-list max-h-40 overflow-auto">
            {overview.profiles
              .filter((profile) => origin === "all" || groups.group(overview, profile) === origin)
              .map((profile) => (
                <li key={profile.filename}>
                  <AppLink
                    onOpen={onClose}
                    filename={profile.filename}
                    title={groups.title(overview, profile)}
                    programPath={profilePath(overview, profile)}
                    status={profile.status}
                    hasChanges={false}
                    isReadOnly={Boolean(profile.problem && !profile.declarations?.length)}
                    icon={
                      groups.icon(profile) ?? overview.applications.subjects[profile.filename]?.icon
                    }
                  />
                </li>
              ))}
          </ul>
        )}
      </section>
      <StartingRules sets={overview.sets} chosen={sets} onChange={setSets} onLeave={onClose} />
      {highImpact > 0 && (
        <ImpactConfirmation
          count={highImpact}
          isAccepted={isAccepted}
          isDisabled={isApplying}
          onChange={setAccepted}
        />
      )}
      {problem && (
        <Notice kind={problem.isCancelled ? "info" : "error"}>
          <p>{problem.text}</p>
        </Notice>
      )}
    </Dialog>
  );
};
