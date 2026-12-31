import { invoke } from "@tauri-apps/api/core";
import { failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { MODES } from "@web/components/Firewall/RuleEditor";
import { Notice } from "@web/components/Layout/Notice";
import { type FirewallMode, useFirewall } from "@web/state/FirewallProvider";
import { useEffect, useId, useState } from "react";

type ImageRule = { mode: FirewallMode; sites: string[] };
type Draft = { revision: string; rule: ImageRule | null };
type Change =
  | { kind: "add" | "edit"; repository: string; rule: ImageRule }
  | { kind: "remove"; repository: string };
type Review = {
  expected_revision: string;
  before: ImageRule | null;
  after: ImageRule | null;
};
type Trial = {
  confirmable: boolean;
  session: string;
  pending: { revision: string; deadline: string };
};

export function ImageRuleEditor({
  repository,
  onClose,
  onUpdate,
}: {
  repository: string | null;
  onClose: () => void;
  onUpdate: () => void;
}) {
  const { change, isBusy, refresh } = useFirewall();
  const { draft, setDraft, name, setName, mode, setMode, sites, setSites, problem, setProblem } =
    useImageRuleDraft(repository);
  const [review, setReview] = useState<{ preview: Review; change: Change } | null>(null);
  const [trial, setTrial] = useState<Trial | null>(null);
  const [working, setWorking] = useState(false);
  const formId = useId();

  useEffect(() => {
    if (!trial) return;
    const delay = Date.parse(trial.pending.deadline) - Date.now();
    if (!Number.isFinite(delay)) return;
    const timeout = window.setTimeout(
      () => {
        setTrial(null);
        setDraft(null);
        setProblem("The confirmation period ended. Reopen the rule to see its saved settings.");
        void refresh();
      },
      Math.max(delay + 1000, 0)
    );
    return () => window.clearTimeout(timeout);
  }, [trial, refresh, setDraft, setProblem]);

  const locked = working || isBusy;
  const usesSites = mode === "limit" || mode === "except";
  const addresses = usesSites ? [...new Set(sites.split(/[\s,]+/).filter(Boolean))] : [];
  const canReview = Boolean(
    draft && name.trim() && (!usesSites || addresses.length > 0) && !locked
  );
  const editing = repository !== null;

  const previewChange = async (edit: Change) => {
    if (!draft || locked) return;
    setWorking(true);
    setProblem(null);
    try {
      const preview = await invoke<Review>("firewall_change", {
        operation: { op: "preview_image_rule", expected_revision: draft.revision, change: edit },
      });
      setReview({ preview, change: edit });
    } catch (error) {
      setProblem(failureText(error));
    } finally {
      setWorking(false);
    }
  };

  const startTrial = async () => {
    if (!review || locked) return;
    setWorking(true);
    setProblem(null);
    try {
      const response = await invoke<Trial>("firewall_change", {
        operation: {
          op: "try_image_rule",
          expected_revision: review.preview.expected_revision,
          change: review.change,
        },
      });
      setTrial(response);
      setReview(null);
      onUpdate();
      await refresh();
    } catch (error) {
      setReview(null);
      setProblem(failureText(error));
    } finally {
      setWorking(false);
    }
  };

  const finish = async (trial: Trial, keep: boolean) => {
    if (locked) return;
    setWorking(true);
    setProblem(null);
    try {
      const done = await change({
        op: "finish_trial",
        session: trial.session,
        revision: trial.pending.revision,
        keep,
      });
      if (done) {
        onUpdate();
        onClose();
      } else {
        setProblem("Could not finish the change. Try again before it expires.");
      }
    } finally {
      setWorking(false);
    }
  };

  if (trial) {
    return (
      <ImageTrialDialog
        confirmable={trial.confirmable}
        locked={locked}
        problem={problem}
        onFinish={(keep) => void finish(trial, keep)}
        onClose={onClose}
      />
    );
  }
  if (review) {
    return (
      <ImageReviewDialog
        repository={review.change.repository}
        preview={review.preview}
        locked={locked}
        onBack={() => setReview(null)}
        onTry={() => void startTrial()}
      />
    );
  }
  return (
    <Dialog
      title={editing ? "Edit Image Rule" : "Add Image Rule"}
      isLocked={locked}
      onClose={onClose}
      footer={
        <>
          {repository && draft?.rule && (
            <Button
              variant="white"
              disabled={locked}
              onClick={() => void previewChange({ kind: "remove", repository })}
            >
              Review Removal
            </Button>
          )}
          <Button variant="white" disabled={locked} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form={formId} disabled={!canReview}>
            Review Change
          </Button>
        </>
      }
    >
      {problem && <Notice kind="error">{problem}</Notice>}
      {draft ? (
        <ImageRuleFields
          id={formId}
          name={name}
          mode={mode}
          sites={sites}
          usesSites={usesSites}
          locked={locked}
          editing={editing}
          onName={setName}
          onMode={setMode}
          onSites={setSites}
          onSubmit={() => {
            if (canReview) {
              void previewChange({
                kind: repository ? "edit" : "add",
                repository: repository ?? name.trim(),
                rule: { mode, sites: addresses },
              });
            }
          }}
        />
      ) : (
        !problem && <p role="status">Loading saved image rules…</p>
      )}
    </Dialog>
  );
}

function ImageTrialDialog({
  confirmable,
  locked,
  problem,
  onFinish,
  onClose,
}: {
  confirmable: boolean;
  locked: boolean;
  problem: string | null;
  onFinish: (keep: boolean) => void;
  onClose: () => void;
}) {
  return (
    <Dialog
      title="Confirm Image Rule"
      isLocked
      onClose={onClose}
      footer={
        <>
          <Button variant="white" disabled={locked} onClick={() => onFinish(false)}>
            Undo
          </Button>
          <Button disabled={locked || !confirmable} onClick={() => onFinish(true)}>
            Keep Change
          </Button>
        </>
      }
    >
      {problem && <Notice kind="error">{problem}</Notice>}
      <p>
        {confirmable
          ? "Keep this change before the confirmation period ends."
          : "Undo this change or wait for the firewall to restore the previous rules."}
      </p>
    </Dialog>
  );
}

function ImageReviewDialog({
  repository,
  preview,
  locked,
  onBack,
  onTry,
}: {
  repository: string;
  preview: Review;
  locked: boolean;
  onBack: () => void;
  onTry: () => void;
}) {
  return (
    <Dialog
      title="Review Image Rule"
      isLocked={locked}
      onClose={onBack}
      footer={
        <>
          <Button variant="white" disabled={locked} onClick={onBack}>
            Back
          </Button>
          <Button disabled={locked} onClick={onTry}>
            Try Change
          </Button>
        </>
      }
    >
      <p className="font-medium [overflow-wrap:anywhere]">{repository}</p>
      <dl className="grid gap-1">
        <dt className="hint">Current Rule</dt>
        <dd className="[overflow-wrap:anywhere]">{ruleLabel(preview.before)}</dd>
        <dt className="hint">Proposed Rule</dt>
        <dd className="[overflow-wrap:anywhere]">{ruleLabel(preview.after)}</dd>
      </dl>
      <p className="hint">Enforcement is currently unavailable for saved image rules.</p>
    </Dialog>
  );
}

function useImageRuleDraft(repository: string | null) {
  const [draft, setDraft] = useState<Draft | null>(null);
  const [name, setName] = useState(repository ?? "");
  const [mode, setMode] = useState<FirewallMode>("allow");
  const [sites, setSites] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => {
    let active = true;
    void invoke<Draft>("firewall_change", {
      operation: { op: "read_image_rule", repository },
    }).then(
      (response) => {
        if (!active) return;
        setDraft(response);
        setMode(response.rule?.mode ?? "allow");
        setSites(response.rule?.sites.join("\n") ?? "");
      },
      (error: unknown) => {
        if (active) setProblem(failureText(error));
      }
    );
    return () => {
      active = false;
    };
  }, [repository]);
  return { draft, setDraft, name, setName, mode, setMode, sites, setSites, problem, setProblem };
}

function ImageRuleFields({
  id,
  name,
  mode,
  sites,
  usesSites,
  locked,
  editing,
  onName,
  onMode,
  onSites,
  onSubmit,
}: {
  id: string;
  name: string;
  mode: FirewallMode;
  sites: string;
  usesSites: boolean;
  locked: boolean;
  editing: boolean;
  onName: (name: string) => void;
  onMode: (mode: FirewallMode) => void;
  onSites: (sites: string) => void;
  onSubmit: () => void;
}) {
  return (
    <form
      id={id}
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
    >
      <label className="flex flex-col gap-1">
        <span className="font-medium">Image Repository</span>
        <input
          className="field"
          value={name}
          placeholder="docker.io/owner/image"
          spellCheck={false}
          autoCapitalize="off"
          maxLength={512}
          required
          readOnly={editing}
          disabled={locked}
          onChange={(event) => onName(event.target.value)}
        />
      </label>
      <label className="flex flex-col gap-1">
        <span className="font-medium">Access</span>
        <select
          className="field"
          value={mode}
          disabled={locked}
          onChange={(event) => onMode(event.target.value as FirewallMode)}
        >
          {Object.entries(MODES).map(([key, label]) => (
            <option key={key} value={key}>
              {label}
            </option>
          ))}
        </select>
      </label>
      {usesSites && (
        <label className="flex flex-col gap-1">
          <span className="font-medium">Sites and IP Ranges</span>
          <textarea
            className="field"
            value={sites}
            rows={4}
            maxLength={8192}
            disabled={locked}
            required
            onChange={(event) => onSites(event.target.value)}
          />
        </label>
      )}
    </form>
  );
}

function ruleLabel(rule: ImageRule | null) {
  return rule ? [MODES[rule.mode], ...rule.sites].join(" · ") : "No Saved Rule";
}
