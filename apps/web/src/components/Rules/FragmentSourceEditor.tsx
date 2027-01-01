import {
  api,
  type FragmentSource,
  type FragmentSourceReview,
  type FragmentTarget,
  failureText,
} from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { AuthorizationStatus } from "@web/components/Limits/AuthorizationStatus";
import { AffectedProfiles, ReviewFragmentFiles } from "@web/components/Rules/ReviewFragmentFiles";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useState } from "react";

type Props = { target: FragmentTarget; onApplied?: () => void };

export function FragmentSourceEditor({ target, onApplied }: Props) {
  const { isPractice, isApplying } = useProfiles();
  const [document, setDocument] = useState<FragmentSource>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  if (isPractice) return null;

  async function open() {
    setError("");
    setLoading(true);
    try {
      setDocument(await api.fragmentSource(target));
    } catch (reason) {
      setError(failureText(reason));
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <Button variant="white" disabled={loading || isApplying} onClick={open}>
        {loading ? "Reading Source…" : "Edit Source"}
      </Button>
      {error && <Notice kind="warning">{error}</Notice>}
      {document && (
        <SourceDialog
          target={target}
          document={document}
          onClose={() => setDocument(undefined)}
          onApplied={() => {
            setDocument(undefined);
            onApplied?.();
          }}
        />
      )}
    </>
  );
}

function SourceDialog({
  target,
  document,
  onClose,
  onApplied,
}: {
  target: FragmentTarget;
  document: FragmentSource;
  onClose: () => void;
  onApplied: () => void;
}) {
  const { applyChange, isApplying } = useProfiles();
  const original = document.text.replaceAll("\r\n", "\n");
  const [text, setText] = useState(original);
  const [review, setReview] = useState<FragmentSourceReview>();
  const [accepted, setAccepted] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState("");
  const busy = checking || isApplying;

  async function check() {
    setError("");
    setChecking(true);
    try {
      const draft = document.text.includes("\r\n") ? text.replaceAll("\n", "\r\n") : text;
      setReview(
        await api.previewFragmentSource({ target, revision: document.revision, text: draft })
      );
    } catch (reason) {
      setError(failureText(reason));
    } finally {
      setChecking(false);
    }
  }

  async function apply() {
    if (!review || !accepted) return;
    setError("");
    try {
      await applyChange({ source: { ...review.edit, confirmed: true } });
      onApplied();
    } catch (reason) {
      setError(failureText(reason));
    }
  }

  return (
    <Dialog
      title={review ? "Review Source Changes" : "Edit AppArmor Source"}
      className="max-w-3xl"
      isLocked={busy}
      onClose={onClose}
      footer={
        <>
          {isApplying && <AuthorizationStatus />}
          <Button
            variant="white"
            disabled={busy}
            onClick={() => {
              if (review) {
                setReview(undefined);
                setAccepted(false);
                setError("");
              } else onClose();
            }}
          >
            {review ? "Back to Source" : "Cancel"}
          </Button>
          {review ? (
            <Button disabled={busy || !accepted} onClick={apply}>
              Apply Changes
            </Button>
          ) : (
            <Button disabled={busy || text === original} onClick={check}>
              {checking ? "Checking…" : "Review Changes"}
            </Button>
          )}
        </>
      }
    >
      {review ? (
        <>
          <AffectedProfiles users={review.preview.users} />
          <ReviewFragmentFiles files={review.preview.files} expanded />
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={accepted}
              disabled={busy}
              onChange={(event) => setAccepted(event.target.checked)}
            />
            I confirm these AppArmor source changes.
          </label>
        </>
      ) : (
        <>
          <p className="hint">
            {"shared" in target ? (
              <>
                Edit or remove supported path and capability statements. Changed path permissions
                use explicit <code>allow</code> or <code>deny</code>. Keep paths and comments
                intact.
              </>
            ) : (
              <>
                Edit or remove existing capability statements. Add <code>audit deny</code> to block
                a capability. Keep comments and other lines intact.
              </>
            )}
          </p>
          <textarea
            aria-label="AppArmor Source"
            className="field min-h-60 w-full resize-y font-mono text-sm"
            value={text}
            disabled={busy}
            spellCheck={false}
            wrap="off"
            onChange={(event) => {
              setText(event.target.value);
              setError("");
            }}
          />
        </>
      )}
      {error && <Notice kind="error">{error}</Notice>}
    </Dialog>
  );
}
