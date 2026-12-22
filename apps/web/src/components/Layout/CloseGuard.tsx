import { getCurrentWindow } from "@tauri-apps/api/window";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { log } from "@web/logging";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useEffect, useState } from "react";

/** Asks before closing the window loses pending changes. Waits for a change being applied. */
export const CloseGuard: FC = () => {
  const { hasPendingWork, isApplying } = useProfiles();
  const [isAsking, setAsking] = useState(false);

  useEffect(() => {
    if (!hasPendingWork) return;
    const listening = getCurrentWindow().onCloseRequested((event) => {
      event.preventDefault();
      if (!isApplying) setAsking(true);
    });
    listening.catch((error) => log("warn", "web.window.listen.failed", { error: String(error) }));
    return () => {
      listening.then((stop) => stop()).catch(() => undefined);
    };
  }, [hasPendingWork, isApplying]);

  if (!isAsking) return null;
  return (
    <ConfirmDialog
      title="Discard Pending Changes?"
      description="Closing Palladium discards the changes you have not applied."
      action="Discard and Close"
      onClose={() => setAsking(false)}
      onConfirm={() => getCurrentWindow().destroy()}
    />
  );
};
