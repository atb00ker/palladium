import { ContainerPanel } from "@web/components/Firewall/ContainerPanel";
import { FirewallPage } from "@web/components/Firewall/FirewallPage";
import { useProfiles } from "@web/state/ProfilesProvider";

export default function LinuxFirewallPage() {
  const { overview, isPractice } = useProfiles();
  const names = new Map<string, string>();
  for (const app of overview?.applications.unprotected ?? []) {
    names.set(app.desktop_id ?? app.path, app.name);
  }
  for (const app of Object.values(overview?.applications.subjects ?? {})) {
    const id = app.desktop_id ?? app.path;
    if (id) names.set(id, app.name || id);
  }
  return (
    <FirewallPage applications={names} containers={isPractice ? undefined : <ContainerPanel />} />
  );
}
