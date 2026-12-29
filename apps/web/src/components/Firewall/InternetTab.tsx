import type { Subject } from "@web/api";
import { FirewallStatus } from "@web/components/Firewall/FirewallStatus";
import RuleEditor from "@web/components/Firewall/RuleEditor";
import { useFirewall } from "@web/state/FirewallProvider";

export default function InternetTab({
  subject,
  program,
  name,
}: {
  subject?: Subject;
  program: string | null;
  name: string;
}) {
  const { snapshot } = useFirewall();
  const path = subject?.path ?? program;
  const preferred = subject?.desktop_id ?? path;
  const rule =
    snapshot?.rules.find((entry) => entry.app === preferred) ??
    snapshot?.rules.find((entry) => entry.app === path);
  const app = rule?.app ?? preferred;
  return (
    <div className="page-body">
      <FirewallStatus controls />
      {app && snapshot?.status.kind === "available" && (
        <RuleEditor key={JSON.stringify([app, rule])} app={app} name={name} rule={rule} />
      )}
      {!app && <p className="hint">No installed application could be matched to this profile.</p>}
    </div>
  );
}
