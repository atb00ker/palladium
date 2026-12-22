import { Notice } from "@web/components/Layout/Notice";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { InfoButton } from "@web/components/Learn/InfoButton";
import { CHOICES } from "@web/rules/choices";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";
import { LuCheck, LuMinus } from "react-icons/lu";

const HELP = [
  {
    title: "AppArmor Is Unavailable",
    text: "Some distributions, such as Fedora, use SELinux instead. On others AppArmor has to be turned on in the boot settings. Follow your distribution's guide. Palladium never changes boot or service settings.",
    command: "sudo aa-status",
  },
  {
    title: "An App Is Not Listed",
    text: "Choose the plus next to Apps and pick it, or give the path of its program. Snap and Flatpak apps have a sandbox of their own and are not listed. To see which rules a running program follows, read its label.",
    command: "cat /proc/PID/attr/apparmor/current",
  },
  {
    title: "An App Is Read Only",
    text: "Its rules came from your system in a form Palladium does not change: turned off, only logging, or without a place for your own rules.",
    command: "sudo aa-status",
  },
  {
    title: "An App Still Cannot Open Something",
    text: "Repeat the action, then read what AppArmor refused. The log names the profile, the operation and the path. Log lines can contain private paths. If nothing shows up, check ordinary file permissions.",
    command: 'sudo journalctl -k --since "5 minutes ago" | grep apparmor=',
  },
];

const SystemPage: FC = () => {
  const { overview, isPractice, isLoading } = useProfiles();
  const isSupported = (category: string) =>
    overview?.coverage?.find((item) => item.category === category)?.is_supported ?? false;

  return (
    <div className="page-body">
      <PageTitle page="This Machine" />
      <h1 className="font-semibold text-xl">This Machine</h1>
      {overview?.problem && (
        <Notice kind="warning" title="Changes Cannot Be Applied">
          <p>{overview.problem}</p>
        </Notice>
      )}
      {overview && !overview.problem && !isPractice && (
        <Notice kind="success">AppArmor is on, and Palladium can apply changes.</Notice>
      )}
      <section aria-labelledby="coverage" className="flex flex-col gap-3">
        <h2 id="coverage" className="font-semibold">
          What Your System Can Enforce
        </h2>
        {isPractice && <p className="hint">Practice Mode shows every kind of rule.</p>}
        {overview?.coverage ? (
          <ul className="grid gap-x-8 gap-y-1 sm:grid-cols-2 xl:grid-cols-3">
            {CHOICES.filter((choice) => choice.category !== null).map((choice) => {
              const isEnforced = isSupported(choice.category ?? "");
              const Icon = isEnforced ? LuCheck : LuMinus;
              return (
                <li key={choice.label} className="flex items-center gap-2 text-sm">
                  <Icon
                    aria-hidden
                    className={`size-4 ${isEnforced ? "text-green-600 dark:text-green-400" : "text-slate-400"}`}
                  />
                  {choice.label}
                  <InfoButton topic={choice.label} />
                  {!isEnforced && <span className="hint">Not enforced</span>}
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="hint">
            {isLoading
              ? "Reading the kernel's features."
              : "The kernel does not report any AppArmor features."}
          </p>
        )}
      </section>
      <section aria-labelledby="help" className="flex flex-col gap-3">
        <h2 id="help" className="font-semibold">
          When Something Does Not Work
        </h2>
        <ul className="row-list">
          {HELP.map((item) => (
            <li key={item.title} className="flex flex-col items-start gap-2 px-4 py-4">
              <h3 className="font-medium text-sm">{item.title}</h3>
              <p className="hint max-w-2xl">{item.text}</p>
              <code className="select-all rounded bg-slate-100 px-2 py-1 font-mono text-xs [overflow-wrap:anywhere] dark:bg-slate-950">
                {item.command}
              </code>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};

export default SystemPage;
