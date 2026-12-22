import type { Setup } from "@web/api";
import { CommandText } from "@web/components/Layout/CommandText";
import { Notice } from "@web/components/Layout/Notice";
import { setupSteps } from "@web/rules/setup";
import type { FC } from "react";
import { LuCircle, LuCircleCheck } from "react-icons/lu";

/** What has to be in place, with the commands a person can run for the rest. */
export const SetupChecklist: FC<{ setup: Setup }> = ({ setup }) => (
  <section aria-labelledby="setup" className="flex flex-col gap-3">
    <div>
      <h2 id="setup" className="font-semibold">
        Setup
      </h2>
      <p className="hint max-w-2xl">
        Palladium never changes boot or service settings. Where something is missing, you can run
        the command yourself.
      </p>
    </div>
    {setup.has_selinux && (
      <Notice kind="warning" title="This Machine Uses SELinux">
        <p>
          SELinux does the same job as AppArmor, and most distributions run only one of them. Keep
          it unless your distribution supports AppArmor.
        </p>
      </Notice>
    )}
    <ol className="row-list">
      {setupSteps(setup).map(({ step, is_done, title, text, command }) => {
        const Icon = is_done ? LuCircleCheck : LuCircle;
        return (
          <li key={step} className="flex items-start gap-3 px-4 py-3">
            <Icon
              aria-hidden
              className={`mt-0.5 size-4 shrink-0 ${is_done ? "text-green-600 dark:text-green-400" : "text-amber-600 dark:text-amber-400"}`}
            />
            <div className="flex min-w-0 flex-1 flex-col items-start gap-1">
              <h3 className="font-medium text-sm">{title}</h3>
              {!is_done && <p className="hint max-w-2xl">{text}</p>}
              {!is_done && command && <CommandText>{command}</CommandText>}
            </div>
          </li>
        );
      })}
    </ol>
  </section>
);
