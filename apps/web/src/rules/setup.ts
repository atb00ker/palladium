import type { Setup, SetupStep } from "@web/api";

type Family = Setup["family"];

type Help = {
  done: string;
  missing: string;
  text: string;
  command: (family: Family) => string | null;
};

const BOOT_OPTIONS: Record<Family, string> = {
  debian: "apparmor=1 security=apparmor",
  arch: "lsm=landlock,lockdown,yama,integrity,apparmor,bpf",
  suse: "security=apparmor",
  other: "apparmor=1 security=apparmor",
};

const INSTALL: Record<Family, string | null> = {
  debian: "sudo apt install apparmor",
  arch: "sudo pacman -S apparmor",
  suse: "sudo zypper install apparmor-parser apparmor-profiles",
  other: null,
};

const HELP: Record<SetupStep, Help> = {
  kernel: {
    done: "AppArmor Is On",
    missing: "AppArmor Is Off",
    text: "Your system starts without AppArmor. Add these start options to your boot loader the way your distribution describes, then restart the machine.",
    command: (family) => BOOT_OPTIONS[family],
  },
  tools: {
    done: "The AppArmor Tools Are Installed",
    missing: "The AppArmor Tools Are Missing",
    text: "Install the AppArmor package of your distribution. It brings the program that loads rules.",
    command: (family) => INSTALL[family],
  },
  service: {
    done: "Rules Load at Startup",
    missing: "Rules Do Not Load at Startup",
    text: "Without this service your rules are gone after a restart. This turns it on, now and for every start.",
    command: () => "sudo systemctl enable --now apparmor.service",
  },
  helper: {
    done: "Palladium Can Ask for Your Password",
    missing: "Palladium Cannot Ask for Your Password",
    text: "Changes go through a small helper that asks for an administrator password. The Palladium package brings it. For the AppImage or the Flatpak, install the palladium-helper package that matches this application. All of them need polkit.",
    command: () => null,
  },
};

export function setupSteps({ checks, family, helper_problem }: Setup) {
  return checks.map((check) => {
    const { done, missing, text, command } = HELP[check.step];
    return {
      ...check,
      title: check.is_done ? done : missing,
      text: check.step === "helper" ? (helper_problem ?? text) : text,
      command: command(family),
    };
  });
}
