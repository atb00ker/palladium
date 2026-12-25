import type { Rule, RuleSet } from "@web/api";

const PRIVATE_FOLDERS = [".ssh", ".gnupg", ".password-store", ".local/share/keyrings"];

export type Template = { id: string; description: string; set: RuleSet };

/** Starting points for a new rule set. */
export function templates(home: string | null): Template[] {
  const privateFiles: Rule[] = home
    ? PRIVATE_FOLDERS.map((name) => ({
        kind: "folder",
        path: `${home}/${name}`,
        access: "block",
      }))
    : [];
  return [
    {
      id: "default",
      description:
        "Keeps applications away from your keys and saved passwords. New applications start with it.",
      set: { name: "Default Rules", is_default: true, rules: privateFiles },
    },
    {
      id: "offline",
      description: "For applications that should never reach the internet.",
      set: {
        name: "No Internet",
        is_default: false,
        rules: [{ kind: "network", access: "block" }],
      },
    },
    {
      id: "documents",
      description: "Applications can open your documents but not change or delete them.",
      set: {
        name: "Protected Documents",
        is_default: false,
        rules: home ? [{ kind: "folder", path: `${home}/Documents`, access: "readonly" }] : [],
      },
    },
    {
      id: "empty",
      description: "Start without rules and add your own.",
      set: { name: "", is_default: false, rules: [] },
    },
  ];
}
