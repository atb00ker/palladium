// The window's commands (`apps/dca/src/commands.rs`). Every check runs again in the engine and,
// for a change, in the root helper.
import { Channel, invoke } from "@tauri-apps/api/core";

/** A rule as the engine reads it: its kind and the fields of that kind (`docs/palladiumctl.md`). */
export type Rule = { kind: string; [field: string]: string | number | boolean };

/** Whether the limits of an app count: `watch` only logs what they would block. */
export type Mode = "enforce" | "watch" | "off";

/** `inactive` when the kernel does something else than what is saved. */
export type Status = "on" | "watching" | "off" | "inactive" | "unknown";

export type ProfileDeclaration = {
  label: string;
  attachments: string[];
  status: Status;
  text: string;
};

export type Profile = {
  filename: string;
  name: string;
  rules: Rule[];
  revision: string;
  /** Why the profile cannot be edited. */
  problem: string | null;
  /** Rules outside Palladium, in plain language. */
  existing: string[];
  sources: string;
  declarations?: ProfileDeclaration[];
  /** The program, when Palladium added this profile. */
  app: string | null;
  /** Missing when the profile cannot be edited. */
  status: Status | null;
};

export type Origin = "user" | "system";

/** An application without a profile that limits it. */
export type Application = {
  name: string;
  path: string;
  origin: Origin;
  icon?: string;
  desktop_id?: string;
};

export type Subject = {
  icon?: string;
  desktop_id?: string;
  /** The name in the desktop's menu. */
  name: string | null;
  path: string | null;
  origin: Origin;
  /** False when the profile allows everything or its program is not installed. */
  is_limiting: boolean;
};

export type AbstractionSource = {
  text: string;
  includes: string[];
  users: { filename: string; label: string }[];
};

export type RuleSet = { name: string; is_default: boolean; rules: Rule[] };

export type StoredSet = RuleSet & { filename: string; revision: string };

export type SetProblem = {
  filename: string;
  name: string | null;
  missing: boolean;
  reason: string;
  profiles: string[];
};

export type OrphanRules = { filename: string; rules: Rule[]; suggested_profiles: string[] };

export type Coverage = { category: string; is_supported: boolean };

export type SetupStep = "kernel" | "tools" | "service" | "helper";

/** What has to be in place before rules have an effect, in the order to go through it. */
export type Setup = {
  checks: { step: SetupStep; is_done: boolean }[];
  family: "debian" | "arch" | "suse" | "other";
  has_selinux: boolean;
  helper_problem?: string | null;
};

export type Overview = {
  profiles: Profile[];
  /** Why no change can be applied on this machine. */
  problem: string | null;
  /** Missing when the kernel does not say what it enforces. */
  coverage: Coverage[] | null;
  abstractions: string[];
  applications: { unprotected: Application[]; subjects: Record<string, Subject> };
  sets: StoredSet[];
  set_users: Record<string, string[]>;
  set_problems: SetProblem[];
  orphan_rules: OrphanRules[];
  home: string | null;
  setup: Setup;
};

export type Review = { title: string; effect: string; impact: "standard" | "high" };

export type Preview = { policy: string; rules: Review[] };

export type Request = {
  filename: string;
  revision: string;
  rules: Rule[];
  set_revisions: Record<string, string>;
  accept_high_impact: boolean;
};

export type Addition = {
  paths: string[];
  rules: Rule[];
  set_revisions: Record<string, string>;
  accept_high_impact: boolean;
};

export type SavedSet = { set: RuleSet; revision: string | null; accept_high_impact: boolean };

export type Switch = {
  filename: string;
  revision: string;
  mode: Mode;
  accept_high_impact: boolean;
};

type Removal = { filename: string; revision: string };

/** What the root helper can do. */
export type FragmentTarget =
  { profile: { filename: string; label: string } } | { shared: { name: string } };
export type CapabilityAccess = "allow" | "block";
export type CapabilityEdit = { index: number; access: CapabilityAccess | null };
export type Fragment = {
  revision: string;
  rules: Rule[];
  paths: { path: string; owner: boolean; access: string }[];
  capabilities: { name: string; access: CapabilityAccess }[];
  statements?: { title: string; access: CapabilityAccess }[];
  sources?: { rules: string[]; paths: string[]; capabilities: string[]; statements?: string[] };
  choices: { access: string; title: string }[];
};
export type FragmentEdit = {
  target: FragmentTarget;
  revision: string;
  rules: Rule[];
  paths: { index: number; access: string | null }[];
  capabilities: CapabilityEdit[];
  statements?: CapabilityEdit[];
  accept_high_impact: boolean;
};
export type FragmentPreview = {
  confirmations: number;
  files: { name: string; before: string; after: string }[];
  users: { filename: string; label: string; mode: Mode }[];
};

export type FragmentSource = { revision: string; text: string };
export type FragmentSourceDraft = FragmentSource & { target: FragmentTarget };
type FragmentSourceEdit = {
  target: FragmentTarget;
  revision: string;
  capabilities: CapabilityEdit[];
  paths?: { index: number; access: string | null }[];
  statements?: CapabilityEdit[];
  appended_paths?: string;
  review: string;
  confirmed: boolean;
};
export type FragmentSourceReview = { edit: FragmentSourceEdit; preview: FragmentPreview };

export type Change =
  | { fragment: FragmentEdit }
  | { source: FragmentSourceEdit }
  | { edit: Request }
  | { add: Addition }
  | { remove: Removal }
  | { save_set: SavedSet }
  | { remove_set: Removal }
  | { switch: Switch };

export type ReviewedRule = { rule: Rule; review: Review };

/** Rules to add and to take out together. */
export type Fix = { add: ReviewedRule[]; remove: ReviewedRule[] };

/** One kind of attempt of one app, however often it happened. */
export type Blocked = {
  /** Missing when Palladium knows no file for the profile. */
  filename: string | null;
  profile: string;
  /** What the program calls itself. */
  program: string;
  kind: string;
  /** Follows "tried to". */
  title: string;
  count: number;
  /** Milliseconds since 1970. */
  last: number;
  /** Whether it happened anyway, because the app was only watched. */
  was_allowed: boolean;
  /** What decided against it: the rules the app came with, an own rule or a rule set. */
  cause: { by: "profile" } | { by: "rule" } | { by: "set"; name: string; filename: string };
  /** Changes that would allow it, the smallest first. */
  fixes: Fix[];
  note: string | null;
};

export type LogProblem =
  "journal_unavailable" | "journal_unreadable" | "audit_log_separate" | "activity_unavailable";

export type Activity = {
  /** The attempts of the last day. Missing when the journal could not be read. */
  blocked: Blocked[] | null;
  log_problem: LogProblem | null;
  timeline?: { start: number; blocked: number; observed: number }[] | null;
  /** The profile files of apps that started before their rules did. */
  restart: string[];
};

/** A change that an AI asks for. It waits until a person applies or dismisses it. */
export type Proposal = {
  id: string;
  /** The program that asked, by its own account. */
  source: string;
  reason: string;
  change: Change;
  title: string;
  added: ReviewedRule[];
  removed: ReviewedRule[];
  /** The apps that follow a changed rule set. */
  reaches: string[];
  /** Why it cannot be applied any more. */
  problem: string | null;
};

export type ProviderId = "anthropic" | "openai" | "gemini" | "openrouter" | "ollama" | "custom";

export type AssistantSettings = { provider: ProviderId; model: string; address?: string };

export type AssistantStatus = {
  settings: AssistantSettings | null;
  has_key: boolean;
  /** Whether the key outlives this window. */
  is_key_saved: boolean;
};

export type PathKind = "file" | "folder";

type Failure = { is_cancelled: boolean; message: string };

function isFailure(error: unknown): error is Failure {
  return typeof error === "object" && error !== null && "message" in error;
}

/** The person-facing text of a failed command. */
export function failureText(error: unknown): string {
  return isFailure(error) ? error.message : String(error);
}

export function isCancelled(error: unknown): boolean {
  return isFailure(error) && error.is_cancelled;
}

export const api = {
  fragment: (target: FragmentTarget) => invoke<Fragment>("fragment", { target }),
  previewFragment: (edit: FragmentEdit) => invoke<FragmentPreview>("preview_fragment", { edit }),
  fragmentSource: (target: FragmentTarget) => invoke<FragmentSource>("fragment_source", { target }),
  previewFragmentSource: (draft: FragmentSourceDraft) =>
    invoke<FragmentSourceReview>("preview_fragment_source", { draft }),
  abstraction: (name: string) => invoke<AbstractionSource>("abstraction", { name }),
  overview: () => invoke<Overview>("overview"),
  activity: () => invoke<Activity>("activity"),
  review: (rules: Rule[]) => invoke<Preview>("review", { rules }),
  check: (request: Request) => invoke<void>("check", { request }),
  authorization: (change: Change) => invoke<string>("authorization", { change }),
  apply: (request: Request, summary: string) => invoke<Profile>("apply", { request, summary }),
  checkAddition: (addition: Addition) => invoke<void>("check_addition", { addition }),
  checkSet: (saved: SavedSet) => invoke<void>("check_set", { saved }),
  checkSwitch: (request: Switch) => invoke<void>("check_switch", { switch: request }),
  change: (change: Change, summary: string) => invoke<void>("change", { change, summary }),
  proposals: () => invoke<Proposal[]>("proposals"),
  dismissProposal: (id: string) => invoke<void>("dismiss_proposal", { id }),
  assistantStatus: () => invoke<AssistantStatus>("assistant_status"),
  configureAssistant: (settings: AssistantSettings, key: string | null) =>
    invoke<AssistantStatus>("configure_assistant", { settings, key }),
  forgetAssistant: () => invoke<AssistantStatus>("forget_assistant"),
  assistantModels: (settings: AssistantSettings, key: string | null) =>
    invoke<string[]>("assistant_models", { settings, key }),
  /** Answers a question. `onStep` hears what the assistant looks at. */
  askAssistant: (question: string, onStep: (step: string) => void) => {
    const steps = new Channel<string>();
    steps.onmessage = onStep;
    return invoke<string>("ask_assistant", { question, steps });
  },
  stopAssistant: () => invoke<void>("stop_assistant"),
  resetAssistant: () => invoke<void>("reset_assistant"),
  pick: (kind: PathKind) => invoke<string | null>("pick", { kind }),
  /** The path behind any links. Nothing when there is no file. */
  resolve: (path: string) => invoke<string | null>("resolve", { path }),
  pathKind: (path: string) => invoke<PathKind | null>("path_kind", { path }),
};
