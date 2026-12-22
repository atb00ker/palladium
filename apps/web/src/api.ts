// The window's commands (`apps/dap/src/commands.rs`). Every check runs again in the engine and,
// for a change, in the root helper.
import { invoke } from "@tauri-apps/api/core";

/** A rule as the engine reads it: its kind and the fields of that kind (`docs/palladiumctl.md`). */
export type Rule = { kind: string; [field: string]: string | number | boolean };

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
  /** The program, when Palladium added this profile. */
  app: string | null;
};

export type Origin = "user" | "system";

/** An application without a profile that limits it. */
export type Application = { name: string; path: string; origin: Origin };

export type Subject = {
  /** The name in the desktop's menu. */
  name: string | null;
  origin: Origin;
  /** False when the profile allows everything or its program is not installed. */
  is_limiting: boolean;
};

export type RuleSet = { name: string; is_default: boolean; rules: Rule[] };

export type StoredSet = RuleSet & { filename: string; revision: string };

export type Coverage = { category: string; is_supported: boolean };

export type Overview = {
  profiles: Profile[];
  /** Why no change can be applied on this machine. */
  problem: string | null;
  /** Missing when the kernel does not say what it enforces. */
  coverage: Coverage[] | null;
  abstractions: string[];
  applications: { unprotected: Application[]; subjects: Record<string, Subject> };
  sets: StoredSet[];
  home: string | null;
};

export type Review = { title: string; effect: string; impact: "standard" | "high" };

export type Preview = { policy: string; rules: Review[] };

export type Request = {
  filename: string;
  revision: string;
  rules: Rule[];
  accept_high_impact: boolean;
};

export type Addition = { paths: string[]; rules: Rule[]; accept_high_impact: boolean };

export type SavedSet = { set: RuleSet; revision: string | null; accept_high_impact: boolean };

type Removal = { filename: string; revision: string };

/** What the root helper can do besides changing the rules of a profile. */
export type Change =
  { add: Addition } | { remove: Removal } | { save_set: SavedSet } | { remove_set: Removal };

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
  overview: () => invoke<Overview>("overview"),
  review: (rules: Rule[]) => invoke<Preview>("review", { rules }),
  check: (request: Request) => invoke<void>("check", { request }),
  apply: (request: Request) => invoke<Profile>("apply", { request }),
  checkAddition: (addition: Addition) => invoke<void>("check_addition", { addition }),
  checkSet: (saved: SavedSet) => invoke<void>("check_set", { saved }),
  change: (change: Change) => invoke<void>("change", { change }),
  pick: (kind: PathKind) => invoke<string | null>("pick", { kind }),
  /** The path behind any links. Nothing when there is no file. */
  resolve: (path: string) => invoke<string | null>("resolve", { path }),
  pathKind: (path: string) => invoke<PathKind | null>("path_kind", { path }),
};
