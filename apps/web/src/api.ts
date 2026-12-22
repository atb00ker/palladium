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
};

export type Coverage = { category: string; is_supported: boolean };

export type Overview = {
  profiles: Profile[];
  /** Why no change can be applied on this machine. */
  problem: string | null;
  /** Missing when the kernel does not say what it enforces. */
  coverage: Coverage[] | null;
  abstractions: string[];
};

export type Review = { title: string; effect: string; impact: "standard" | "high" };

export type Preview = { policy: string; rules: Review[] };

export type Request = {
  filename: string;
  revision: string;
  rules: Rule[];
  accept_high_impact: boolean;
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
  overview: () => invoke<Overview>("overview"),
  review: (rules: Rule[]) => invoke<Preview>("review", { rules }),
  check: (request: Request) => invoke<void>("check", { request }),
  apply: (request: Request) => invoke<Profile>("apply", { request }),
  pick: (kind: PathKind) => invoke<string | null>("pick", { kind }),
  pathKind: (path: string) => invoke<PathKind | null>("path_kind", { path }),
};
