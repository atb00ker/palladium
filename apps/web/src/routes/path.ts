const path = {
  home: "/",
  apps: "/apps",
  app: "/apps/:filename",
  blocked: "/blocked",
  abstraction: "/shared-rules/:name",
  sets: "/rule-sets",
  set: "/rule-sets/:filename",
  assistant: "/assistant",
  system: "/system",
  other: "*",
};

export function abstractionPath(name: string): string {
  return `/shared-rules/${encodeURIComponent(name)}`;
}

export function appPath(filename: string): string {
  return `/apps/${encodeURIComponent(filename)}`;
}

/** The editor of a rule set, or of a new one from the template `id`. */
export function setPath(filename: string): string {
  return `/rule-sets/${encodeURIComponent(filename)}`;
}

export function newSetPath(id: string): string {
  return `/rule-sets/new?from=${encodeURIComponent(id)}`;
}

export function restoreSetPath(filename: string): string {
  return `${setPath(filename)}?restore=1`;
}

export default path;
