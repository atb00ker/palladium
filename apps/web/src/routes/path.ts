const path = {
  home: "/",
  apps: "/apps",
  app: "/apps/:filename",
  blocked: "/blocked",
  firewall: "/firewall",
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

export function appPath(filename: string, label?: string): string {
  const page = `/apps/${encodeURIComponent(filename)}`;
  return label ? `${page}?profile=${encodeURIComponent(label)}` : page;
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
