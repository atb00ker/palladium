const path = {
  home: "/",
  profile: "/profiles/:filename",
  system: "/system",
  other: "*",
};

export function profilePath(filename: string): string {
  return `/profiles/${encodeURIComponent(filename)}`;
}

export default path;
