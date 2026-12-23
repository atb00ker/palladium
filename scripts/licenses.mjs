// Prints the licenses of everything that is built into the programs, for the packages.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";

const TARGET = "x86_64-unknown-linux-gnu";
const FILE = /^(licen[cs]e|copying|notice|copyright|unlicense)/i;

const run = (command, args) =>
  execFileSync(command, args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });

const texts = (folder) => {
  const files = readdirSync(folder).filter((name) => FILE.test(name));
  return files.flatMap((name) => {
    const path = join(folder, name);
    const paths = statSync(path).isDirectory()
      ? readdirSync(path).map((file) => join(path, file))
      : [path];
    return paths
      .filter((file) => statSync(file).isFile())
      .map((file) => readFileSync(file, "utf8").trim());
  });
};

const crates = () => {
  const { packages } = JSON.parse(
    run("cargo", ["metadata", "--locked", "--format-version=1", `--filter-platform=${TARGET}`])
  );
  const tree = run("cargo", [
    ...["tree", "--locked", "--workspace", "--edges=normal", "--prefix=none"],
    ...[`--target=${TARGET}`, "--format={p}"],
  ]);
  const linked = new Set(tree.split("\n").map((line) => line.split(" ").slice(0, 2).join(" ")));
  return packages
    .filter(({ name, version, source }) => source && linked.has(`${name} v${version}`))
    .map(({ name, version, license, manifest_path }) => ({
      name,
      version,
      license,
      source: `https://crates.io/crates/${name}/${version}`,
      texts: texts(dirname(manifest_path)),
    }));
};

const modules = () => {
  const licenses = JSON.parse(
    run("pnpm", ["--filter", "@palladium/web", "licenses", "list", "--prod", "--json"])
  );
  return Object.values(licenses)
    .flat()
    .flatMap(({ name, versions, paths, license }) =>
      paths.filter(existsSync).map((path, index) => ({
        name,
        version: versions[index],
        license,
        source: `https://www.npmjs.com/package/${name}/v/${versions[index]}`,
        texts: texts(path),
      }))
    );
};

const parts = [...crates(), ...modules()];
const users = new Map();
for (const part of parts) {
  for (const text of part.texts) {
    users.set(text, [...(users.get(text) ?? []), `${part.name} ${part.version}`]);
  }
}

const line = "-".repeat(80);
const list = parts.map(
  ({ name, version, license, source }) => `${name} ${version}\n  ${license}\n  ${source}`
);
const full = [...users].map(([text, names]) => `${line}\n${names.join(", ")}\n${line}\n\n${text}`);
process.stdout.write(
  `Palladium contains these open source components. Each link leads to the source code.
The Rust programs also contain the Rust standard library (MIT OR Apache-2.0,
https://github.com/rust-lang/rust), and the static ones musl (MIT, https://musl.libc.org).\n\n${[...list, ...full].join("\n\n")}\n`
);
