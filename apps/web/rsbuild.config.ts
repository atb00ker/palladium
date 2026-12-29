import path from "node:path";
import { defineConfig } from "@rsbuild/core";
import { pluginReact } from "@rsbuild/plugin-react";

export default defineConfig(({ envMode }) => ({
  plugins: [pluginReact()],
  ...(envMode === "windows" && {
    source: { entry: { index: "./src/windows.tsx" } },
    output: { distPath: { root: "dist-windows" } },
  }),
  html: {
    title: "Palladium",
  },
  server: {
    port: 4000,
  },
  resolve: {
    alias: {
      "@web": path.join(import.meta.dirname, "src"),
    },
  },
}));
