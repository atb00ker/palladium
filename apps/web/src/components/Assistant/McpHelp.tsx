import type { FC } from "react";

const CONFIGURATION = `{
  "mcpServers": {
    "palladium": { "command": "palladiumctl", "args": ["mcp"] }
  }
}`;

export const McpHelp: FC = () => (
  <details className="text-sm">
    <summary className="cursor-pointer font-medium">Use Another AI Application Instead</summary>
    <div className="mt-2 flex flex-col gap-2">
      <p className="hint">
        Applications that speak MCP, such as Claude Code, can read your rules and propose changes
        too. Their proposals appear here and on the overview. Add this to the application's MCP
        settings.
      </p>
      <pre className="overflow-x-auto rounded-md bg-slate-100 p-3 font-mono text-xs dark:bg-slate-900">
        {CONFIGURATION}
      </pre>
    </div>
  </details>
);
