# MCP

`palladiumctl mcp` lets AI apps that speak the Model Context Protocol read your AppArmor rules and propose changes. The app starts it as your normal user and talks to it over standard input and output. It opens no port.

## Connect an App

Claude Code:

```sh
claude mcp add palladium -- palladiumctl mcp
```

Other apps take this in their MCP settings:

```json
{
  "mcpServers": {
    "palladium": { "command": "palladiumctl", "args": ["mcp"] }
  }
}
```

An app in a Flatpak or Snap may not be able to start `palladiumctl`.

## Tools

| Tool | What it does |
| --- | --- |
| `list_apps` | Apps with and without rules |
| `get_app` | The rules of one app |
| `list_rule_sets` | Rule sets and which one is the default |
| `describe_rules` | How to write each kind of rule |
| `list_proposals` | Proposals that wait for a person |
| `propose_rules` | Suggests adding or removing rules of an app |
| `propose_apps` | Suggests adding apps |
| `propose_app_removal` | Suggests removing an app that Palladium added |
| `propose_rule_set` | Suggests a new or changed rule set |
| `propose_rule_set_removal` | Suggests removing a rule set |

No tool reads the system log or turns the limits of an app on or off.

## Review a Proposal

No tool changes anything. A proposal is checked by the installed AppArmor parser and stored in `~/.local/share/palladium/proposals`, readable only by you. Open Palladium to see it on **Overview** and **Assistant**, then apply or dismiss it. Up to 20 can wait. A proposal cannot confirm high-impact rules for you.

The name next to **Proposed by** is what the app calls itself, followed by "over MCP". Trust the listed rules, not the name. A changed rule set also lists the apps that follow it.

An app that runs as your user can also write to that folder. Review proposals before applying them. Compare the summary in the administrator prompt with the summary in Palladium's waiting window. The helper checks the summary against the request, and the full review in Palladium shows the rule paths. If your desktop agent hides the summary, cancel the prompt and check the change again. The app sends what it reads to its own AI provider.
