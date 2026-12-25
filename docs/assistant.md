# Assistant

The **Assistant** page answers questions about your apps and turns what you ask for into rules. It uses your own AI provider. It is off until you set one up, and Palladium makes no network request without it.

## Set It Up

1. Open the three-dot menu next to **Palladium**, choose **Assistant**, and pick a provider.
2. Paste a key from that provider. **Ollama on This Machine** needs none.
3. Pick a model that can use tools. **Load Models** lists what your key can use, and shows that the connection works.

| Provider | Address |
| --- | --- |
| Anthropic, OpenAI, Google Gemini, OpenRouter | Built in |
| Ollama on This Machine | `http://localhost:11434/v1`, or yours |
| Another Server | Any server that speaks the OpenAI Chat Completions format |

Addresses on other machines need `https`. Your provider charges you for what you ask.

## It Proposes, You Decide

The assistant can read your rules. It cannot change them. A change it suggests appears under **Waiting for Your Review**, with every added and removed rule in plain language. Nothing happens until you choose **Apply** and authorize it as an administrator. High-impact rules need your separate confirmation, as they do everywhere else. If an app changed in the meantime, its proposal can only be dismissed.

Answers can be wrong. Read the rules in the proposal, not only the explanation next to it.

## What Your Provider Sees

Your questions, the names and paths of your apps, their profiles and rules, and your rule sets. Paths can contain your user name. It cannot read the system log. **Ask the Assistant** next to a blocked action writes a question that names this one action, and you send it or not. Palladium has no tool that opens the contents of your files, runs programs or browses the web for the assistant.

The key goes to the password store of your desktop, such as GNOME Keyring or KWallet. It belongs to one address, so another address never receives it, and switching to another address deletes it. Without a password store, and in the [Flatpak](flatpak.md), it stays in memory until you close the window. The conversation is never written to disk. **Turn Off** deletes the key and the settings in `~/.config/palladium/assistant.json`. If the password store refuses to delete a key, Palladium reports the failure and keeps the settings available so you can unlock the store and retry.

To use an AI app you already have, connect it with [MCP](mcp.md).
