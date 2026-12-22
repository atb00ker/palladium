import type { ProviderId } from "@web/api";

type ProviderInfo = {
  id: ProviderId;
  label: string;
  /** Where a person gets a key. Nothing when the provider needs none. */
  keyHint: string | null;
  /** The usual address of a server the person runs. */
  address: string | null;
  model: string;
};

export const PROVIDERS: ProviderInfo[] = [
  {
    id: "anthropic",
    label: "Anthropic",
    keyHint: "Create one at platform.claude.com.",
    address: null,
    model: "claude-opus-5-6",
  },
  {
    id: "openai",
    label: "OpenAI",
    keyHint: "Create one at platform.openai.com.",
    address: null,
    model: "",
  },
  {
    id: "gemini",
    label: "Google Gemini",
    keyHint: "Create one at aistudio.google.com.",
    address: null,
    model: "",
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    keyHint: "Create one at openrouter.ai.",
    address: null,
    model: "",
  },
  {
    id: "ollama",
    label: "Ollama on This Machine",
    keyHint: null,
    address: "http://localhost:11434/v1",
    model: "",
  },
  {
    id: "custom",
    label: "Another Server",
    keyHint: "Only if your server asks for one.",
    address: "",
    model: "",
  },
];

export function findProvider(id: ProviderId): ProviderInfo | undefined {
  return PROVIDERS.find((provider) => provider.id === id);
}
