import { type AssistantSettings, api, failureText, type ProviderId } from "@web/api";
import { findProvider, PROVIDERS } from "@web/components/Assistant/providers";
import Button from "@web/components/Button/Button";
import { Notice } from "@web/components/Layout/Notice";
import { useAssistant } from "@web/state/AssistantProvider";
import { type ChangeEvent, type FC, type SyntheticEvent, useId, useState } from "react";

type SetupFormProps = { onDone: () => void };

export const SetupForm: FC<SetupFormProps> = ({ onDone }) => {
  const { status, configure, forget } = useAssistant();
  const saved = status?.settings;
  const [provider, setProvider] = useState<ProviderId>(saved?.provider ?? "anthropic");
  const [address, setAddress] = useState(saved?.address ?? "");
  const [model, setModel] = useState(saved?.model ?? findProvider("anthropic")?.model ?? "");
  const [key, setKey] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [failure, setFailure] = useState<string | null>(null);
  const [isBusy, setBusy] = useState(false);
  const id = useId();
  const info = findProvider(provider);
  const settings: AssistantSettings = {
    provider,
    model: model.trim(),
    ...(info?.address === null ? {} : { address: address.trim() }),
  };

  const attempt = async (work: () => Promise<void>) => {
    setFailure(null);
    setBusy(true);
    try {
      await work();
    } catch (error) {
      setFailure(failureText(error));
    } finally {
      setBusy(false);
    }
  };

  const choose = (event: ChangeEvent<HTMLSelectElement>) => {
    const next = PROVIDERS.find((item) => item.id === event.target.value);
    if (!next) return;
    setProvider(next.id);
    setAddress(next.address ?? "");
    setModel(next.model);
    setKey("");
    setModels([]);
    setFailure(null);
  };

  const save = (event: SyntheticEvent) => {
    event.preventDefault();
    attempt(async () => {
      await configure(settings, key || null);
      onDone();
    });
  };

  return (
    <form onSubmit={save} noValidate className="card flex max-w-xl flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <label htmlFor={`${id}-provider`} className="font-medium text-sm">
          Provider
        </label>
        <select id={`${id}-provider`} className="field" value={provider} onChange={choose}>
          {PROVIDERS.map((item) => (
            <option key={item.id} value={item.id}>
              {item.label}
            </option>
          ))}
        </select>
      </div>
      {info?.address !== null && (
        <TextField
          label="Address"
          hint="Up to and including /v1. Other machines need https."
          value={address}
          placeholder="https://ai.example.com/v1"
          onChange={setAddress}
        />
      )}
      {info?.keyHint && (
        <TextField
          label="Key"
          type="password"
          hint={
            saved?.provider === provider && status?.has_key
              ? "A key is saved. Leave this empty to keep it."
              : info.keyHint
          }
          value={key}
          onChange={setKey}
        />
      )}
      <div className="flex flex-wrap items-start gap-2">
        <div className="min-w-40 flex-1">
          <TextField
            label="Model"
            hint="Choose one that can use tools."
            value={model}
            options={models}
            onChange={setModel}
          />
        </div>
        <Button
          variant="white"
          className="mt-6.5 h-9"
          disabled={isBusy}
          onClick={() => attempt(async () => setModels(await api.assistantModels(settings, key)))}
        >
          Load Models
        </Button>
      </div>
      {models.length > 0 && (
        <p role="status" className="hint">
          {`The connection works. ${models.length} models are ready to choose from.`}
        </p>
      )}
      {failure && <Notice kind="error">{failure}</Notice>}
      <Notice kind="info">
        <p>
          Your questions, the names and paths of your apps and their rules go to this provider, and
          nowhere else. The contents of your files are never sent. The key is kept in the password
          store of your desktop.
        </p>
      </Notice>
      <div className="flex justify-end gap-2">
        {saved && (
          <>
            <Button
              variant="white"
              className="mr-auto"
              disabled={isBusy}
              onClick={() =>
                attempt(async () => {
                  await forget();
                  onDone();
                })
              }
            >
              Turn Off
            </Button>
            <Button variant="white" onClick={onDone}>
              Cancel
            </Button>
          </>
        )}
        <Button type="submit" disabled={isBusy || model.trim() === ""}>
          Save
        </Button>
      </div>
    </form>
  );
};

type TextFieldProps = {
  label: string;
  hint: string;
  value: string;
  type?: "text" | "password";
  placeholder?: string;
  options?: string[];
  onChange: (value: string) => void;
};

const TextField: FC<TextFieldProps> = ({
  label,
  hint,
  value,
  type = "text",
  placeholder,
  options = [],
  onChange,
}) => {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="font-medium text-sm">
        {label}
      </label>
      <input
        id={id}
        type={type}
        className="field"
        autoComplete="off"
        spellCheck={false}
        placeholder={placeholder}
        list={options.length > 0 ? `${id}-options` : undefined}
        aria-describedby={`${id}-hint`}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
      {options.length > 0 && (
        <datalist id={`${id}-options`}>
          {options.map((option) => (
            <option key={option} value={option} />
          ))}
        </datalist>
      )}
      <p id={`${id}-hint`} className="hint">
        {hint}
      </p>
    </div>
  );
};
