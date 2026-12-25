import type { Origin, Overview, Profile } from "@web/api";
import { AppInitial } from "@web/components/Apps/AppLink";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { profileOrigin, profilePath, profileTitle } from "@web/rules/names";
import { useAppGroups } from "@web/state/AppGroups";
import { useRef, useState } from "react";
import { LuImagePlus, LuRotateCcw, LuSlidersHorizontal } from "react-icons/lu";

async function iconData(file: File) {
  if (
    file.size > 2 * 1024 * 1024 ||
    !["image/png", "image/jpeg", "image/webp"].includes(file.type)
  ) {
    throw new Error("Choose a PNG, JPEG, or WebP up to 2 MB.");
  }
  const image = await createImageBitmap(file);
  try {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 64;
    const context = canvas.getContext("2d");
    if (!context) throw new Error("Cannot prepare the icon.");
    const scale = 64 / Math.max(image.width, image.height);
    const width = image.width * scale;
    const height = image.height * scale;
    context.drawImage(image, (64 - width) / 2, (64 - height) / 2, width, height);
    return canvas.toDataURL("image/png");
  } finally {
    image.close();
  }
}

type AppOptionsProps = { overview: Overview; profile: Profile };

export function AppOptions(props: AppOptionsProps) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="white" className="gap-2" onClick={() => setOpen(true)}>
        <LuSlidersHorizontal aria-hidden /> Application Options
      </Button>
      {open && <OptionsDialog {...props} onClose={() => setOpen(false)} />}
    </>
  );
}

const ORIGINS = [
  { value: undefined, label: "Automatic" },
  { value: "user", label: "Yours" },
  { value: "system", label: "System" },
] as const;

export function OptionsDialog({
  overview,
  profile,
  onClose,
}: AppOptionsProps & { onClose: () => void }) {
  const groups = useAppGroups();
  const title = groups.title(overview, profile);
  const fallback = profileTitle(overview, profile);
  const [name, setName] = useState(title === fallback ? "" : title);
  const [icon, setIcon] = useState(groups.icon(profile));
  const [group, setGroup] = useState(groups.override(profile));
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);
  const picker = useRef<HTMLInputElement>(null);

  async function selectIcon(file: File) {
    setReading(true);
    setError("");
    try {
      setIcon(await iconData(file));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Cannot read this icon.");
    } finally {
      setReading(false);
    }
  }

  function save() {
    groups.setAppearance(profile, { name: name.trim() || undefined, icon });
    groups.setGroup(profile, group);
    onClose();
  }

  return (
    <Dialog
      title="Application Options"
      onClose={onClose}
      footer={
        <>
          <Button variant="white" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={reading} onClick={save}>
            Save
          </Button>
        </>
      }
    >
      <ApplicationPreview
        name={name.trim() || fallback}
        icon={icon ?? overview.applications.subjects[profile.filename]?.icon}
        group={group ?? profileOrigin(overview, profile)}
        path={profilePath(overview, profile)}
      />
      <label className="grid gap-1.5 font-medium text-sm">
        Display Name
        <input
          className="field min-w-0 font-normal"
          placeholder={fallback}
          maxLength={80}
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      <fieldset>
        <legend className="mb-1.5 font-medium text-sm">Application Group</legend>
        <div className="grid grid-cols-3 rounded-lg bg-slate-100 p-1 dark:bg-slate-900">
          {ORIGINS.map(({ value, label }) => (
            <label
              key={label}
              className="cursor-pointer rounded-md px-2 py-1.5 text-center font-medium text-slate-600 text-sm hover:text-slate-900 has-checked:bg-white has-checked:text-blue-700 has-checked:shadow-sm has-focus-visible:outline-2 has-focus-visible:outline-blue-500 dark:text-slate-300 dark:has-checked:bg-slate-700 dark:has-checked:text-blue-200 dark:hover:text-white"
            >
              <input
                className="sr-only"
                type="radio"
                name="application-group"
                checked={group === value}
                onChange={() => setGroup(value)}
              />
              {label}
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset>
        <legend className="mb-1.5 font-medium text-sm">Application Icon</legend>
        <div className="flex flex-wrap gap-2">
          <input
            ref={picker}
            hidden
            type="file"
            accept="image/png,image/jpeg,image/webp"
            onChange={(event) => {
              const file = event.target.files?.[0];
              event.target.value = "";
              if (file) void selectIcon(file);
            }}
          />
          <Button
            variant="white"
            className="gap-2"
            disabled={reading}
            onClick={() => picker.current?.click()}
          >
            <LuImagePlus aria-hidden /> {reading ? "Reading…" : "Choose Icon"}
          </Button>
          {icon && (
            <Button
              variant="white"
              className="gap-2"
              disabled={reading}
              onClick={() => {
                setIcon(undefined);
                setError("");
              }}
            >
              <LuRotateCcw aria-hidden /> Use Default Icon
            </Button>
          )}
        </div>
        <p className="hint mt-1.5">PNG, JPEG or WebP up to 2 MB</p>
        {error && (
          <p role="alert" className="error-text">
            {error}
          </p>
        )}
      </fieldset>
    </Dialog>
  );
}

type PreviewProps = { name: string; icon?: string; group: Origin; path: string };

export function ApplicationPreview({ name, icon, group, path }: PreviewProps) {
  return (
    <section
      aria-label="Application Preview"
      className="flex items-center gap-4 rounded-xl border border-line bg-slate-50 p-4 dark:bg-slate-900"
    >
      {icon ? (
        <img className="size-14 shrink-0 rounded-xl object-contain" src={icon} alt="" />
      ) : (
        <AppInitial large title={name} />
      )}
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <h3 className="font-semibold text-lg [overflow-wrap:anywhere]">{name}</h3>
          <span className="badge">{group === "user" ? "Yours" : "System"}</span>
        </div>
        <p className="hint truncate" title={path}>
          {path}
        </p>
      </div>
    </section>
  );
}
