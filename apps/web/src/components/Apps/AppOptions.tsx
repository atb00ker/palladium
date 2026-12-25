import type { Overview, Profile } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { profileTitle } from "@web/rules/names";
import { useAppGroups } from "@web/state/AppGroups";
import { useState } from "react";
import { LuEllipsis } from "react-icons/lu";

async function iconData(file: File) {
  if (
    file.size > 2 * 1024 * 1024 ||
    !["image/png", "image/jpeg", "image/webp"].includes(file.type)
  ) {
    throw new Error("Choose a PNG, JPEG, or WebP under 2 MB.");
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

export function AppOptions({ overview, profile }: { overview: Overview; profile: Profile }) {
  const groups = useAppGroups();
  const [open, setOpen] = useState(false);
  const title = groups.title(overview, profile);
  const fallback = profileTitle(overview, profile);
  const [name, setName] = useState("");
  const [icon, setIcon] = useState<string>();
  const [group, setGroup] = useState(groups.override(profile));
  const [error, setError] = useState("");
  const [reading, setReading] = useState(false);

  return (
    <>
      <Button
        variant="white"
        onClick={() => {
          setName(title === fallback ? "" : title);
          setIcon(groups.icon(profile));
          setGroup(groups.override(profile));
          setError("");
          setOpen(true);
        }}
      >
        <LuEllipsis aria-hidden /> App Options
      </Button>
      {open && (
        <Dialog
          title="App Options"
          onClose={() => setOpen(false)}
          footer={
            <>
              <Button variant="white" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button
                disabled={reading}
                onClick={() => {
                  groups.setAppearance(profile, { name: name.trim() || undefined, icon });
                  groups.setGroup(profile, group);
                  setOpen(false);
                }}
              >
                Save
              </Button>
            </>
          }
        >
          <label className="grid gap-1 text-sm">
            Display Name
            <input
              className="field"
              placeholder={fallback}
              maxLength={80}
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </label>
          <fieldset>
            <legend className="mb-1 text-sm">App Group</legend>
            <div className="flex flex-wrap gap-1">
              {([undefined, "user", "system"] as const).map((value) => (
                <button
                  type="button"
                  className={`nav-link ${group === value ? "nav-link-active" : ""}`}
                  aria-pressed={group === value}
                  key={value ?? "auto"}
                  onClick={() => setGroup(value)}
                >
                  {value === "user"
                    ? "Your Apps"
                    : value === "system"
                      ? "System Apps"
                      : "Automatic"}
                </button>
              ))}
            </div>
          </fieldset>
          <label className="grid gap-1 text-sm">
            Custom Icon
            <input
              type="file"
              accept="image/png,image/jpeg,image/webp"
              disabled={reading}
              onChange={async (event) => {
                const file = event.target.files?.[0];
                if (!file) return;
                setReading(true);
                setError("");
                try {
                  setIcon(await iconData(file));
                } catch (reason) {
                  setError(reason instanceof Error ? reason.message : "Cannot read this icon.");
                } finally {
                  setReading(false);
                }
              }}
            />
          </label>
          {icon && (
            <div className="flex items-center gap-2">
              <img className="size-8 object-contain" src={icon} alt="Custom icon preview" />
              <Button variant="white" onClick={() => setIcon(undefined)}>
                Use Default Icon
              </Button>
            </div>
          )}
          {error && (
            <p role="alert" className="text-sm text-red-600">
              {error}
            </p>
          )}
        </Dialog>
      )}
    </>
  );
}
