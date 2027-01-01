import { PolicyText } from "@web/components/Rules/PolicyText";

export function OriginalStatement({ source }: { source?: string }) {
  if (!source) return null;
  return (
    <details className="mt-1">
      <summary className="hint w-fit cursor-pointer">Original Statement</summary>
      <PolicyText label="Original AppArmor Statement" text={source} wrap />
    </details>
  );
}
