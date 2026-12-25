import { useEffect, useState } from "react";

/** Confirmation applies only to the same set of high-impact changes. */
export function useImpactAcceptance(key: string | null) {
  const [accepted, setAccepted] = useState<string | null>(null);
  useEffect(() => {
    if (key !== null) setAccepted((current) => (current === key ? current : null));
  }, [key]);
  return {
    isAccepted: key !== null && accepted === key,
    setAccepted: (confirmed: boolean) => setAccepted(confirmed ? key : null),
  };
}
