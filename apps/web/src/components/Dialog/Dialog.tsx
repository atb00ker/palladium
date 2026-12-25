import { InfoTip } from "@web/components/Learn/InfoTip";
import { type FC, type ReactNode, useEffect, useId, useRef } from "react";

type DialogProps = {
  title: string;
  details?: ReactNode;
  /** Keeps the dialog open while something cannot be interrupted. */
  isLocked?: boolean;
  onClose: () => void;
  children: ReactNode;
  footer: ReactNode;
  className?: string;
};

/** A modal dialog. The browser keeps the focus inside and returns it afterwards. */
export const Dialog: FC<DialogProps> = ({
  title,
  details,
  isLocked = false,
  onClose,
  children,
  footer,
  className = "max-w-xl",
}) => {
  const dialog = useRef<HTMLDialogElement>(null);
  const headingElement = useRef<HTMLHeadingElement>(null);
  const heading = useId();

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    headingElement.current?.focus({ preventScroll: true });
    return () => element?.close();
  }, []);

  return (
    <dialog
      ref={dialog}
      aria-labelledby={heading}
      onCancel={(event) => {
        event.stopPropagation();
        event.preventDefault();
        if (!isLocked) onClose();
      }}
      // A second Escape closes the dialog without asking, for example while no button has the focus.
      onClose={(event) => {
        event.stopPropagation();
        const element = dialog.current;
        if (!element || element.open) return;
        if (isLocked) element.showModal();
        else onClose();
      }}
      className={`dialog ${className}`}
    >
      <header className="flex shrink-0 items-center justify-between gap-3 border-line border-b px-6 py-3">
        <h2
          id={heading}
          ref={details ? headingElement : undefined}
          tabIndex={details ? -1 : undefined}
          className="min-w-0 font-semibold text-lg [overflow-wrap:anywhere]"
        >
          {title}
        </h2>
        {details && <InfoTip label="About This Action">{details}</InfoTip>}
      </header>
      <div className="flex min-h-0 flex-col gap-4 overflow-y-auto overscroll-contain px-6 py-5">
        {children}
      </div>
      <footer className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-line border-t px-6 py-4">
        {footer}
      </footer>
    </dialog>
  );
};
