import { type FC, type ReactNode, useEffect, useId, useRef } from "react";

type DialogProps = {
  title: string;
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
  isLocked = false,
  onClose,
  children,
  footer,
  className = "max-w-xl",
}) => {
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => element?.close();
  }, []);

  return (
    <dialog
      ref={dialog}
      aria-labelledby={heading}
      onCancel={(event) => {
        event.preventDefault();
        if (!isLocked) onClose();
      }}
      // A second Escape closes the dialog without asking, for example while no button has the focus.
      onClose={() => {
        const element = dialog.current;
        if (!element || element.open) return;
        if (isLocked) element.showModal();
        else onClose();
      }}
      className={`dialog ${className}`}
    >
      <h2 id={heading} className="border-line border-b px-6 py-4 font-semibold text-lg">
        {title}
      </h2>
      <div className="flex min-h-0 flex-col gap-4 overflow-y-auto px-6 py-5">{children}</div>
      <footer className="flex flex-wrap items-center justify-end gap-2 border-line border-t px-6 py-4">
        {footer}
      </footer>
    </dialog>
  );
};
