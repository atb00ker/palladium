import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import type { FC, ReactNode } from "react";

type ConfirmDialogProps = {
  title: string;
  description: string;
  action: string;
  /** What closing without the action is called. */
  cancel?: string;
  isLocked?: boolean;
  status?: ReactNode;
  onConfirm: () => void;
  onClose: () => void;
};

export const ConfirmDialog: FC<ConfirmDialogProps> = ({
  title,
  description,
  action,
  cancel = "Keep Editing",
  isLocked,
  status,
  onConfirm,
  onClose,
}) => (
  <Dialog
    title={title}
    onClose={onClose}
    isLocked={isLocked}
    className="max-w-md"
    footer={
      <>
        {isLocked && status}
        <Button variant="white" onClick={onClose} disabled={isLocked}>
          {cancel}
        </Button>
        <Button variant="red" onClick={onConfirm} disabled={isLocked}>
          {action}
        </Button>
      </>
    }
  >
    <p className="text-sm">{description}</p>
  </Dialog>
);
