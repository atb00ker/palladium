import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import type { FC } from "react";

type ConfirmDialogProps = {
  title: string;
  description: string;
  action: string;
  onConfirm: () => void;
  onClose: () => void;
};

export const ConfirmDialog: FC<ConfirmDialogProps> = ({
  title,
  description,
  action,
  onConfirm,
  onClose,
}) => (
  <Dialog
    title={title}
    onClose={onClose}
    className="max-w-md"
    footer={
      <>
        <Button variant="white" onClick={onClose}>
          Keep Editing
        </Button>
        <Button variant="red" onClick={onConfirm}>
          {action}
        </Button>
      </>
    }
  >
    <p className="text-sm">{description}</p>
  </Dialog>
);
