import Button from "@web/components/Button/Button";
import type { FC } from "react";

type ErrorViewProps = {
  onRetry: () => void;
};

export const ErrorView: FC<ErrorViewProps> = ({ onRetry }) => (
  <main className="flex h-screen flex-col items-center justify-center gap-3 p-8 text-center">
    <h1 className="font-semibold text-xl">Something Went Wrong</h1>
    <p className="hint">An unexpected error occurred. No policy was changed.</p>
    <Button onClick={onRetry}>Try Again</Button>
  </main>
);
