import "@web/assets/styles/main.css";
import { ErrorBoundary } from "@web/components/Error/ErrorBoundary";
import { FIREWALL_VIEWS, FirewallPage } from "@web/components/Firewall/FirewallPage";
import { WindowsActions } from "@web/components/Firewall/WindowsActions";
import { FirewallProvider } from "@web/state/FirewallProvider";
import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useMatch } from "react-router-dom";

function WindowsFirewall() {
  const windowsView = useMatch(FIREWALL_VIEWS.Activity) ? "Activity" : "Applications";
  return (
    <FirewallPage
      windowsView={windowsView}
      actions={(select) => <WindowsActions select={select} />}
    />
  );
}

const container = document.getElementById("root");
if (container) {
  ReactDOM.createRoot(container).render(
    <React.StrictMode>
      <BrowserRouter>
        <ErrorBoundary>
          <FirewallProvider>
            <main className="flex h-full flex-col">
              <Routes>
                <Route path="/firewall" element={<WindowsFirewall />} />
                <Route path={FIREWALL_VIEWS.Applications} element={<WindowsFirewall />} />
                <Route path={FIREWALL_VIEWS.Activity} element={<WindowsFirewall />} />
                <Route path="*" element={<Navigate to="/firewall" replace />} />
              </Routes>
            </main>
          </FirewallProvider>
        </ErrorBoundary>
      </BrowserRouter>
    </React.StrictMode>
  );
}
