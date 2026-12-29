import "@web/assets/styles/main.css";
import { ErrorBoundary } from "@web/components/Error/ErrorBoundary";
import { Layout } from "@web/components/Layout/Base";
import { AppRouter } from "@web/routes";
import { ActivityProvider } from "@web/state/ActivityProvider";
import { AssistantProvider } from "@web/state/AssistantProvider";
import { FirewallProvider } from "@web/state/FirewallProvider";
import { ProfilesProvider } from "@web/state/ProfilesProvider";
import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

const container = document.getElementById("root");
if (container) {
  ReactDOM.createRoot(container).render(
    <React.StrictMode>
      <BrowserRouter>
        <ErrorBoundary>
          <ProfilesProvider>
            <FirewallProvider>
              <ActivityProvider>
                <AssistantProvider>
                  <Layout>
                    <AppRouter />
                  </Layout>
                </AssistantProvider>
              </ActivityProvider>
            </FirewallProvider>
          </ProfilesProvider>
        </ErrorBoundary>
      </BrowserRouter>
    </React.StrictMode>
  );
}
