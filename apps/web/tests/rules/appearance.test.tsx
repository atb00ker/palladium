import { expect, test } from "@rstest/core";
import { ApplicationPreview, OptionsDialog } from "@web/components/Apps/AppOptions";
import { InfoButton } from "@web/components/Learn/InfoButton";
import { findChoice } from "@web/rules/choices";
import { PRACTICE } from "@web/rules/practice";
import { AppGroupsProvider } from "@web/state/AppGroups";
import { renderToStaticMarkup } from "react-dom/server";

test("application options preview the detected name, group and fallback initial", () => {
  const view = renderToStaticMarkup(
    <AppGroupsProvider isPractice>
      <OptionsDialog overview={PRACTICE} profile={PRACTICE.profiles[0]} onClose={() => {}} />
    </AppGroupsProvider>
  );
  expect(view).toContain("Application Options");
  expect(view).toContain(">Photo Viewer</h3>");
  expect(view).toContain(">P</span>");
  expect(view).toContain(">Yours</span>");
  expect(view).toContain("/usr/bin/photo-viewer");
  expect(view).toContain("Choose Icon");
  expect(view).not.toContain("Use Default Icon");
});

test("a custom icon and name replace the initial while preserving the executable path", () => {
  const view = renderToStaticMarkup(
    <ApplicationPreview
      name="Pictures"
      icon="data:image/png;base64,AAAA"
      group="system"
      path="/usr/bin/photo-viewer"
    />
  );
  expect(view).toContain('src="data:image/png;base64,AAAA"');
  expect(view).toContain(">Pictures</h3>");
  expect(view).toContain(">System</span>");
  expect(view).toContain("/usr/bin/photo-viewer");
  expect(view).not.toContain(">P</span>");
});

test("I/O Ring opens the corresponding lesson and retains the kernel identifier", () => {
  const choice = findChoice("io_uring");
  expect(choice).toMatchObject({ group: "System", label: "I/O Ring", category: "io_uring" });
  const help = renderToStaticMarkup(<InfoButton topic={choice?.label ?? ""} />);
  expect(help).toContain('aria-label="Learn About I/O Ring"');
});
