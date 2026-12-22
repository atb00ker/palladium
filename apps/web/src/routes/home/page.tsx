import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { profilePath } from "@web/routes/path";
import { useProfiles } from "@web/state/ProfilesProvider";
import { LuShieldQuestion } from "react-icons/lu";
import { Navigate } from "react-router-dom";

/** Opens the first profile. Explains what is missing when there is none. */
const HomePage = () => {
  const { overview, isLoading, setPractice } = useProfiles();
  const first = overview?.profiles[0];
  if (first) {
    return <Navigate to={profilePath(first.filename)} replace />;
  }
  return (
    <section className="m-auto flex max-w-md flex-col items-center gap-3 p-8 text-center">
      <PageTitle />
      <LuShieldQuestion aria-hidden className="size-10 text-slate-400" />
      {isLoading ? (
        <h1 className="font-semibold text-xl">Looking for Profiles</h1>
      ) : (
        <>
          <h1 className="font-semibold text-xl">No AppArmor Profiles</h1>
          <p className="hint">
            {overview?.problem ??
              "This machine has no profiles to show. Practice Mode has examples to explore."}
          </p>
          <Button onClick={() => setPractice(true)}>Try Practice Mode</Button>
        </>
      )}
    </section>
  );
};

export default HomePage;
