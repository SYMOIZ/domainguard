import { StrictMode, useEffect } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import "./design.css";
import "./app.css";
import { loadDevSession } from "./auth";
import { ThemeProvider } from "./components/ui";
import Checker from "./pages/Checker";
import { AlertsPage, CheckPage, DashboardShell, DomainsPage, KeysPage, OverviewPage, SdkPage, SettingsPage } from "./pages/Dashboard";
import Demo from "./pages/Demo";
import Developers from "./pages/Developers";
import DomainDetail from "./pages/DomainDetail";
import Home from "./pages/Home";
import SignIn from "./pages/SignIn";

const BASENAME = import.meta.env.BASE_URL === "/" ? undefined : import.meta.env.BASE_URL.slice(0, -1);

function RouteEffects() {
  const loc = useLocation();
  useEffect(() => {
    const titles: Record<string, string> = { "/": "Home", "/signin": "Sign in", "/checker": "Public checker", "/developers": "Developers", "/demo": "Demo" };
    const t = titles[loc.pathname] || (loc.pathname.startsWith("/app/domains/") ? decodeURIComponent(loc.pathname.split("/").pop() || "") : "Dashboard");
    document.title = `DomainGuard — ${t}`;
    if (!loc.hash) window.scrollTo(0, 0);
  }, [loc.pathname, loc.hash]);
  return null;
}

loadDevSession().finally(() => createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider>
      <BrowserRouter basename={BASENAME}>
        <RouteEffects />
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/signin" element={<SignIn />} />
          <Route path="/checker" element={<Checker />} />
          <Route path="/developers" element={<Developers />} />
          <Route path="/demo" element={<Demo />} />
          <Route path="/app" element={<DashboardShell />}>
            <Route index element={<OverviewPage />} />
            <Route path="check" element={<CheckPage />} />
            <Route path="domains" element={<DomainsPage />} />
            <Route path="domains/:domain" element={<DomainDetail />} />
            <Route path="alerts" element={<AlertsPage />} />
            <Route path="keys" element={<KeysPage />} />
            <Route path="sdk" element={<SdkPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </ThemeProvider>
  </StrictMode>,
));
