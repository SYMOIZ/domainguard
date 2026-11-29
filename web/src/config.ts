// All configuration comes from Vite env vars at build time. Nothing secret lives here.
const env = import.meta.env;

export const config = {
  envLabel: env.VITE_ENV_LABEL || "production",
  // "/api" is rewritten by the host to the DomainGuard API on AWS; override for local testing.
  apiUrl: (env.VITE_API_URL || "/api").replace(/\/$/, ""),
  guardEnabled: env.VITE_GUARD_ENABLED !== "false",
  googleEnabled: env.VITE_GOOGLE_ENABLED === "true",
};
