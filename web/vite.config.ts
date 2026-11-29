import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// For local testing against a deployed stack whose CORS only allows the Amplify URL,
// set DG_API_PROXY_TARGET=<ApiUrl> and VITE_API_URL=/api: the dev server proxies the calls.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const target = env.DG_API_PROXY_TARGET;
  return {
    base: env.VITE_BASE || "/",
    plugins: [react()],
    server: {
      port: 5173,
      strictPort: true,
      proxy: target
        ? { "/api": { target, changeOrigin: true, rewrite: (p: string) => p.replace(/^\/api/, "") } }
        : undefined,
    },
  };
});
