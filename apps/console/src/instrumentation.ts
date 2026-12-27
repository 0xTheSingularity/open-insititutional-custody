/** Next.js startup hook: runs the transfer worker inside the console server. */
export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const directory = process.env.OIC_CONSOLE_STATE_DIR;
  if (!directory || process.env.OIC_CONSOLE_DEMO === "1" || process.env.VERCEL) return;
  const { startTransferWorker } = await import("./lib/transfer-worker");
  startTransferWorker(directory);
}
