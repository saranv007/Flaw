export function isTauriRuntime() {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export async function invokeDesktopCommand(command, args = {}) {
  if (!isTauriRuntime()) {
    throw new Error("Not running inside FLAW Desktop (Tauri 2) runtime");
  }
  return window.__TAURI_INTERNALS__.invoke(command, args);
}
