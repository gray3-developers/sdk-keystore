/**
 * Run a fire-and-forget persistence promise without leaving an unhandled
 * rejection. Failures go to `onError`, else surface as a process warning
 * (Node) or `console.warn` (other runtimes). Callers can retry with `persist()`.
 */
export function runInBackground(
  task: Promise<unknown>,
  onError?: (err: unknown) => void,
): void {
  task.catch((err: unknown) => {
    if (onError) {
      onError(err);
      return;
    }
    const message = `@gray3/client background persist failed: ${
      err instanceof Error ? err.message : String(err)
    }`;
    const proc = (globalThis as {
      process?: { emitWarning?: (m: string, name?: string) => void };
    }).process;
    if (typeof proc?.emitWarning === "function") {
      proc.emitWarning(message, "GrayPersistWarning");
    } else {
      console.warn(message);
    }
  });
}
