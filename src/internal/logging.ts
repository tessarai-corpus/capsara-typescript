/** The SDK's single message channel: every warning and retry notice goes through one caller-supplied callback. */

/** Receives one SDK message as plain text. */
export type SdkLogger = (message: string) => void;

/** Logger used when the caller supplied none: discards every message. */
export const silentLogger: SdkLogger = () => {};

/**
 * Wrap the caller's logger callback. With no callback the result discards every message,
 * so the SDK writes nothing to stdout or stderr. A callback that throws never breaks the SDK call.
 */
export function createLogger(options?: { logger?: SdkLogger | undefined }): SdkLogger {
  const sink = options?.logger;
  if (!sink) {
    return silentLogger;
  }
  return (message: string) => {
    try {
      sink(message);
    } catch {
      // The caller's logger failed; the SDK call carries on regardless.
    }
  };
}
