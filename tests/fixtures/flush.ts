/**
 * Helper for tests that wait on work happening elsewhere in the same process.
 * @file tests/fixtures/flush.ts
 */

/**
 * Yields to the event loop until the condition holds. No clock time is waited on: it only lets
 * pending promise and I/O work run, so it behaves the same under real and fake timers that leave
 * setImmediate alone. A condition that never holds ends at the test runner's own timeout.
 */
export async function untilTrue(condition: () => boolean): Promise<void> {
  while (!condition()) {
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
}
