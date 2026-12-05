/**
 * Hooks into the capsa builder for the SDK's own tests. They are not part of any public entry
 * point: the builder's constructor takes no hook argument, this module is not exported by the
 * package (the package's exports map exposes only the root and ./builder), and a consumer
 * therefore cannot choose IVs or state a recipient's permissions.
 *
 * A test hands the hooks over for the duration of one construction:
 *
 *   const builder = withBuilderInternals({ allocateIv }, () => new CapsaBuilder(id, key, limits));
 */

import type { RecipientConfig } from '../types/index.js';

export interface BuilderInternals {
  /**
   * Replaces the allocator of 12-byte AES-GCM IVs, and nothing else: keys, salts, the master key
   * and ephemeral keys still come from the real random source.
   */
  allocateIv?: () => Buffer;
  /**
   * Sets the recipient with stated permissions and actingFor. The public addRecipient() always
   * gives the recipient the `read` permission.
   */
  recipient?: RecipientConfig;
}

let pending: BuilderInternals | undefined;

/**
 * Runs `construct` with `internals` on offer to the one builder it constructs. Construction is
 * synchronous, and the offer is withdrawn when `construct` returns or throws, so hooks can never
 * leak into a builder made later.
 */
export function withBuilderInternals<T>(internals: BuilderInternals | undefined, construct: () => T): T {
  pending = internals;
  try {
    return construct();
  } finally {
    pending = undefined;
  }
}

/** Called by the builder's constructor: takes the hooks on offer, if any, so no second builder gets them. */
export function takeBuilderInternals(): BuilderInternals | undefined {
  const taken = pending;
  pending = undefined;
  return taken;
}
