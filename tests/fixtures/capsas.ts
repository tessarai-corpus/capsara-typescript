/**
 * Builds real, validly signed test capsas with the SDK's own builder and turns them into the
 * shape the server returns, so receive-side tests work on genuine CAPSARA-PQ1 capsas.
 * @file tests/fixtures/capsas.ts
 */

import { CapsaBuilder, type BuiltCapsa } from '../../src/builder/capsa-builder.js';
import { withBuilderInternals, type BuilderInternals } from '../../src/internal/builder-internals.js';
import type { LoadedPrivateKeyBundle } from '../../src/internal/crypto/key-generator.js';
import type { SystemLimits } from '../../src/types/index.js';
import { creatorSigningKeysOf, entryDigest, validatePublicBundle } from '../../src/internal/crypto/suite.js';
import type { Capsa, PartyKey, PublicKeyBundle } from '../../src/types/index.js';
import { TEST_LIMITS, testKeyBundle, testPartyKey } from './key-bundles.js';

/**
 * Constructs a builder with the SDK's internal test hooks (an IV allocator, a recipient with
 * stated permissions). The builder's own constructor takes no hooks: they are reachable only
 * through src/internal, which the package does not export.
 */
export function builderWithInternals(
  creatorId: string,
  creatorPrivateKey: string | LoadedPrivateKeyBundle,
  limits: SystemLimits,
  internals?: BuilderInternals
): CapsaBuilder {
  return withBuilderInternals(internals, () => new CapsaBuilder(creatorId, creatorPrivateKey, limits));
}

export const TEST_CREATOR_ID = 'party_creator';
export const TEST_RECIPIENT_ID = 'party_recipient';

/** An expiration one day from now, valid for any build. */
export function tomorrow(): Date {
  return new Date(Date.now() + 24 * 60 * 60 * 1000);
}

export interface TestCapsaOptions {
  creatorId?: string;
  recipientId?: string;
  /** Index of the creator's test key bundle (default 0). */
  creatorKeyIndex?: number;
  /** Index of the recipient's test key bundle (default 1). */
  recipientKeyIndex?: number;
  /** Delegates registered for the recipient: each gets its own entry, acting for the recipient. */
  delegates?: Array<{ id: string; keyIndex: number }>;
  /** Default: "Test subject". Pass "" for none. */
  subject?: string;
  /** Default: "Test body". Pass "" for none. */
  body?: string;
  structured?: Record<string, unknown>;
  files?: Array<{ filename: string; content: Buffer; mimetype?: string; compress?: boolean }>;
  relatedPackages?: string[];
  internals?: BuilderInternals;
}

export interface TestCapsa {
  built: BuiltCapsa;
  creatorId: string;
  recipientId: string;
  creatorKeyBundle: PublicKeyBundle;
  partyKeys: PartyKey[];
  /** The capsa as the server returns it to `partyId` (default: the recipient). */
  response(partyId?: string): Capsa;
}

/**
 * The capsa as the server returns it to one party: the keychain filtered to
 * that party's own entry (or the entry of a delegate acting for it), `keychain.digests` for every
 * entry in keychain order, and `creatorSigningKeys`, which the server builds from the creator's
 * registered bundle (`creatorKeyBundle` here).
 */
export function toResponse(built: BuiltCapsa, creatorId: string, creatorKeyBundle: PublicKeyBundle, partyId: string): Capsa {
  const { packageId, keychain, ...rest } = built.capsa;
  const own = keychain.keys.filter((entry) => entry.party === partyId);
  return {
    ...rest,
    id: packageId,
    createdAt: '2026-12-03T00:00:00.000Z',
    updatedAt: '2026-12-03T00:00:00.000Z',
    status: 'active',
    creator: creatorId,
    creatorSigningKeys: creatorSigningKeysOf(validatePublicBundle(creatorKeyBundle)),
    keychain: {
      keys: structuredClone(own),
      digests: keychain.keys.map((entry) => entryDigest(packageId, creatorId, entry)),
    },
    files: structuredClone(built.capsa.files),
    totalSize: built.capsa.files.reduce((sum, file) => sum + file.size, 0),
  };
}

/** Builds a capsa from a creator to one recipient with the real builder. */
export async function buildTestCapsa(options: TestCapsaOptions = {}): Promise<TestCapsa> {
  const creatorId = options.creatorId ?? TEST_CREATOR_ID;
  const recipientId = options.recipientId ?? TEST_RECIPIENT_ID;
  const creator = testKeyBundle(options.creatorKeyIndex ?? 0);
  const partyKeys: PartyKey[] = [
    testPartyKey(creatorId, options.creatorKeyIndex ?? 0),
    ...(recipientId === creatorId ? [] : [testPartyKey(recipientId, options.recipientKeyIndex ?? 1)]),
    ...(options.delegates ?? []).map((delegate) => testPartyKey(delegate.id, delegate.keyIndex, [recipientId])),
  ];

  const builder = builderWithInternals(creatorId, creator.privateKeyBundle, TEST_LIMITS, options.internals);
  // A recipient stated through the internal hook is already set by the constructor
  if (!options.internals?.recipient) builder.addRecipient(recipientId);
  builder.withExpiration(tomorrow());
  const subject = options.subject ?? 'Test subject';
  const body = options.body ?? 'Test body';
  if (subject) builder.withSubject(subject);
  if (body) builder.withBody(body);
  if (options.structured) builder.withStructured(options.structured);
  if (options.relatedPackages) builder.metadata.relatedPackages = options.relatedPackages;
  for (const file of options.files ?? []) {
    builder.addFile({ buffer: file.content, filename: file.filename, mimetype: file.mimetype, compress: file.compress });
  }

  const built = await builder.build(partyKeys);
  return {
    built,
    creatorId,
    recipientId,
    creatorKeyBundle: creator.publicKeyBundle,
    partyKeys,
    response: (partyId = recipientId) => toResponse(built, creatorId, creator.publicKeyBundle, partyId),
  };
}
