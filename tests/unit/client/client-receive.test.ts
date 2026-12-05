/**
 * The client's receive path on real CAPSARA-PQ1 capsas: the capsa is built and signed by the
 * real builder, served as bytes by a fake transport, then verified, decrypted and downloaded
 * by an unmocked client.
 * @file tests/unit/client/client-receive.test.ts
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import axios, { AxiosError, type AxiosAdapter, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { CapsaraClient, type CapsaraClientOptions } from '../../../src/client/capsara-client.js';
import { CapsaraCapsaError } from '../../../src/errors/capsa-error.js';
import { SUITE_MESSAGES, creatorSigningKeysOf, validatePublicBundle } from '../../../src/internal/crypto/suite.js';
import { buildTestCapsa, type TestCapsa } from '../../fixtures/capsas.js';
import { testKeyBundle } from '../../fixtures/key-bundles.js';

const BASE_URL = 'https://api.example.com';
const BLOB_URL = 'https://blob.example.com/files/';

/** A response as the transport delivers it: bytes when the request asked for an unparsed body. */
function respond(config: InternalAxiosRequestConfig, status: number, body: unknown = {}): Promise<AxiosResponse> {
  const data = config.responseType === 'arraybuffer' && !Buffer.isBuffer(body) ? Buffer.from(JSON.stringify(body)) : body;
  const response: AxiosResponse = { data, status, statusText: String(status), headers: {}, config };
  if (status >= 400) {
    return Promise.reject(new AxiosError(`Request failed with status code ${status}`, String(status), config, {}, response));
  }
  return Promise.resolve(response);
}

interface FakeApi {
  adapter: AxiosAdapter;
  /** The URL of every request, in order. */
  requests: string[];
  /** Replaces the text served for the capsa. */
  capsaText?: string;
  /** Replaces the bytes blob storage returns for a file ID. */
  blobs: Map<string, Buffer>;
}

/** Serves one capsa to `partyId` as the server would, and its encrypted files from blob storage. */
function fakeApi(capsa: TestCapsa, partyId: string): FakeApi {
  const id = capsa.built.capsa.packageId;
  const api: FakeApi = {
    requests: [],
    blobs: new Map(capsa.built.files.map((file) => [file.metadata.fileId, file.data])),
    adapter: async (config) => {
      const url = config.url ?? '';
      api.requests.push(url);
      if (url === '/api/auth/login') {
        return respond(config, 200, { party: { id: partyId }, accessToken: 'access-1', refreshToken: 'refresh-1', expiresIn: 900 });
      }
      if (url === `/api/capsas/${id}`) {
        return respond(config, 200, Buffer.from(api.capsaText ?? JSON.stringify(capsa.response(partyId))));
      }
      const download = /^\/api\/capsas\/[^/]+\/files\/([^/]+)\/download$/.exec(url);
      if (download) {
        return respond(config, 200, { downloadUrl: `${BLOB_URL}${download[1]!}`, expiresAt: '2030-01-01T00:00:00Z' });
      }
      if (url.startsWith(BLOB_URL)) {
        const blob = api.blobs.get(url.slice(BLOB_URL.length));
        return blob ? respond(config, 200, blob) : respond(config, 404, Buffer.from('BlobNotFound'));
      }
      return respond(config, 404, { error: { code: 'NOT_FOUND', message: `Unexpected ${url}` } });
    },
  };
  return api;
}

function newClient(options: CapsaraClientOptions = {}): CapsaraClient {
  return new CapsaraClient(BASE_URL, { retry: { maxRetries: 0 }, ...options });
}

/** Content that gzip makes smaller, so the builder compresses it. */
function compressibleContent(length: number): Buffer {
  return Buffer.from('capsara '.repeat(Math.ceil(length / 8)).slice(0, length), 'utf-8');
}

describe('CapsaraClient receiving a real capsa', () => {
  let originalAdapter: typeof axios.defaults.adapter;

  beforeEach(() => {
    originalAdapter = axios.defaults.adapter;
  });

  afterEach(() => {
    axios.defaults.adapter = originalAdapter;
  });

  /** A client logged in as `partyId` against a fake API that serves `capsa`. */
  async function loggedIn(capsa: TestCapsa, partyId: string, options?: CapsaraClientOptions): Promise<{ client: CapsaraClient; api: FakeApi }> {
    const api = fakeApi(capsa, partyId);
    axios.defaults.adapter = api.adapter;
    const client = newClient(options);
    await client.login({ partyId, password: 'pw' });
    return { client, api };
  }

  describe('getCapsa', () => {
    it('verifies and decrypts the capsa for the logged-in recipient', async () => {
      const capsa = await buildTestCapsa({ subject: 'Policy documents', body: 'Please review.', structured: { policy: 'POL-1' } });
      const { client } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);

      const decrypted = await client.getCapsa(capsa.built.capsa.packageId);

      expect(decrypted.id).toBe(capsa.built.capsa.packageId);
      expect(decrypted.creator).toBe(capsa.creatorId);
      expect(decrypted.subject).toBe('Policy documents');
      expect(decrypted.body).toBe('Please review.');
      expect(decrypted.structured).toEqual({ policy: 'POL-1' });
      expect(decrypted.version).toBe('3.0.0');
      expect(decrypted.suite).toBe('CAPSARA-PQ1');
      expect(decrypted.signatures.map((s) => s.algorithm)).toEqual(['ML-DSA-87', 'ECDSA-P384-SHA384']);
      expect(decrypted.creatorKeyFingerprint).toBe(testKeyBundle(0).publicKeyFingerprint);
      expect(decrypted.keychain.keys.map((entry) => entry.party)).toEqual([capsa.recipientId]);
    });

    it('lets the creator open its own capsa', async () => {
      const capsa = await buildTestCapsa({ subject: 'Sent by me' });
      const { client } = await loggedIn(capsa, capsa.creatorId);
      client.setPrivateKey(testKeyBundle(0).privateKeyBundle);

      await expect(client.getCapsa(capsa.built.capsa.packageId)).resolves.toMatchObject({ subject: 'Sent by me' });
    });

    it('opens a one-entry keychain without a party ID when the client has not logged in', async () => {
      const capsa = await buildTestCapsa({ subject: 'No login' });
      axios.defaults.adapter = fakeApi(capsa, capsa.recipientId).adapter;
      const client = newClient();
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);

      await expect(client.getCapsa(capsa.built.capsa.packageId)).resolves.toMatchObject({ subject: 'No login' });
    });

    it('gives a delegate its own entry, acting for the recipient', async () => {
      const capsa = await buildTestCapsa({ subject: 'For the agency', delegates: [{ id: 'party_delegate', keyIndex: 2 }] });
      const { client } = await loggedIn(capsa, 'party_delegate');
      client.setPrivateKey(testKeyBundle(2).privateKeyBundle);

      const decrypted = await client.getCapsa(capsa.built.capsa.packageId);

      expect(decrypted.subject).toBe('For the agency');
      const own = decrypted.keychain.keys.find((entry) => entry.party === 'party_delegate');
      expect(own?.actingFor).toEqual([capsa.recipientId]);
      expect(own?.fingerprint).toBe(testKeyBundle(2).publicKeyFingerprint);
    });

    it('returns the capsa as the server sent it when decrypt is false, without a private key', async () => {
      const capsa = await buildTestCapsa();
      const { client } = await loggedIn(capsa, capsa.recipientId);

      const raw = await client.getCapsa(capsa.built.capsa.packageId, { decrypt: false });

      expect(raw).toEqual(capsa.response(capsa.recipientId));
      expect(raw.creatorSigningKeys).toEqual(creatorSigningKeysOf(validatePublicBundle(testKeyBundle(0).publicKeyBundle)));
      expect(raw).not.toHaveProperty('creatorKeyBundle');
      expect(raw).not.toHaveProperty('creatorPublicKey');
      expect(raw).not.toHaveProperty('signature');
    });

    it('fetches the capsa once for concurrent calls', async () => {
      const capsa = await buildTestCapsa();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const id = capsa.built.capsa.packageId;

      const [first, second] = await Promise.all([client.getCapsa(id), client.getCapsa(id)]);

      expect(first).toBe(second);
      expect(api.requests.filter((url) => url === `/api/capsas/${id}`)).toHaveLength(1);
    });
  });

  describe('private key bundles', () => {
    it('fails with PRIVATE_KEY_NOT_AVAILABLE when no configured bundle is the one the capsa was wrapped to', async () => {
      const capsa = await buildTestCapsa();
      const { client } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(3).privateKeyBundle);

      const error = await client.getCapsa(capsa.built.capsa.packageId).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({
        code: 'PRIVATE_KEY_NOT_AVAILABLE',
        statusCode: 0,
        message: SUITE_MESSAGES.PRIVATE_KEY_NOT_AVAILABLE,
        // The fingerprint of the entry says which earlier key bundle to add
        details: {
          capsaId: capsa.built.capsa.packageId,
          fingerprint: capsa.built.recipientKeyFingerprints.find((entry) => entry.party === capsa.recipientId)!.fingerprint,
        },
      });
    });

    it('opens a capsa wrapped to an earlier key bundle with addPreviousPrivateKey', async () => {
      const capsa = await buildTestCapsa({ subject: 'Before the rotation' });
      const { client } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(3).privateKeyBundle);
      client.addPreviousPrivateKey(testKeyBundle(1).privateKeyBundle);

      await expect(client.getCapsa(capsa.built.capsa.packageId)).resolves.toMatchObject({ subject: 'Before the rotation' });
    });

    it('opens a capsa wrapped to an earlier key bundle given in the previousPrivateKeys option', async () => {
      const capsa = await buildTestCapsa({ subject: 'Before the rotation' });
      const { client } = await loggedIn(capsa, capsa.recipientId, {
        previousPrivateKeys: [testKeyBundle(2).privateKeyBundle, testKeyBundle(1).privateKeyBundle],
      });
      client.setPrivateKey(testKeyBundle(3).privateKeyBundle);

      await expect(client.getCapsa(capsa.built.capsa.packageId)).resolves.toMatchObject({ subject: 'Before the rotation' });
    });
  });

  describe('a response that is not the signed capsa', () => {
    it('refuses a capsa whose signed content was changed with SIGNATURE_VERIFICATION_FAILED', async () => {
      const capsa = await buildTestCapsa();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      api.capsaText = JSON.stringify({ ...capsa.response(capsa.recipientId), keyCommitment: 'f'.repeat(64) });

      const error = await client.getCapsa(capsa.built.capsa.packageId).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({
        code: 'SIGNATURE_VERIFICATION_FAILED',
        statusCode: 0,
        message: SUITE_MESSAGES.SIGNATURE_VERIFICATION_FAILED,
      });
    });

    it('refuses a valid capsa served under another capsa ID with SIGNATURE_VERIFICATION_FAILED', async () => {
      const asked = await buildTestCapsa({ subject: 'The one asked for' });
      const other = await buildTestCapsa({ subject: 'Another capsa' });
      const { client, api } = await loggedIn(asked, asked.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      api.capsaText = JSON.stringify(other.response(other.recipientId));

      await expect(client.getCapsa(asked.built.capsa.packageId)).rejects.toMatchObject({
        code: 'SIGNATURE_VERIFICATION_FAILED',
        statusCode: 0,
        details: { capsaId: asked.built.capsa.packageId },
      });
    });

    it('refuses capsa text that states a member name twice with VALIDATION_ERROR', async () => {
      const capsa = await buildTestCapsa();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const text = JSON.stringify(capsa.response(capsa.recipientId));
      api.capsaText = `{"creator":"${capsa.creatorId}",${text.slice(1)}`;

      await expect(client.getCapsa(capsa.built.capsa.packageId)).rejects.toMatchObject({
        name: 'CapsaraCapsaError',
        code: 'VALIDATION_ERROR',
        statusCode: 0,
      });
      await expect(client.getCapsa(capsa.built.capsa.packageId, { decrypt: false })).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    });

    it('reports a capsa in the earlier format as UNSUPPORTED_SUITE', async () => {
      const capsa = await buildTestCapsa();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      api.capsaText = JSON.stringify({
        ...capsa.response(capsa.recipientId),
        signature: { algorithm: 'RS256', protected: 'p', payload: 'q', signature: 's' },
      });

      await expect(client.getCapsa(capsa.built.capsa.packageId)).rejects.toMatchObject({
        code: 'UNSUPPORTED_SUITE',
        statusCode: 0,
        message: SUITE_MESSAGES.UNSUPPORTED_SUITE,
      });
    });

    describe('is never stored in the cache', () => {
      const content = Buffer.from('a file of the capsa');

      function withFile(subject: string): Promise<TestCapsa> {
        return buildTestCapsa({ subject, files: [{ filename: 'report.txt', content }] });
      }

      /**
       * getCapsa is refused; a download of the same capsa must then fetch and verify the capsa
       * again (it holds no key for it), fail the same way, and never ask for the file.
       */
      async function expectNothingCached(client: CapsaraClient, api: FakeApi, id: string, fileId: string): Promise<void> {
        const capsaFetches = (): number => api.requests.filter((url) => url === `/api/capsas/${id}`).length;
        const fileRequests = (): string[] => api.requests.filter((url) => url.includes('/files/') || url.startsWith(BLOB_URL));

        const refused = await client.getCapsa(id).catch((e: unknown) => e);
        expect(refused).toBeInstanceOf(CapsaraCapsaError);
        expect(refused).toMatchObject({
          code: 'SIGNATURE_VERIFICATION_FAILED',
          statusCode: 0,
          message: SUITE_MESSAGES.SIGNATURE_VERIFICATION_FAILED,
          details: { capsaId: id },
        });
        expect(capsaFetches()).toBe(1);

        const download = await client.downloadFile(id, fileId).catch((e: unknown) => e);

        expect(download).toBeInstanceOf(CapsaraCapsaError);
        expect(download).toMatchObject({ code: 'SIGNATURE_VERIFICATION_FAILED', statusCode: 0, details: { capsaId: id } });
        // No cached key was used: the capsa was asked for again, and no file was
        expect(capsaFetches()).toBe(2);
        expect(fileRequests()).toEqual([]);

        // A second download is no different: the failed fetches left nothing behind either
        await expect(client.downloadFile(id, fileId)).rejects.toMatchObject({ code: 'SIGNATURE_VERIFICATION_FAILED' });
        expect(capsaFetches()).toBe(3);
        expect(fileRequests()).toEqual([]);
      }

      it('a capsa whose signed content was changed leaves no key or file metadata for downloadFile', async () => {
        const capsa = await withFile('Tampered in transit');
        const { client, api } = await loggedIn(capsa, capsa.recipientId);
        client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
        const response = capsa.response(capsa.recipientId);
        const otherIV = Buffer.alloc(12, 7).toString('base64url');
        expect(response.bodyIV).toBeTypeOf('string');
        expect(response.bodyIV).not.toBe(otherIV);
        api.capsaText = JSON.stringify({ ...response, bodyIV: otherIV });

        await expectNothingCached(client, api, capsa.built.capsa.packageId, capsa.built.capsa.files[0]!.fileId);
      });

      it('a valid capsa served under another capsa ID leaves no key or file metadata for downloadFile', async () => {
        const asked = await withFile('The one asked for');
        const other = await withFile('Another capsa');
        const { client, api } = await loggedIn(asked, asked.recipientId);
        client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
        api.capsaText = JSON.stringify(other.response(other.recipientId));
        const askedId = asked.built.capsa.packageId;
        const otherId = other.built.capsa.packageId;
        expect(otherId).not.toBe(askedId);

        await expectNothingCached(client, api, askedId, asked.built.capsa.files[0]!.fileId);

        // Nothing was stored under the ID the response stated either
        api.requests.length = 0;
        await expect(client.downloadFile(otherId, other.built.capsa.files[0]!.fileId)).rejects.toBeInstanceOf(CapsaraCapsaError);
        expect(api.requests).toEqual([`/api/capsas/${otherId}`]);
      });

      it('the control: the same capsa served unchanged is cached and its file downloads without a second fetch', async () => {
        const capsa = await withFile('Unchanged');
        const { client, api } = await loggedIn(capsa, capsa.recipientId);
        client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
        const id = capsa.built.capsa.packageId;

        await client.getCapsa(id);
        const result = await client.downloadFile(id, capsa.built.capsa.files[0]!.fileId);

        expect(result.data).toEqual(content);
        expect(api.requests.filter((url) => url === `/api/capsas/${id}`)).toHaveLength(1);
      });
    });
  });

  describe('downloadFile', () => {
    const large = compressibleContent(4096);
    const small = Buffer.from('a small file');

    async function capsaWithFiles(): Promise<TestCapsa> {
      return buildTestCapsa({
        files: [
          { filename: 'large.txt', content: large },
          { filename: 'small.txt', content: small },
        ],
      });
    }

    it('downloads, checks and decrypts each file of the capsa', async () => {
      const capsa = await capsaWithFiles();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const id = capsa.built.capsa.packageId;

      const decrypted = await client.getCapsa(id);
      const first = await client.downloadFile(id, decrypted.files[0]!.fileId);
      const second = await client.downloadFile(id, decrypted.files[1]!.fileId);

      expect(decrypted.files[0]?.compressed).toBe(true);
      expect(decrypted.stats).toMatchObject({ fileCount: 2, totalSize: decrypted.files[0]!.size + decrypted.files[1]!.size });
      expect(first.data).toEqual(large);
      expect(first.filename).toBe('large.txt');
      expect(second.data).toEqual(small);
      expect(second.filename).toBe('small.txt');
      expect(second.safeFilename).toBe('small.txt');
      // The capsa was fetched once: the downloads used the verified metadata the client cached
      expect(api.requests.filter((url) => url === `/api/capsas/${id}`)).toHaveLength(1);
    });

    it('refuses a malformed file ID with VALIDATION_ERROR before any request, on a capsa that is not cached', async () => {
      const capsa = await capsaWithFiles();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const sentBefore = api.requests.length;

      const error = await client.downloadFile(capsa.built.capsa.packageId, 'file_abc').catch((e: unknown) => e);

      expect(error).toMatchObject({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0 });
      expect(api.requests).toHaveLength(sentBefore);
    });

    it('refuses a malformed capsa ID with VALIDATION_ERROR before any request, in every method that takes one', async () => {
      const capsa = await capsaWithFiles();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const sentBefore = api.requests.length;
      const badId = 'capsa_short';

      const outcomes = await Promise.all([
        client.downloadFile(badId, 'file_abc.enc').catch((e: unknown) => e),
        client.getCapsa(badId).catch((e: unknown) => e),
        client.getCapsa(badId, { decrypt: false }).catch((e: unknown) => e),
        client.deleteCapsa(badId).catch((e: unknown) => e),
        client.getAuditEntries(badId).catch((e: unknown) => e),
        client.createAuditEntry(badId, { action: 'log', details: { note: 'x' } }).catch((e: unknown) => e),
      ]);

      for (const error of outcomes) {
        expect(error).toMatchObject({ code: 'VALIDATION_ERROR', statusCode: 0 });
      }
      expect(api.requests).toHaveLength(sentBefore);
    });

    it('fetches and verifies the capsa first when it is not cached', async () => {
      const capsa = await capsaWithFiles();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const id = capsa.built.capsa.packageId;

      const result = await client.downloadFile(id, capsa.built.capsa.files[0]!.fileId);

      expect(result.data).toEqual(large);
      expect(api.requests.filter((url) => url === `/api/capsas/${id}`)).toHaveLength(1);
    });

    it('refuses bytes that are not the signed blob with FILE_HASH_MISMATCH', async () => {
      const capsa = await capsaWithFiles();
      const { client, api } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const id = capsa.built.capsa.packageId;
      const [first, second] = capsa.built.capsa.files;
      // Blob storage returns the other file of the same capsa: valid ciphertext, the wrong file
      api.blobs.set(first!.fileId, capsa.built.files[1]!.data);

      const error = await client.downloadFile(id, first!.fileId).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(CapsaraCapsaError);
      expect(error).toMatchObject({
        code: 'FILE_HASH_MISMATCH',
        statusCode: 0,
        message: SUITE_MESSAGES.FILE_HASH_MISMATCH,
        details: { capsaId: id, fileId: first!.fileId },
      });
      // The other file is untouched and still downloads
      await expect(client.downloadFile(id, second!.fileId)).resolves.toMatchObject({ data: small });
    });

    it('refuses a compressed file larger than the maxDecompressedSize option with DOWNLOAD_FAILED', async () => {
      const capsa = await capsaWithFiles();
      const { client } = await loggedIn(capsa, capsa.recipientId, { maxDecompressedSize: large.length - 1 });
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const id = capsa.built.capsa.packageId;

      await expect(client.downloadFile(id, capsa.built.capsa.files[0]!.fileId)).rejects.toMatchObject({
        name: 'CapsaraCapsaError',
        code: 'DOWNLOAD_FAILED',
        statusCode: 0,
        message: SUITE_MESSAGES.DOWNLOAD_FAILED,
      });
      // The limit is on decompressed size: the file that is not compressed still downloads
      await expect(client.downloadFile(id, capsa.built.capsa.files[1]!.fileId)).resolves.toMatchObject({ data: small });
    });

    it('fails with FILE_NOT_FOUND for a file ID that is not in the verified capsa', async () => {
      const capsa = await capsaWithFiles();
      const { client } = await loggedIn(capsa, capsa.recipientId);
      client.setPrivateKey(testKeyBundle(1).privateKeyBundle);
      const id = capsa.built.capsa.packageId;

      await expect(client.downloadFile(id, 'file_missing.enc')).rejects.toMatchObject({
        code: 'FILE_NOT_FOUND',
        statusCode: 0,
        details: { capsaId: id, fileId: 'file_missing.enc' },
      });
    });
  });
});
