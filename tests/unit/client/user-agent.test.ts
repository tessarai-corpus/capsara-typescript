/**
 * One User-Agent format and X-SDK-Version on every API request, pinned to the shared parity vectors.
 * @file tests/unit/client/user-agent.test.ts
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import * as http from 'http';
import type { AddressInfo } from 'net';
import { CapsaraClient } from '../../../src/client/capsara-client.js';
import { CapsaraError } from '../../../src/errors/capsara-error.js';
import type { KeyManager } from '../../../src/internal/services/key-service.js';
import type { DownloadService } from '../../../src/internal/services/download-service.js';
import type { UploadService } from '../../../src/internal/services/upload-service.js';
import { SDK_VERSION, DEFAULT_USER_AGENT, buildUserAgent } from '../../../src/internal/version.js';
import { parityVectors } from '../../fixtures/parity-vectors.js';

const { pattern, customSuffix, acceptedSuffixes, rejectedSuffixes, rejectedMessage } = parityVectors.userAgent;
const UA_PATTERN = new RegExp(pattern);

interface Seen {
  method: string;
  path: string;
  userAgent: string | undefined;
  sdkVersion: string | undefined;
}

/** Canned JSON for every path the client under test hits. */
function reply(method: string, path: string): { status: number; body: unknown } {
  const key = `${method} ${path}`;
  switch (key) {
    case 'POST /api/auth/login':
      return {
        status: 200,
        body: {
          party: { id: 'party_1', email: 'p@example.com', name: 'Party', kind: 'carrier' },
          accessToken: 'access-token',
          refreshToken: 'refresh-token',
          expiresIn: 900,
        },
      };
    case 'GET /api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA':
      return { status: 200, body: { id: 'capsa_AAAAAAAAAAAAAAAAAAAAAA' } };
    case 'GET /api/capsas':
      return { status: 200, body: { capsas: [], pagination: { limit: 20, hasMore: false } } };
    case 'GET /api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit':
      return { status: 200, body: { auditEntries: [], pagination: { page: 1, limit: 20, total: 0, totalPages: 0 } } };
    case 'GET /api/limits':
      return { status: 200, body: {} };
    case 'GET /api/account/key':
      return { status: 200, body: { publicKeyBundle: null } };
    case 'POST /api/party/keys':
      return { status: 200, body: { parties: [] } };
    case 'GET /api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/files/file_1.enc/download':
      return { status: 200, body: { downloadUrl: 'https://blob.example.com/f?sig=x', expiresAt: '2030-01-01T00:00:00Z' } };
    case 'POST /api/capsas':
      return { status: 201, body: { batchId: 'batch_1', successful: 0, failed: 0, created: [] } };
    default:
      return { status: 404, body: { error: { code: 'NOT_FOUND', message: `Unexpected ${key}` } } };
  }
}

describe('User-Agent and X-SDK-Version on every API request', () => {
  let server: http.Server;
  let baseUrl: string;
  const seen: Seen[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      seen.push({
        method: req.method ?? '',
        path: url.pathname,
        userAgent: req.headers['user-agent'],
        sdkVersion: typeof req.headers['x-sdk-version'] === 'string' ? req.headers['x-sdk-version'] : undefined,
      });
      req.on('data', () => undefined);
      req.on('end', () => {
        const { status, body } = reply(req.method ?? '', url.pathname);
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(body));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  beforeEach(() => {
    seen.length = 0;
  });

  /** Drives every request kind the client makes to the Capsara API; blob storage is not an API request. */
  async function driveEveryRequest(client: CapsaraClient): Promise<string[]> {
    const internals = client as unknown as {
      keyManager: KeyManager;
      downloadService: DownloadService;
      uploadService: UploadService;
    };
    const upload = internals.uploadService as unknown as {
      sendWithRetry(body: Buffer, contentType: string): Promise<unknown>;
    };

    await client.login({ partyId: 'party_1', password: 'pw' });
    await client.getCapsa('capsa_AAAAAAAAAAAAAAAAAAAAAA', { decrypt: false });
    await client.listCapsas();
    await client.getAuditEntries('capsa_AAAAAAAAAAAAAAAAAAAAAA');
    await client.getLimits();
    await client.getCurrentPublicKey();
    await internals.keyManager.fetchPartyKeys(['party_1']);
    await internals.downloadService.getFileDownloadUrl('capsa_AAAAAAAAAAAAAAAAAAAAAA', 'file_1.enc');
    await upload.sendWithRetry(Buffer.from('multipart'), 'multipart/form-data; boundary=b');

    return [
      'POST /api/auth/login',
      'GET /api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA',
      'GET /api/capsas',
      'GET /api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/audit',
      'GET /api/limits',
      'GET /api/account/key',
      'POST /api/party/keys',
      'GET /api/capsas/capsa_AAAAAAAAAAAAAAAAAAAAAA/files/file_1.enc/download',
      'POST /api/capsas',
    ];
  }

  it('(a) the default User-Agent matches the shared pattern', () => {
    expect(buildUserAgent()).toBe(DEFAULT_USER_AGENT);
    expect(DEFAULT_USER_AGENT).toMatch(UA_PATTERN);
    expect(DEFAULT_USER_AGENT).toMatch(new RegExp(`^Capsara-SDK-typescript/${SDK_VERSION.replace(/\./g, '\\.')} \\(Node\\.js `));
    const os = { win32: 'Windows', linux: 'Linux', darwin: 'macOS' }[process.platform as string] ?? 'unknown';
    expect(DEFAULT_USER_AGENT).toContain(`(Node.js ${process.version}; ${os})`);
  });

  it('(b) a custom suffix is appended after one space and the result still matches the pattern', () => {
    const ua = buildUserAgent(customSuffix);
    expect(ua).toBe(`${DEFAULT_USER_AGENT} ${customSuffix}`);
    expect(ua).toMatch(UA_PATTERN);
  });

  it.each(rejectedSuffixes.map((suffix) => [JSON.stringify(suffix), suffix]))(
    '(c) refuses the unsendable suffix %s at client construction with VALIDATION_ERROR',
    (_label, suffix) => {
      let thrown: unknown;
      try {
        new CapsaraClient('https://api.example.com', { userAgent: suffix });
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(CapsaraError);
      expect(thrown).toMatchObject({ name: 'CapsaraError', code: 'VALIDATION_ERROR', statusCode: 0, message: rejectedMessage });
    }
  );

  it.each(acceptedSuffixes.map((suffix) => [JSON.stringify(suffix), suffix]))(
    '(c) accepts the printable ASCII suffix %s at client construction',
    (_label, suffix) => {
      expect(() => new CapsaraClient('https://api.example.com', { userAgent: suffix })).not.toThrow();
      expect(buildUserAgent(suffix)).toMatch(UA_PATTERN);
    }
  );

  it('(d) every API request carries X-SDK-Version and a User-Agent matching the pattern', async () => {
    const client = new CapsaraClient(baseUrl, { retry: { maxRetries: 0 } });

    const expected = await driveEveryRequest(client);

    const keys = seen.map((s) => `${s.method} ${s.path}`);
    for (const key of expected) {
      expect(keys).toContain(key);
    }
    expect(seen.length).toBe(expected.length);
    for (const request of seen) {
      expect(request.sdkVersion, `${request.method} ${request.path}`).toBe(SDK_VERSION);
      expect(request.userAgent, `${request.method} ${request.path}`).toMatch(UA_PATTERN);
      expect(request.userAgent).toBe(DEFAULT_USER_AGENT);
    }
  });

  it('(d) with a custom suffix every API request carries <default> <suffix>', async () => {
    const client = new CapsaraClient(baseUrl, { userAgent: customSuffix, retry: { maxRetries: 0 } });

    const expected = await driveEveryRequest(client);

    expect(seen.length).toBe(expected.length);
    for (const request of seen) {
      expect(request.sdkVersion, `${request.method} ${request.path}`).toBe(SDK_VERSION);
      expect(request.userAgent, `${request.method} ${request.path}`).toBe(`${DEFAULT_USER_AGENT} ${customSuffix}`);
      expect(request.userAgent).toMatch(UA_PATTERN);
    }
  });
});
