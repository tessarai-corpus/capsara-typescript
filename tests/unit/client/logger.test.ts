/**
 * The client-level logger option: the SDK's only message channel, silent when unset.
 * @file tests/unit/client/logger.test.ts
 */

import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import axios, { AxiosError, type AxiosAdapter, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { CapsaraClient, type CapsaraClientOptions } from '../../../src/client/capsara-client.js';
import type { Capsa } from '../../../src/types/index.js';
import { buildTestCapsa } from '../../fixtures/capsas.js';
import { testKeyBundle } from '../../fixtures/key-bundles.js';

const BASE_URL = 'https://api.example.com';
const SELF = 'party_self';
const CREATOR = 'party_creator';
const RETRY_FAST = { baseDelay: 1, maxDelay: 5 };

/** buildTestCapsa() gives the recipient test key bundle 1. */
const selfKeys = testKeyBundle(1);

/** A response as the transport delivers it: bytes when the request asked for an unparsed body. */
function respond(config: InternalAxiosRequestConfig, status: number, body: unknown = {}): Promise<AxiosResponse> {
  const data = config.responseType === 'arraybuffer' ? Buffer.from(JSON.stringify(body)) : body;
  const response: AxiosResponse = { data, status, statusText: String(status), headers: {}, config };
  if (status >= 400) {
    return Promise.reject(new AxiosError(`Request failed with status code ${status}`, String(status), config, {}, response));
  }
  return Promise.resolve(response);
}

/** A signed capsa from the real builder, as the server returns it to the recipient. */
let receivedCapsa: Capsa;

beforeAll(async () => {
  const capsa = await buildTestCapsa({ creatorId: CREATOR, recipientId: SELF, subject: 'hello' });
  receivedCapsa = capsa.response(SELF);
});

function fakeApi(): AxiosAdapter {
  let listCalls = 0;
  return async (config) => {
    const url = config.url ?? '';
    if (url === '/api/auth/login') {
      return respond(config, 200, { party: { id: SELF }, accessToken: 'access-1', refreshToken: 'refresh-1', expiresIn: 900 });
    }
    if (url === '/api/auth/refresh') {
      return respond(config, 401, { error: { code: 'INVALID_REFRESH_TOKEN', message: 'Refresh token revoked' } });
    }
    if (url === '/api/limits') {
      return respond(config, 500, { error: { code: 'INTERNAL_ERROR', message: 'boom' } });
    }
    if (url === '/api/capsas') {
      listCalls++;
      return listCalls === 1 ? respond(config, 503) : respond(config, 200, { capsas: [], pagination: { limit: 20, hasMore: false } });
    }
    if (url === `/api/capsas/${receivedCapsa.id}`) {
      return respond(config, 200, receivedCapsa);
    }
    return respond(config, 401, { error: { code: 'UNAUTHORIZED', message: 'Token expired' } });
  };
}

/**
 * Drive the three message sources (a 503 retry, a failed refresh, the limits fallback) and a
 * capsa that is verified and decrypted, which emits no message.
 */
async function exerciseAllPaths(client: CapsaraClient): Promise<{ subject: string | undefined }> {
  await client.login({ partyId: SELF, password: 'pw' });
  client.setPrivateKey(selfKeys.privateKeyBundle);
  await client.listCapsas();
  const decrypted = await client.getCapsa(receivedCapsa.id);
  await client.getLimits();
  await client.getAuditEntries('capsa_AAAAAAAAAAAAAAAAAAAAAA').catch(() => undefined);
  return { subject: decrypted.subject };
}

function newClient(options: CapsaraClientOptions): CapsaraClient {
  return new CapsaraClient(BASE_URL, options);
}

/** Lets the retry back-off timers fire on the fake clock until the work has finished. */
async function withTimers<T>(work: Promise<T>): Promise<T> {
  let finished = false;
  void work.then(
    () => { finished = true; },
    () => { finished = true; }
  );
  while (!finished) {
    await vi.advanceTimersByTimeAsync(10);
  }
  return work;
}

describe('client logger option', () => {
  let originalAdapter: typeof axios.defaults.adapter;

  beforeEach(() => {
    originalAdapter = axios.defaults.adapter;
    axios.defaults.adapter = fakeApi();
    // Only the timer functions are faked: the retry back-off waits on them, not on the real clock.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  });

  afterEach(() => {
    vi.useRealTimers();
    axios.defaults.adapter = originalAdapter;
    vi.restoreAllMocks();
  });

  it('writes nothing to the console when no logger is set', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((method) => vi.spyOn(console, method));

    const result = await withTimers(exerciseAllPaths(newClient({ retry: { ...RETRY_FAST, enableLogging: true } })));

    expect(result.subject).toBe('hello');
    for (const spy of spies) {
      expect(spy).not.toHaveBeenCalled();
    }
  });

  it('routes every SDK message through the logger option', async () => {
    const messages: string[] = [];

    const result = await withTimers(exerciseAllPaths(
      newClient({ logger: (m) => messages.push(m), retry: { ...RETRY_FAST, enableLogging: true } })
    ));

    expect(result.subject).toBe('hello');
    expect(messages).toEqual(expect.arrayContaining([
      expect.stringMatching(/^\[Capsara SDK\] Retry 1\/3 for 503 - waiting \d+ms$/),
      expect.stringMatching(/^Token refresh failed: /),
      'Could not fetch system limits, using fallback values',
    ]));
    // Verifying and decrypting a capsa emits nothing: a capsa opens whole or fails with a code
    expect(messages.some((m) => /decrypt|authTag|signature/i.test(m))).toBe(false);
  });

  it('does not emit retry messages when enableLogging is false', async () => {
    const messages: string[] = [];

    await withTimers(exerciseAllPaths(newClient({ logger: (m) => messages.push(m), retry: RETRY_FAST })));

    expect(messages.some((m) => m.startsWith('[Capsara SDK] Retry'))).toBe(false);
    expect(messages).toContain('Could not fetch system limits, using fallback values');
  });

  it('survives a logger that throws', async () => {
    const client = newClient({ logger: () => { throw new Error('boom'); } });

    await expect(withTimers(client.getLimits())).resolves.toBeDefined();
  });

  it('sends retry messages to retry.logger when it is set, even alongside the client logger', async () => {
    const retryLogger = { log: vi.fn() };

    await withTimers(newClient({ retry: { ...RETRY_FAST, enableLogging: true, logger: retryLogger } }).listCapsas());
    expect(retryLogger.log).toHaveBeenCalledWith(expect.stringMatching(/^\[Capsara SDK\] Retry 1\/3 for 503/));

    axios.defaults.adapter = fakeApi();
    retryLogger.log.mockClear();
    const messages: string[] = [];
    await withTimers(
      newClient({ logger: (m) => messages.push(m), retry: { ...RETRY_FAST, enableLogging: true, logger: retryLogger } })
        .listCapsas()
    );
    expect(retryLogger.log).toHaveBeenCalledWith(expect.stringMatching(/^\[Capsara SDK\] Retry 1\/3 for 503/));
    expect(messages.some((m) => m.startsWith('[Capsara SDK] Retry'))).toBe(false);
  });

  it('falls back to the client logger for retry messages when retry.logger is unset', async () => {
    const messages: string[] = [];

    await withTimers(newClient({ logger: (m) => messages.push(m), retry: { ...RETRY_FAST, enableLogging: true } }).listCapsas());

    expect(messages.some((m) => /^\[Capsara SDK\] Retry 1\/3 for 503 - waiting \d+ms$/.test(m))).toBe(true);
  });

  it('keeps warnings on the client logger when retry.logger is set', async () => {
    const retryLogger = { log: vi.fn() };
    const messages: string[] = [];

    await withTimers(newClient({ logger: (m) => messages.push(m), retry: { ...RETRY_FAST, logger: retryLogger } }).getLimits());

    expect(messages).toEqual(['Could not fetch system limits, using fallback values']);
    expect(retryLogger.log).not.toHaveBeenCalled();
  });
});
