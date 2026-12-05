/**
 * Connect timeout on the SDK's HTTP agents, exercised against real local sockets.
 * The timer functions are faked, so each test proves the outcome (which delay was armed,
 * whether it was cleared, which error surfaced) without waiting on the real clock.
 * @file tests/unit/internal/config/connect-timeout.test.ts
 */

import { describe, it, expect, vi, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import * as http from 'http';
import * as https from 'https';
import * as net from 'net';
import axios from 'axios';
import {
  DEFAULT_TIMEOUT_CONFIG,
  createAxiosConfig,
  createAgentForProtocol,
  createHttpAgent,
  createHttpsAgent,
  type HttpTimeoutConfig,
} from '../../../../src/internal/config/http-client.js';
import { createHttpClient } from '../../../../src/internal/http-factory.js';
import { parseApiError } from '../../../../src/errors/capsara-error.js';

vi.mock('../../../../src/internal/upload/multipart-builder.js', () => ({
  CapsasMultipartBuilder: vi.fn().mockImplementation(function () {
    return {
      addMetadata: vi.fn().mockReturnThis(),
      addCapsaMetadata: vi.fn().mockReturnThis(),
      addFileBinary: vi.fn().mockReturnThis(),
      build: vi.fn().mockReturnValue(Buffer.from('body')),
      getContentType: vi.fn().mockReturnValue('multipart/form-data; boundary=x'),
    };
  }),
}));

import { UploadService } from '../../../../src/internal/services/upload-service.js';
import type { CapsaBuilder } from '../../../../src/builder/capsa-builder.js';
import type { KeyManager } from '../../../../src/internal/services/key-service.js';

const CONNECT_MS = 150;
const config: HttpTimeoutConfig = { ...DEFAULT_TIMEOUT_CONFIG, connectTimeout: CONNECT_MS };

// Accepts TCP but never answers the TLS handshake, so 'secureConnect' never fires.
let stalledTls: net.Server;
let stalledPort = 0;
const stalledSockets = new Set<net.Socket>();

// Accepts plain HTTP requests and holds each response until the test releases it.
let holdingHttp: http.Server;
let holdingPort = 0;
let heldResponse: http.ServerResponse | undefined;
let notifyArrival: (() => void) | undefined;

/** Fake timers limited to setTimeout and clearTimeout, with spies that record how the guard used them. */
function watchTimers() {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  const setSpy = vi.spyOn(globalThis, 'setTimeout');
  const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
  const setCalls = () => setSpy.mock.calls as unknown as unknown[][];
  return {
    /** Delays passed to setTimeout so far. */
    armedDelays: () => setCalls().map((call) => call[1]),
    /** The timer handle returned for the first setTimeout call with this delay. */
    handleFor: (ms: number): unknown => setSpy.mock.results[setCalls().findIndex((call) => call[1] === ms)]?.value,
    /** Timer handles passed to clearTimeout so far. */
    clearedHandles: () => (clearSpy.mock.calls as unknown as unknown[][]).map((call) => call[0]),
    /** Yields to the event loop until the guard has armed a timer with this delay (no clock time passes). */
    armed: async (ms: number) => {
      while (!setCalls().some((call) => call[1] === ms)) {
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
    },
  };
}

function listen(server: net.Server): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve((server.address() as net.AddressInfo).port));
  });
}

function requestError(options: http.RequestOptions, lib: typeof http = http): Promise<NodeJS.ErrnoException> {
  return new Promise((resolve, reject) => {
    const req = lib.request(options, () => reject(new Error('unexpected response')));
    req.on('error', resolve);
    req.end();
  });
}

beforeAll(async () => {
  stalledTls = net.createServer((socket) => {
    stalledSockets.add(socket);
    socket.on('close', () => stalledSockets.delete(socket));
  });
  stalledPort = await listen(stalledTls);

  holdingHttp = http.createServer((_req, res) => {
    heldResponse = res;
    notifyArrival?.();
  });
  holdingPort = await listen(holdingHttp);
});

afterAll(async () => {
  stalledSockets.forEach((s) => s.destroy());
  holdingHttp.closeAllConnections();
  await Promise.all([
    new Promise((r) => stalledTls.close(r)),
    new Promise((r) => holdingHttp.close(r)),
  ]);
});

describe('connect timeout', () => {
  beforeEach(() => {
    heldResponse = undefined;
    notifyArrival = undefined;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('destroys an HTTPS connection whose TLS handshake does not finish in time', async () => {
    const timers = watchTimers();

    const pending = requestError(
      { host: '127.0.0.1', port: stalledPort, agent: createHttpsAgent(config) },
      https as unknown as typeof http
    );
    expect(timers.armedDelays()).toContain(CONNECT_MS);
    await vi.advanceTimersByTimeAsync(CONNECT_MS);
    const error = await pending;

    expect(error.code).toBe('ETIMEDOUT');
    expect(error.message).toContain(`${CONNECT_MS} ms`);
  });

  it('destroys an HTTP connection that does not connect in time', async () => {
    const timers = watchTimers();

    const pending = requestError({
      host: 'example.invalid',
      port: 80,
      agent: createHttpAgent(config),
      lookup: () => undefined,
    } as http.RequestOptions);
    expect(timers.armedDelays()).toContain(CONNECT_MS);
    await vi.advanceTimersByTimeAsync(CONNECT_MS);
    const error = await pending;

    expect(error.code).toBe('ETIMEDOUT');
    expect(error.message).toContain(`${CONNECT_MS} ms`);
  });

  it('applies the connect timeout to upload agents', async () => {
    const timers = watchTimers();

    const pending = requestError({
      host: 'example.invalid',
      port: 80,
      agent: createAgentForProtocol('http:', config.uploadTimeout, config),
      lookup: () => undefined,
    } as http.RequestOptions);
    expect(timers.armedDelays()).toContain(CONNECT_MS);
    await vi.advanceTimersByTimeAsync(CONNECT_MS);
    const error = await pending;

    expect(error.code).toBe('ETIMEDOUT');
    expect(error.message).toContain(`${CONNECT_MS} ms`);
  });

  it('does not limit a request once the socket has connected', async () => {
    const timers = watchTimers();
    const client = axios.create(createAxiosConfig(`http://127.0.0.1:${holdingPort}`, 10_000, config));
    const arrived = new Promise<void>((resolve) => {
      notifyArrival = resolve;
    });

    const pending = client.get('/');
    await arrived;

    // The guard armed its timer and cleared it once the socket connected.
    const guardTimer = timers.handleFor(CONNECT_MS);
    expect(guardTimer).toBeDefined();
    expect(timers.clearedHandles()).toContain(guardTimer);

    await vi.advanceTimersByTimeAsync(CONNECT_MS * 10);
    expect(heldResponse).toBeDefined();
    heldResponse?.end('{"ok":true}');
    const response = await pending;

    expect(response.data).toEqual({ ok: true });
  });

  it.each([0, Number.MAX_SAFE_INTEGER])('does not arm a timer when connectTimeout is %s', async (connectTimeout) => {
    const timers = watchTimers();
    const timersBefore = vi.getTimerCount();
    const agent = createHttpAgent({ ...config, connectTimeout });
    const req = http.request({ host: 'example.invalid', port: 80, agent, lookup: () => undefined } as http.RequestOptions);
    const onError = vi.fn();
    req.on('error', onError);
    req.end();

    expect(timers.armedDelays()).not.toContain(connectTimeout);
    expect(vi.getTimerCount()).toBe(timersBefore);
    await vi.advanceTimersByTimeAsync(60 * 60 * 1000);
    expect(onError).not.toHaveBeenCalled();
    req.destroy();
  });

  it('surfaces as NETWORK_ERROR on API calls', async () => {
    const timers = watchTimers();
    const client = axios.create(createAxiosConfig(`https://127.0.0.1:${stalledPort}`, 10_000, config));

    const pending = client.get('/api/limits').catch((e: unknown) => e);
    await timers.armed(CONNECT_MS);
    await vi.advanceTimersByTimeAsync(CONNECT_MS);
    const error = await pending;

    expect(parseApiError(error, 'UNKNOWN').code).toBe('NETWORK_ERROR');
  });

  it('surfaces as NETWORK_ERROR on calls made through the HTTP client factory', async () => {
    const timers = watchTimers();
    const client = createHttpClient({ baseUrl: `https://127.0.0.1:${stalledPort}`, timeout: config, retry: { maxRetries: 0 } });

    const pending = client.get('/api/auth/me').catch((e: unknown) => e);
    await timers.armed(CONNECT_MS);
    await vi.advanceTimersByTimeAsync(CONNECT_MS);
    const error = await pending;

    expect(parseApiError(error, 'UNKNOWN').code).toBe('NETWORK_ERROR');
  });

  it('surfaces as NETWORK_ERROR on each capsa of an upload', async () => {
    const builder = {
      getFileCount: () => 1,
      getRecipientIds: () => ['recipient_1'],
      build: vi.fn().mockResolvedValue({
        capsa: { packageId: 'capsa_1' },
        files: [{ data: Buffer.from('x'), metadata: { fileId: 'file_0.enc' } }],
      }),
    } as unknown as CapsaBuilder;
    const timers = watchTimers();
    const service = new UploadService({
      baseUrl: `https://127.0.0.1:${stalledPort}`,
      keyManager: { fetchPartyKeys: vi.fn().mockResolvedValue([]) } as unknown as KeyManager,
      getToken: () => 'token',
      timeoutConfig: config,
      retryConfig: { maxRetries: 0, baseDelay: 1, maxDelay: 1, enableLogging: false, logger: { log: vi.fn() } },
      logger: { log: vi.fn() },
      maxBatchSize: 100,
      getLimits: async () => ({ maxFileSize: 1024, maxFilesPerCapsa: 10, maxTotalSize: 1024 }),
    });

    const pending = service.sendCapsas([builder], 'creator_1');
    await timers.armed(CONNECT_MS);
    await vi.advanceTimersByTimeAsync(CONNECT_MS);
    const result = await pending;

    expect(result.failed).toBe(1);
    expect(result.errors?.[0]).toMatchObject({ index: 0, code: 'NETWORK_ERROR' });
  });
});
