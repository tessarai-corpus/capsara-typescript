/**
 * Tests for on-behalf-of.ts and the requests that carry onBehalfOf: whom a delegate acts for.
 * @file tests/unit/internal/utils/on-behalf-of.test.ts
 */

import { describe, it, expect, vi } from 'vitest';
import type { AxiosInstance } from 'axios';
import {
  assertOnBehalfOf,
  onBehalfOfBody,
  onBehalfOfKey,
  onBehalfOfQuery,
  recordedOnBehalfOf,
} from '../../../../src/internal/utils/on-behalf-of.js';
import { AuditService } from '../../../../src/internal/services/audit-service.js';
import { CapsaService } from '../../../../src/internal/services/capsa-service.js';
import { DownloadService } from '../../../../src/internal/services/download-service.js';
import { loadVectors, type Loose } from '../../../fixtures/pq1-vectors.js';

const CAPSA_ID = 'capsa_AAAAAAAAAAAAAAAAAAAAAA';
const FILE_ID = 'file_abc.enc';
const validation = expect.objectContaining({ code: 'VALIDATION_ERROR', statusCode: 0 });

describe('assertOnBehalfOf', () => {
  it('accepts nothing, all, and a list of distinct party IDs', () => {
    expect(() => assertOnBehalfOf(undefined)).not.toThrow();
    expect(() => assertOnBehalfOf('all')).not.toThrow();
    expect(() => assertOnBehalfOf(['party_a', 'party_b'])).not.toThrow();
  });

  it('refuses an empty list, a party named twice, a value that is not a party ID, and more than 100', () => {
    expect(() => assertOnBehalfOf([])).toThrow(validation);
    expect(() => assertOnBehalfOf(['party_a', 'party_a'])).toThrow(validation);
    expect(() => assertOnBehalfOf(['party a'])).toThrow(validation);
    expect(() => assertOnBehalfOf(['party/a'])).toThrow(validation);
    expect(() => assertOnBehalfOf('ALL' as unknown as 'all')).toThrow(validation);
    expect(() => assertOnBehalfOf(Array.from({ length: 101 }, (_, i) => `party_${i}`))).toThrow(validation);
  });
});

describe('request forms', () => {
  it('puts a list in repeated query parameters, and all in onBehalfOfAll', () => {
    expect(onBehalfOfQuery(undefined)).toBe('');
    expect(onBehalfOfQuery(['party_a', 'party_b'])).toBe('?onBehalfOf=party_a&onBehalfOf=party_b');
    expect(onBehalfOfQuery('all')).toBe('?onBehalfOfAll=true');
  });

  it('puts a list or all in the body', () => {
    expect(onBehalfOfBody(undefined)).toEqual({});
    expect(onBehalfOfBody(['party_a'])).toEqual({ onBehalfOf: ['party_a'] });
    expect(onBehalfOfBody('all')).toEqual({ onBehalfOfAll: true });
  });

  it('tells values apart for requests shared while in flight', () => {
    expect(new Set([onBehalfOfKey(undefined), onBehalfOfKey('all'), onBehalfOfKey(['all']), onBehalfOfKey(['party_a'])]).size).toBe(4);
  });

  it('reads whom the server recorded an open for from the response member', () => {
    expect(recordedOnBehalfOf(undefined)).toBeUndefined();
    expect(recordedOnBehalfOf([])).toEqual([]);
    expect(recordedOnBehalfOf(['party_a', 'party_b'])).toEqual(['party_a', 'party_b']);
    expect(recordedOnBehalfOf('party_a')).toBeNull();
    expect(recordedOnBehalfOf([1])).toBeNull();
    expect(recordedOnBehalfOf(['party a'])).toBeNull();
  });
});

describe('services send onBehalfOf', () => {
  it('createAuditEntry sends onBehalfOfAll for all, and refuses a bad value before any request', async () => {
    const post = vi.fn().mockResolvedValue({ data: { success: true } });
    const service = new AuditService({ axiosInstance: { post } as unknown as AxiosInstance });

    await service.createAuditEntry(CAPSA_ID, { action: 'processed', onBehalfOf: 'all' });
    expect(post).toHaveBeenCalledWith(`/api/capsas/${CAPSA_ID}/audit`, { action: 'processed', onBehalfOfAll: true });

    await service.createAuditEntry(CAPSA_ID, { action: 'processed', onBehalfOf: ['party_a'] });
    expect(post).toHaveBeenLastCalledWith(`/api/capsas/${CAPSA_ID}/audit`, { action: 'processed', onBehalfOf: ['party_a'] });

    await expect(service.createAuditEntry(CAPSA_ID, { action: 'processed', onBehalfOf: [] })).rejects.toThrow(validation);
    expect(post).toHaveBeenCalledTimes(2);
  });

  it('getCapsa puts onBehalfOf in the query, and refuses a bad value before any request', async () => {
    const get = vi.fn().mockRejectedValue(new Error('stop'));
    const service = new CapsaService({ axiosInstance: { get } as unknown as AxiosInstance });

    await expect(service.getCapsa(CAPSA_ID, ['party_a'])).rejects.toThrow();
    expect(get.mock.calls[0]![0]).toBe(`/api/capsas/${CAPSA_ID}?onBehalfOf=party_a`);

    await expect(service.getCapsa(CAPSA_ID, ['bad id'])).rejects.toThrow(validation);
    expect(get).toHaveBeenCalledTimes(1);
  });

  it('getCapsa takes the stated onBehalfOf off the capsa, and refuses one that is not a list of party IDs', async () => {
    const answer = (onBehalfOf: unknown): ReturnType<typeof vi.fn> =>
      vi.fn().mockResolvedValue({ data: JSON.stringify({ id: CAPSA_ID, onBehalfOf }) });

    const service = new CapsaService({ axiosInstance: { get: answer(['party_a']) } as unknown as AxiosInstance });
    const capsa = (await service.getCapsa(CAPSA_ID)) as unknown as Record<string, unknown>;
    expect(capsa['id']).toBe(CAPSA_ID);
    expect(capsa).not.toHaveProperty('onBehalfOf');

    const bad = new CapsaService({ axiosInstance: { get: answer('party_a') } as unknown as AxiosInstance });
    await expect(bad.getCapsa(CAPSA_ID)).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
  });

  it('getDecryptedCapsa reports the stated onBehalfOf and keeps the master key for a later download', async () => {
    // The several-recipients capsa of the vectors, as its shared delegate receives it
    const vector = loadVectors('capsa').vectors.find((v: Loose) => (v.parties as Loose[]).filter((p: Loose) => p.role === 'recipient').length === 2) as Loose;
    const response = (vector.responses as Loose[]).find((r: Loose) => (r.capsa.keychain.keys as Loose[])[0]?.actingFor?.length === 2) as Loose;
    const party = (vector.parties as Loose[]).find((p: Loose) => p.partyId === response.partyId) as Loose;
    const recipients = response.capsa.keychain.keys[0].actingFor as string[];
    const get = vi.fn().mockResolvedValue({ data: JSON.stringify({ ...response.capsa, onBehalfOf: recipients }) });
    const service = new CapsaService({ axiosInstance: { get } as unknown as AxiosInstance });

    const capsa = await service.getDecryptedCapsa(vector.requestedId, party.privateKeyBundle, { partyId: party.partyId }, 'all');

    expect(capsa.onBehalfOf).toEqual(recipients);
    expect(Buffer.isBuffer(capsa._masterKey)).toBe(true);
    expect(capsa._masterKey.toString('hex')).toBe(vector.inputs.masterKeyHex);
  });

  it('getFileDownloadUrl puts onBehalfOf in the query', async () => {
    const get = vi.fn().mockResolvedValue({ data: { downloadUrl: 'https://blob.example/x', expiresAt: '2027-01-01T00:00:00Z' } });
    const service = new DownloadService({ axiosInstance: { get } as unknown as AxiosInstance } as never);

    await service.getFileDownloadUrl(CAPSA_ID, FILE_ID, 60, 'all');
    expect(get.mock.calls[0]![0]).toBe(`/api/capsas/${CAPSA_ID}/files/${FILE_ID}/download?onBehalfOfAll=true`);
  });
});
