# Capsara SDK - TypeScript

A **capsa** is a zero-knowledge encrypted envelope for securely exchanging files and data between multiple parties. Each capsa is sealed with its own encryption key and can only be opened by the parties explicitly authorized to access it. Capsara never sees your content, your keys, or your metadata.

## Features

- **AES-256-GCM** encryption with unique keys per capsa
- **CAPSARA-PQ1** cryptographic suite, combining post-quantum and classical algorithms
- **Hybrid key wrap** for multi-party access: ML-KEM-1024 together with ECDH P-384
- **Two digital signatures** on every capsa, ML-DSA-87 and ECDSA P-384; both must verify
- **Compression** with gzip before encryption
- **Encrypted subject, body, and structured data**
- **Batch sending** with automatic chunking

## Requirements

- Node.js 24.15 or later
- The package is published as an ES module

Version 3 of the SDK reads and writes capsas of the CAPSARA-PQ1 suite only. A capsa in an earlier format fails with `UNSUPPORTED_SUITE`, and a server that no longer accepts an older SDK answers it with `SDK_UPGRADE_REQUIRED`.

## Installation

```bash
npm install @capsara/sdk
```

## Initialize the Client

```typescript
import { CapsaraClient } from '@capsara/sdk';

const client = new CapsaraClient('https://capsara-env-api-url.com');
```

## Authentication

Authentication requires two steps: login with your credentials, then set your private key bundle for cryptographic operations.

### Login

```typescript
await client.login({
  partyId: 'party_...',
  password: '...'
});
```

### Set Private Key

After logging in, set your private key bundle for signing and decryption. A party's key is a **key bundle**: a public key bundle that you register with Capsara, and a private key bundle that never leaves your environment. Generate one with `CapsaraClient.generateKeyBundle()`, store the private key bundle, then register the public key bundle with `addPublicKey()`:

```typescript
const keyBundle = await CapsaraClient.generateKeyBundle();

// Your code to store the private key bundle in secure storage (key vault, HSM, etc.)
await storePrivateKeyInSecureStorage(keyBundle.privateKeyBundle);

await client.addPublicKey(keyBundle.publicKeyBundle, keyBundle.publicKeyFingerprint);
client.setPrivateKey(keyBundle.privateKeyBundle);
```

The private key bundle is plaintext JSON text. The SDK does not encrypt it or protect it with a password: storing it securely is your application's job.

On later runs, load the private key bundle from your secure storage:

```typescript
// Your code to load the private key bundle from secure storage (key vault, HSM, etc.)
const privateKey = loadPrivateKeyFromSecureStorage();

client.setPrivateKey(privateKey);
```

`setPrivateKey()` throws a `CapsaraError` with code `INVALID_PRIVATE_KEY` if the text is not a valid private key bundle.

## Sending Capsas

Use a capsa builder to create capsas with recipients and files. Always use `sendCapsas()` even for a single capsa since it handles encryption and batching efficiently.

```typescript
import { CapsaraClient, CapsaraError, FileInput } from '@capsara/sdk';

try {
  // Create a builder for each capsa you want to send
  const builder = await client.createCapsaBuilder();

  // Add the recipient (one per capsa; their delegates are added automatically)
  builder.addRecipient('party_recipient1');

  // Add files from path or buffer
  builder.addFile(FileInput.fromPath('./documents/policy.pdf'));
  builder.addFile(FileInput.fromBuffer(
    Buffer.from('Policy data here'),
    'policy-data.txt'
  ));

  // Add optional metadata
  builder.withSubject('Policy Documents - Q1 2025');
  builder.withBody('Please review the attached policy documents.');
  builder.withStructured({
    policyNumber: 'POL-12345',
    effectiveDate: '2025-01-01'
  });

  // Set expiration
  builder.withExpiration(new Date(Date.now() + 90 * 24 * 60 * 60 * 1000));

  // Send
  const result = await client.sendCapsas([builder]);
  console.log(`Sent ${result.successful} capsa(s)`);

  // Each created capsa lists the parties it was encrypted to and the fingerprint of each key bundle
  for (const created of result.created) {
    for (const { party, fingerprint } of created.recipientKeyFingerprints) {
      console.log(`${created.packageId} -> ${party} (${fingerprint})`);
    }
  }

  if (result.failed > 0) {
    console.error(`${result.failed} capsas failed to send`);
  }
} catch (error) {
  if (error instanceof CapsaraError) {
    console.error(`Failed to send: ${error.code} ${error.message}`);
  } else {
    throw error;
  }
}
```

A **capsa** maps one-to-one with a *matter*, which is a unique combination of sender, client, and action. You can send multiple capsas in one call:

```typescript
const matter1 = await client.createCapsaBuilder();
matter1
  .addRecipient('party_org_b')
  .withSubject('Client 1 - New Home Policy')
  .addFile(FileInput.fromPath('./policy.pdf'));

const matter2 = await client.createCapsaBuilder();
matter2
  .addRecipient('party_org_b')
  .withSubject('Client 1 - Auto Endorsement')
  .withBody('Endorsement effective 3/1. No documents required.');

await client.sendCapsas([matter1, matter2]);
```

A capsa can go to several recipients. Call `addRecipient()` again, or add several at once with `addRecipients()`; a recipient added twice counts once. Each recipient's registered delegates are added automatically, each with its own encrypted key. A delegate shared by several recipients gets one entry that acts for all of them. When you are one of several recipients you get your own plain entry and your delegates are not added; they are added only when you are the sole recipient (a send to yourself). A builder with no recipient is rejected before anything is sent.

```typescript
const builder = await client.createCapsaBuilder();
builder
  .addRecipients('party_recipient1', 'party_recipient2')
  .withSubject('Policy Documents - Q1 2025')
  .addFile(FileInput.fromPath('./documents/policy.pdf'))
  .withExpiration(new Date(Date.now() + 90 * 24 * 60 * 60 * 1000));

const result = await client.sendCapsas([builder]);
for (const error of result.errors ?? []) {
  // code is the reason the capsa was rejected, e.g. KEYCHAIN_PRINCIPAL_REQUIRED (no recipient in the keychain)
  // or DELEGATE_PRINCIPAL_MISMATCH (a delegate acts for a party that is not a recipient)
  console.error(`Capsa ${error.index} failed: ${error.error} (${error.code})`);
}
```

A delegate says whom it acts for with `onBehalfOf`, a list of recipients or `'all'`, on `getCapsa()`, `downloadFile()` and `createAuditEntry()`. Left out, the action is recorded for the delegate's only recipient; a delegate shared by several recipients that leaves it out is seen by no recipient, though the creator and the delegate still see it. The opened capsa and the audit entries carry `onBehalfOf`.

```typescript
const capsa = await delegateClient.getCapsa(capsaId, { onBehalfOf: ['party_recipient1'] });
const file = await delegateClient.downloadFile(capsaId, fileId, { onBehalfOf: 'all' });
```

The package root does not export the builder class by name. Let TypeScript infer it from `createCapsaBuilder()`, or name it as `Awaited<ReturnType<CapsaraClient['createCapsaBuilder']>>`.

### Package entry points

The package has two entry points, and nothing else inside it can be imported:

| Import | What it is |
|---|---|
| `@capsara/sdk` | The client, the error classes and the types. Use this. |
| `@capsara/sdk/builder` | The `CapsaBuilder` class, for a service that builds capsas without a `CapsaraClient` (it supplies the creator's party ID, the private key bundle and the system limits itself, and sends the result through its own transport). |

Paths under `dist/` (for example `@capsara/sdk/dist/builder/capsa-builder.js`, which version 2 allowed) are no longer importable. Use `@capsara/sdk/builder` instead.

The SDK automatically splits large batches to stay within server limits. Call `getLimits()` to read the current limits.

## Receiving Capsas

### List Capsas

```typescript
const response = await client.listCapsas({
  status: 'active',
  limit: 50
});

console.log(`Found ${response.capsas.length} capsas`);

for (const capsa of response.capsas) {
  console.log(`- ${capsa.id} (${capsa.status ?? 'unknown'})`);
  console.log(`  Created: ${capsa.createdAt}`);
  console.log(`  From: ${capsa.creator}`);
}

// Pagination
if (response.pagination.hasMore) {
  const nextPage = await client.listCapsas({
    after: response.pagination.nextCursor
  });
}
```

### Get Capsa and Download Files

A file's `filename` comes from the sender and is untrusted, so write each file under a directory you choose using `safeFilename`, which is always a single, safe path segment (see `sanitizeFilename` for the rules):

```typescript
import fs from 'node:fs';
import path from 'node:path';

const downloadDir = './downloads';

const capsa = await client.getCapsa('capsa_abc-123');

console.log('Subject:', capsa.subject);
console.log('Body:', capsa.body);
console.log('Structured data:', capsa.structured);

// Fingerprint of the key bundle both signatures were verified against
console.log('Signed with key:', capsa.creatorKeyFingerprint);

// Download each file
for (const file of capsa.files) {
  const { data, safeFilename } = await client.downloadFile(capsa.id, file.fileId);
  fs.writeFileSync(path.join(downloadDir, safeFilename), data);
}
```

`getCapsa()` verifies both signatures before it decrypts anything. `creatorKeyFingerprint` is the fingerprint of the sender's key bundle they were verified against; compare it with a fingerprint you obtained from the sender to know which key signed the capsa.

Each download is checked against the file's signed hash before it is decrypted; bytes that are not the ones the sender signed fail with `FILE_HASH_MISMATCH`. A compressed file is refused with `DOWNLOAD_FAILED` when its signed original size is above the client's `maxDecompressedSize` option, which defaults to 1 GiB:

```typescript
const client = new CapsaraClient('https://capsara-env-api-url.com', {
  maxDecompressedSize: 4 * 1024 * 1024 * 1024 // accept files of up to 4 GiB after decompression
});
```

## Delegation

Capsara supports delegation for scenarios where a system acts on behalf of a party. For example, an agency management system (AMS) might process capsas on behalf of the agencies it serves. When a capsa is sent to a delegated recipient, the delegate receives its own copy of the master key, wrapped to its key bundle. If the recipient also has a public key registered in the system, they receive their own encrypted copy as well. Otherwise, only the delegate can decrypt on their behalf.

If you're a delegate, the flow is identical to receiving. To see which party a capsa belongs to, find your own entry in the capsa's keychain: its `actingFor` field lists the party IDs you act for on that capsa. This lets you route the data to the correct recipient in your system.

```typescript
// Authenticate as the delegate (e.g., an AMS)
const client = new CapsaraClient('https://capsara-env-api-url.com');
const auth = await client.login({ partyId: 'party_...', password: '...' });
client.setPrivateKey(loadPrivateKeyFromSecureStorage());
const myPartyId = auth.party.id;

// List capsas (includes capsas for all parties you represent)
const response = await client.listCapsas();

for (const summary of response.capsas) {
  const capsa = await client.getCapsa(summary.id);

  // Check who this capsa is for
  const myEntry = capsa.keychain.keys.find((entry) => entry.party === myPartyId);
  const agencyId = myEntry?.actingFor?.[0];
  if (agencyId) {
    console.log(`Capsa ${summary.id} is for agency ${agencyId}`);
    routeToAgency(agencyId, capsa);
  }

  // Download and process files
  for (const file of capsa.files) {
    const { data, safeFilename } = await client.downloadFile(summary.id, file.fileId);
    processFile(agencyId, safeFilename, data);
  }
}
```

## Error Handling

Every SDK error is a `CapsaraError`. The subclasses `CapsaraAuthError`, `CapsaraCapsaError`, `CapsaraAuditError` and `CapsaraAccountError` tell you which area failed.

```typescript
import { CapsaraAuthError, CapsaraCapsaError, CapsaraError } from '@capsara/sdk';

try {
  const capsa = await client.getCapsa('capsa_abc-123');
} catch (error) {
  if (error instanceof CapsaraAuthError) {
    console.error(`Auth error: ${error.message} (${error.code})`);
  } else if (error instanceof CapsaraCapsaError) {
    console.error(`Capsa error: ${error.message} (${error.code})`);
  } else if (error instanceof CapsaraError) {
    console.error(`Error: ${error.message} (${error.code})`);
  } else {
    throw error;
  }
}
```

Every `CapsaraError` exposes:

- `code`: the API error code exactly as the server sent it (e.g. `ENVELOPE_NOT_FOUND`, `RATE_LIMIT_EXCEEDED`), or an SDK code for client-side failures. A response without a usable error body gets `HTTP_<status>`.
- `statusCode`: the HTTP status (0 for client-side failures).
- `details`: the server's details as sent, when provided.
- `retryAfter`: seconds to wait on 429/503, when provided.
- `requestId`: the server request ID, when provided.

Expired and deleted capsas fail with `CapsaraCapsaError` status 410 and code `ENVELOPE_EXPIRED` or `ENVELOPE_DELETED`. Signature problems fail before decryption with `SIGNATURE_KEY_MISSING`, `FINGERPRINT_MISMATCH` or `SIGNATURE_VERIFICATION_FAILED`. A capsa encrypted to a key you have not configured fails with `PRIVATE_KEY_NOT_AVAILABLE`.

Three codes are specific to version 3:

- `SDK_UPGRADE_REQUIRED`: the server no longer accepts this SDK version (HTTP 426, or this code in the error body with any status). The request is not retried and no token refresh is attempted; upgrade the SDK.
- `UNSUPPORTED_SUITE`: the capsa uses a format version or cryptographic suite this SDK does not support, such as a capsa created before CAPSARA-PQ1.
- `FILE_HASH_MISMATCH`: a downloaded file is not the one the sender signed. Nothing is decrypted.

## Encryption

Every capsa is protected by its own AES-256-GCM key (the "master key"), generated in the SDK at send time. Files, filenames, and the subject, body and structured data are each encrypted with the master key under a fresh random IV, so any change to the ciphertext is detected on decryption. Files are gzip-compressed before encryption by default. The master key is then wrapped for the sender, the recipient and each of the recipient's delegates under the CAPSARA-PQ1 suite: a hybrid key exchange that combines ML-KEM-1024 with ECDH P-384 produces a key that only the holder of the matching private key bundle can derive, and the master key is encrypted under it with AES-256-GCM, bound to the capsa ID, the party and the fingerprint of the party's key bundle. Both parts of the exchange would have to be broken to recover the master key. The sender signs the capsa twice, with ML-DSA-87 and with ECDSA P-384, over a canonical string that binds the capsa ID, the format version, the total size, the suite, the sender's party ID, the fingerprint of the sender's key bundle, a commitment to the master key, every encrypted file with its hash, IVs and other signed members, the encrypted subject, body and structured data, and every keychain entry. The server checks both signatures at upload. On receive, the SDK checks the sender's public key bundle against the sender's keychain fingerprint, rebuilds the canonical string from the capsa it received, and verifies both signatures before decrypting anything; if either one fails, the capsa is refused, so a signature cannot be moved to another capsa or key. A downloaded file is matched against its signed SHA-256 hash before it is decrypted. Key fingerprints are lowercase hex SHA-256 hashes computed over the suite name and the four public keys of a bundle. All encryption, decryption, signing, and verification happen locally in the SDK. Capsara's servers only ever store ciphertext and cannot read your files, your metadata, or your keys.

## Private Key Security

Your private key bundle is the sole point of access to every capsa encrypted for you. Capsara uses zero-knowledge encryption: your private key bundle never leaves your environment, is never transmitted to Capsara's servers, and is never stored by Capsara. There is no recovery mechanism, no master backdoor, and no support override. If your private key bundle is lost, every capsa encrypted for your party becomes permanently inaccessible. No one (not Capsara, not the sender, not an administrator) can recover your data without your private key bundle.

You are fully responsible for your private key bundle's lifecycle: generation, secure storage, and backup. The private key bundle is plaintext JSON text; the SDK does not encrypt it, so protecting it is your application's job. Store it in a cloud key vault (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault), a hardware security module, or at minimum an encrypted secrets manager. Never store it in source code, configuration files, or logs. Back it up to a secondary secure location so that a single infrastructure failure does not result in permanent data loss.

The SDK provides a `rotateKey()` method that generates a new key bundle and registers its public key bundle with Capsara. Rotation replaces the whole bundle: every key in it is new, and it returns `{ keyBundle, serverInfo }`, the new key bundle and the server's record of it. New capsas sent to you will be encrypted to your new key bundle. However, capsas are immutable once created and their keychain and encrypted contents never change: a capsa you already received is never re-wrapped to a new key. Existing capsas remain accessible only with the private key bundle that was active when they were created, so keep every earlier private key bundle for as long as you need the capsas encrypted under it. A lost private key bundle makes those capsas unreadable.

```typescript
const { keyBundle, serverInfo } = await client.rotateKey({
  // Store the new private key bundle before it is registered
  onKeyBundleGenerated: async (generated) => {
    await storePrivateKeyInSecureStorage(generated.privateKeyBundle);
  }
});
console.log(`Now using key ${serverInfo.keyFingerprint}`);
```

Pass `onKeyBundleGenerated` to `rotateKey()` to store the new key bundle before it is registered, so a lost response cannot lose the key; if the callback throws, nothing is registered. After a successful rotation the client uses the new private key bundle and keeps the previous one for decrypting older capsas. After a restart, give the client your earlier private key bundles with `addPreviousPrivateKey()` or the `previousPrivateKeys` client option. The SDK picks the private key bundle whose fingerprint matches your keychain entry; if none matches it throws `PRIVATE_KEY_NOT_AVAILABLE`.

## API Reference

| Method | Description |
|--------|-------------|
| `CapsaraClient.generateKeyBundle()` | Generate a CAPSARA-PQ1 key bundle (static, async) |
| `login(credentials)` | Authenticate with party ID and password |
| `logout()` | Clear local tokens and cached data, then revoke the session (throws `CapsaraAuthError` if the server does not confirm) |
| `isAuthenticated()` | Check whether the client has an access token |
| `setPrivateKey(privateKey)` | Set the private key bundle (its JSON text) for signing and decryption |
| `addPreviousPrivateKey(privateKey)` | Keep an earlier private key bundle for older capsas |
| `createCapsaBuilder()` | Create a capsa builder pre-loaded with server limits |
| `sendCapsas(builders)` | Encrypt and send one or more capsas; each created capsa reports its `recipientKeyFingerprints` |
| `getCapsa(capsaId)` | Fetch, verify and decrypt a capsa; the result carries `creatorKeyFingerprint` |
| `listCapsas(filters?)` | List capsas with optional filters |
| `deleteCapsa(capsaId)` | Soft-delete a capsa |
| `downloadFile(capsaId, fileId)` | Download a file, check it against its signed hash and decrypt it |
| `getAuditEntries(capsaId, filters?)` | Get audit trail entries |
| `createAuditEntry(capsaId, entry)` | Add an audit entry (`log` or `processed`) |
| `getCurrentPublicKey()` | Get your current registered public key bundle |
| `addPublicKey(publicKeyBundle, fingerprint, reason?)` | Register a public key bundle, replacing the current one |
| `rotateKey(options?)` | Generate and register a new key bundle, then switch to it; returns `{ keyBundle, serverInfo }` |
| `getKeyHistory()` | Get the fingerprints and rotation dates of previous keys |
| `getLimits()` | Get server-enforced limits |
| `clearCache()` | Clear cached master keys |
| `destroy()` | Release resources and clear keys |

## Support

Email support@tessarai.com.

## License

Capsara SDK License. See [LICENSE](./LICENSE) for details.

Copyright (c) 2024-2026 Tessarai, LLC and Laird Rixford. All rights reserved.
