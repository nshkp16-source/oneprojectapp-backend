import { randomUUID } from 'node:crypto';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';

const REFERENCE_PREFIX = 'r2://';
const ID_PREFIX = 'r2:';

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable ${name}.`);
  return value;
}

function safePathPart(value) {
  return String(value || 'file')
    .normalize('NFKD')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(-120) || 'file';
}

export function makeR2Reference(key) {
  if (typeof key !== 'string' || !key || key.startsWith('/')
    || key.split('/').some((part) => part === '.' || part === '..')) {
    throw new TypeError('An R2 object key must be a non-empty relative path.');
  }
  return `${REFERENCE_PREFIX}${key}`;
}

export function parseR2Reference(value) {
  if (typeof value !== 'string' || !value.startsWith(REFERENCE_PREFIX)) return null;
  const key = value.slice(REFERENCE_PREFIX.length);
  try {
    makeR2Reference(key);
    return key;
  } catch {
    return null;
  }
}

export function makeR2AssetId(key) {
  makeR2Reference(key);
  return `${ID_PREFIX}${key}`;
}

export function parseR2AssetId(value) {
  if (typeof value !== 'string' || !value.startsWith(ID_PREFIX)) return null;
  const key = value.slice(ID_PREFIX.length);
  try {
    makeR2Reference(key);
    return key;
  } catch {
    return null;
  }
}

export function parseR2SignedUrl(value, { accountId, bucket } = {}) {
  if (typeof value !== 'string' || !accountId || !bucket) return null;

  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || !url.searchParams.has('X-Amz-Signature')
    || !url.searchParams.has('X-Amz-Credential')) return null;

  const accountHost = `${accountId}.r2.cloudflarestorage.com`;
  const bucketHost = `${bucket}.${accountHost}`;
  let encodedKey;
  if (url.hostname === bucketHost) {
    encodedKey = url.pathname.slice(1);
  } else if (url.hostname === accountHost) {
    const prefix = `/${bucket}/`;
    if (!url.pathname.startsWith(prefix)) return null;
    encodedKey = url.pathname.slice(prefix.length);
  } else {
    return null;
  }

  let key;
  try {
    key = decodeURIComponent(encodedKey);
  } catch {
    return null;
  }
  if (!key) return null;
  try {
    return makeR2Reference(key);
  } catch {
    return null;
  }
}

export function normalizeR2SignedUrls(value, config) {
  if (typeof value === 'string') return parseR2SignedUrl(value, config) || value;
  if (!value || typeof value !== 'object' || value instanceof Date || Buffer.isBuffer(value)) return value;
  if (Array.isArray(value)) return value.map((item) => normalizeR2SignedUrls(item, config));
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [
    key,
    normalizeR2SignedUrls(item, config),
  ]));
}

export function hasR2References(value) {
  if (typeof value === 'string') return parseR2Reference(value) !== null;
  if (!value || typeof value !== 'object' || value instanceof Date || Buffer.isBuffer(value)) return false;
  return Array.isArray(value)
    ? value.some(hasR2References)
    : Object.values(value).some(hasR2References);
}

export async function resolveR2References(value, r2Storage) {
  const signedByReference = new Map();
  const resolve = async (item) => {
    if (typeof item === 'string') {
      const key = parseR2Reference(item);
      if (!key) return item;
      if (!signedByReference.has(item)) {
        signedByReference.set(item, r2Storage.signDownload(key));
      }
      return signedByReference.get(item);
    }
    if (!item || typeof item !== 'object' || item instanceof Date || Buffer.isBuffer(item)) return item;
    if (Array.isArray(item)) return Promise.all(item.map(resolve));
    const entries = await Promise.all(Object.entries(item).map(async ([key, child]) => [key, await resolve(child)]));
    return Object.fromEntries(entries);
  };
  return resolve(value);
}

export function createR2Storage({ client, bucket, accountId, accessKeyId, secretAccessKey } = {}) {
  let cachedClient = client || null;
  const getBucket = () => bucket || requiredEnv('R2_BUCKET');
  const getClient = () => {
    if (cachedClient) return cachedClient;
    const account = accountId || requiredEnv('R2_ACCOUNT_ID');
    cachedClient = new S3Client({
      region: 'auto',
      endpoint: `https://${account}.r2.cloudflarestorage.com`,
      credentials: {
        accessKeyId: accessKeyId || requiredEnv('R2_ACCESS_KEY_ID'),
        secretAccessKey: secretAccessKey || requiredEnv('R2_SECRET_ACCESS_KEY'),
      },
    });
    return cachedClient;
  };

  return {
    async put(buffer, { prefix, filename, contentType = 'application/octet-stream' } = {}) {
      if (!Buffer.isBuffer(buffer)) throw new TypeError('R2 upload body must be a Buffer.');
      if (!buffer.length) throw new TypeError('R2 upload body cannot be empty.');
      const key = `${safePathPart(prefix || 'uploads')}/${randomUUID()}-${safePathPart(filename)}`;
      await getClient().send(new PutObjectCommand({
        Bucket: getBucket(),
        Key: key,
        Body: buffer,
        ContentLength: buffer.length,
        ContentType: contentType,
      }));
      return {
        id: makeR2AssetId(key),
        key,
        url: makeR2Reference(key),
        resource_type: 'raw',
        bytes: buffer.length,
        mime_type: contentType,
      };
    },

    async head(key) {
      return getClient().send(new HeadObjectCommand({ Bucket: getBucket(), Key: key }));
    },

    async getBuffer(key) {
      const result = await getClient().send(new GetObjectCommand({ Bucket: getBucket(), Key: key }));
      if (!result.Body) throw new Error(`R2 object ${key} returned an empty body.`);
      return Buffer.from(await result.Body.transformToByteArray());
    },

    async delete(key) {
      await getClient().send(new DeleteObjectCommand({ Bucket: getBucket(), Key: key }));
    },

    async signDownload(key, { expiresIn = 900, responseContentDisposition } = {}) {
      if (!Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > 604800) {
        throw new RangeError('R2 download link expiry must be between 1 second and 7 days.');
      }
      const command = new GetObjectCommand({
        Bucket: getBucket(),
        Key: key,
        ...(responseContentDisposition ? { ResponseContentDisposition: responseContentDisposition } : {}),
      });
      return getSignedUrl(getClient(), command, { expiresIn });
    },

    async signUpload({ prefix, filename, contentType = 'application/octet-stream', expiresIn = 600 } = {}) {
      if (!Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > 3600) {
        throw new RangeError('R2 upload link expiry must be between 1 second and 1 hour.');
      }
      const key = `${safePathPart(prefix || 'uploads')}/${randomUUID()}-${safePathPart(filename)}`;
      const command = new PutObjectCommand({
        Bucket: getBucket(),
        Key: key,
        ContentType: contentType,
      });
      return {
        key,
        reference: makeR2Reference(key),
        uploadUrl: await getSignedUrl(getClient(), command, { expiresIn }),
      };
    },
  };
}

export async function destroyStoredAsset({ id, resourceType = 'raw', r2Storage, cloudinary }) {
  const r2Key = parseR2AssetId(id) || parseR2Reference(id);
  if (r2Key) {
    if (!r2Storage) throw new Error('R2 storage is required to delete an R2 asset.');
    await r2Storage.delete(r2Key);
    return { result: 'ok' };
  }
  if (!cloudinary?.uploader) throw new Error('Cloudinary storage is required to delete this asset.');
  return cloudinary.uploader.destroy(id, { resource_type: resourceType });
}
