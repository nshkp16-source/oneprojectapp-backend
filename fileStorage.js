import { contentTypeFor } from './docRules.js';

const MIME_BY_EXTENSION = new Map([
  ['.aac', 'audio/aac'],
  ['.avif', 'image/avif'],
  ['.bmp', 'image/bmp'],
  ['.3gp', 'video/3gpp'],
  ['.aiff', 'audio/aiff'],
  ['.avi', 'video/x-msvideo'],
  ['.flac', 'audio/flac'],
  ['.flv', 'video/x-flv'],
  ['.gif', 'image/gif'],
  ['.heic', 'image/heic'],
  ['.heif', 'image/heif'],
  ['.jpeg', 'image/jpeg'],
  ['.jpg', 'image/jpeg'],
  ['.m4a', 'audio/mp4'],
  ['.m4v', 'video/x-m4v'],
  ['.mkv', 'video/x-matroska'],
  ['.mov', 'video/quicktime'],
  ['.mp3', 'audio/mpeg'],
  ['.mp4', 'video/mp4'],
  ['.mpeg', 'video/mpeg'],
  ['.mpg', 'video/mpeg'],
  ['.ogg', 'audio/ogg'],
  ['.opus', 'audio/opus'],
  ['.png', 'image/png'],
  ['.ppt', 'application/vnd.ms-powerpoint'],
  ['.pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation'],
  ['.txt', 'text/plain'],
  ['.tif', 'image/tiff'],
  ['.tiff', 'image/tiff'],
  ['.wav', 'audio/wav'],
  ['.webm', 'video/webm'],
  ['.webp', 'image/webp'],
  ['.wma', 'audio/x-ms-wma'],
  ['.wmv', 'video/x-ms-wmv'],
]);

export function inferUploadMimeType(file = {}) {
  const supplied = String(file.mimetype || '').trim().toLowerCase();
  if (supplied && supplied !== 'application/octet-stream') return supplied;
  const name = String(file.originalname || file.filename || '');
  const extension = name.match(/\.[^.]+$/)?.[0]?.toLowerCase();
  const knownMediaOrOfficeType = MIME_BY_EXTENSION.get(extension);
  if (knownMediaOrOfficeType) return knownMediaOrOfficeType;
  const knownDocumentType = contentTypeFor(name);
  return knownDocumentType !== 'application/octet-stream' ? knownDocumentType : supplied || knownDocumentType;
}

export async function uploadStoredFile(file, folder, { r2Storage, uploadToCloudinary }) {
  if (!file || !Buffer.isBuffer(file.buffer)) {
    throw new TypeError('An uploaded file buffer is required.');
  }
  const mimeType = inferUploadMimeType(file);
  const mediaType = mimeType.split('/')[0];

  if (['image', 'video', 'audio'].includes(mediaType)) {
    const resourceType = mediaType === 'image' ? 'image' : 'video';
    return uploadToCloudinary(file.buffer, folder, resourceType);
  }

  const stored = await r2Storage.put(file.buffer, {
    prefix: folder,
    filename: file.originalname || file.filename,
    contentType: mimeType,
  });
  return {
    public_id: stored.id,
    secure_url: stored.url,
    url: stored.url,
    resource_type: 'raw',
    bytes: stored.bytes,
    format: String(file.originalname || '').split('.').pop()?.toLowerCase() || undefined,
  };
}
