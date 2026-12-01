import { Buffer } from 'node:buffer';

export function createCappedMemoryStorage(maxBytes) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new TypeError('maxBytes must be a positive safe integer.');
  }

  const totalsByRequest = new WeakMap();
  return {
    _handleFile(req, file, callback) {
      const chunks = [];
      let fileSize = 0;
      let completed = false;

      file.stream.on('data', chunk => {
        if (completed) return;
        const requestSize = (totalsByRequest.get(req) || 0) + chunk.length;
        if (requestSize > maxBytes) {
          completed = true;
          const error = new Error(`Combined uploaded files exceed the ${Math.ceil(maxBytes / (1024 * 1024))} MB request limit.`);
          error.code = 'LIMIT_TOTAL_SIZE';
          chunks.length = 0;
          fileSize = 0;
          file.stream.unpipe();
          file.stream.resume();
          callback(error);
          return;
        }
        totalsByRequest.set(req, requestSize);
        fileSize += chunk.length;
        chunks.push(chunk);
      });

      file.stream.once('error', error => {
        if (completed) return;
        completed = true;
        chunks.length = 0;
        callback(error);
      });
      file.stream.once('end', () => {
        if (completed) return;
        completed = true;
        callback(null, { buffer: Buffer.concat(chunks), size: fileSize });
      });
    },

    _removeFile(_req, file, callback) {
      delete file.buffer;
      callback(null);
    },
  };
}
