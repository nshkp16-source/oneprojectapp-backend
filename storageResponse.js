import { hasR2References, resolveR2References } from './r2Storage.js';

export function resolveStoredFileResponses(r2Storage) {
  return (_req, res, next) => {
    const sendJson = res.json.bind(res);
    res.json = (body) => {
      if (!hasR2References(body)) {
        sendJson(body);
        return res;
      }
      resolveR2References(body, r2Storage).then((resolved) => {
        res.set('Cache-Control', 'private, no-store');
        sendJson(resolved);
      }).catch((err) => {
        console.error('[storage] failed to sign R2 response references:', err);
        if (!res.headersSent) {
          res.status(500);
          sendJson({ error: 'Unable to prepare private file access.' });
        }
      });
      return res;
    };
    next();
  };
}
