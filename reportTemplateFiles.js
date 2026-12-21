export const REPORT_TEMPLATE_MAX_BYTES = 10 * 1024 * 1024;

const TYPES = Object.freeze({
  '.pdf': { mime: 'application/pdf', signature: (buffer) => buffer.subarray(0, 5).toString() === '%PDF-' },
  '.doc': { mime: 'application/msword', signature: isLegacyOfficeFile },
  '.xls': { mime: 'application/vnd.ms-excel', signature: isLegacyOfficeFile },
  '.ppt': { mime: 'application/vnd.ms-powerpoint', signature: isLegacyOfficeFile },
  '.docx': { mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', signature: isZipFile },
  '.xlsx': { mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', signature: isZipFile },
  '.pptx': { mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', signature: isZipFile },
  '.odt': { mime: 'application/vnd.oasis.opendocument.text', signature: isZipFile },
  '.ods': { mime: 'application/vnd.oasis.opendocument.spreadsheet', signature: isZipFile },
});

function isLegacyOfficeFile(buffer) {
  return buffer.subarray(0, 8).equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]));
}

function isZipFile(buffer) {
  return buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b
    && [[0x03, 0x04], [0x05, 0x06], [0x07, 0x08]].some(([third, fourth]) =>
      buffer[2] === third && buffer[3] === fourth);
}

export function reportTemplateMimeType(file) {
  if (!file || !Buffer.isBuffer(file.buffer)
    || Math.max(Number(file.size) || 0, file.buffer.length) > REPORT_TEMPLATE_MAX_BYTES) return null;
  const extension = String(file.originalname || '').toLowerCase().match(/\.[^.]+$/)?.[0];
  const type = TYPES[extension];
  return type && type.signature(file.buffer) ? type.mime : null;
}
