export const SUPPORTING_ATTACHMENT_TYPES = Object.freeze([
  'general',
  'site_photos',
  'daily_progress',
  'materials_delivery',
  'equipment',
  'manpower',
  'quality_test',
  'inspection_hold_point',
  'issue_delay',
  'other',
]);

export function parseSupportingAttachmentType(metadata) {
  if (metadata == null) return { attachmentType: 'general', customAttachmentType: null };
  if (typeof metadata !== 'object' || Array.isArray(metadata))
    return { error: 'Choose a valid supporting attachment title.' };

  const rawType = metadata.attachmentType;
  const attachmentType = rawType == null || (typeof rawType === 'string' && !rawType.trim())
    ? 'general' : rawType;
  if (typeof attachmentType !== 'string' || !SUPPORTING_ATTACHMENT_TYPES.includes(attachmentType))
    return { error: 'Choose a valid supporting attachment title.' };

  const customAttachmentType = String(metadata.customAttachmentType || '').trim();
  if (attachmentType === 'other') {
    if (!customAttachmentType) return { error: 'Enter a custom title for Other.' };
    if (customAttachmentType.length > 120)
      return { error: 'A custom supporting attachment title cannot exceed 120 characters.' };
    return { attachmentType, customAttachmentType };
  }

  if (customAttachmentType)
    return { error: 'A custom title can only be used with Other.' };
  return { attachmentType, customAttachmentType: null };
}
