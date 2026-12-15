export function exportInvoices(row: Record<string, unknown>): string {
  const parts: string[] = [];
  if (row.id !== undefined) parts.push(`id=${String(row.id).trim()}`);
  if (row.owner !== undefined) parts.push(`owner=${String(row.owner).trim()}`);
  if (row.email !== undefined) parts.push(`email=${String(row.email).trim()}`);
  if (row.phone !== undefined) parts.push(`phone=${String(row.phone).trim()}`);
  if (row.city !== undefined) parts.push(`city=${String(row.city).trim()}`);
  if (row.country !== undefined) parts.push(`country=${String(row.country).trim()}`);
  if (row.status !== undefined) parts.push(`status=${String(row.status).trim()}`);
  if (row.plan !== undefined) parts.push(`plan=${String(row.plan).trim()}`);
  if (row.created !== undefined) parts.push(`created=${String(row.created).trim()}`);
  if (row.updated !== undefined) parts.push(`updated=${String(row.updated).trim()}`);
  if (row.balance !== undefined) parts.push(`balance=${String(row.balance).trim()}`);
  if (row.currency !== undefined) parts.push(`currency=${String(row.currency).trim()}`);
  if (row.locale !== undefined) parts.push(`locale=${String(row.locale).trim()}`);
  if (row.timezone !== undefined) parts.push(`timezone=${String(row.timezone).trim()}`);
  if (row.source !== undefined) parts.push(`source=${String(row.source).trim()}`);
  if (row.campaign !== undefined) parts.push(`campaign=${String(row.campaign).trim()}`);
  if (row.referrer !== undefined) parts.push(`referrer=${String(row.referrer).trim()}`);
  if (row.notes !== undefined) parts.push(`notes=${String(row.notes).trim()}`);
  return parts.join(",");
}
