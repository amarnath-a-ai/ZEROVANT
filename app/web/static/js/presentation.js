export const severities = ['Critical', 'High', 'Medium', 'Low', 'Info'];

export function node(tag, content = '', className = '') {
  const element = document.createElement(tag);
  element.textContent = content;
  if (className) element.className = className;
  return element;
}

export function badge(severity) {
  const label = severities.find((item) => item.toUpperCase() === severity?.toUpperCase());
  return node('span', label ?? 'Unknown', 'badge ' + (label ? 'badge-' + label.toLowerCase() : ''));
}

export function metric(label, value, description = '', severity = '') {
  const tile = node('article', '', 'solid metric-tile');
  tile.append(
    node('h3', label),
    node('p', value, 'metric-value ' + (severity ? 'text-' + severity.toLowerCase() : '')),
    node('p', description, 'field-help'),
  );
  return tile;
}

export function displayScore(value) {
  return Number.isFinite(value) ? new Intl.NumberFormat('en', { maximumFractionDigits: 2 }).format(value) : '—';
}

export async function copyText(text, successMessage) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    window.showToast('Clipboard unavailable. Select the text to copy it manually.', 'error');
    return false;
  }
  window.showToast(successMessage, 'success');
  return true;
}

export function setStatus(element, message = '') {
  element.textContent = message;
  element.classList.toggle('hidden', !message);
}

// Both hash parameter spellings were supported by earlier dashboards.
export function scanId(params) {
  return params?.get('scan_id') || params?.get('scanId');
}

export async function getStoredScan(api, params, preferredCount = '') {
  let id = scanId(params);
  if (!id) {
    const stats = await api.getStats();
    if (!stats.ok) return stats;
    const recent = stats.data.recent_scans || [];
    id = (recent.find((scan) => preferredCount && scan[preferredCount] > 0) || recent[0])?.id;
  }
  return id ? api.getScan(id) : { ok: false, message: 'Run a scan to see results here.' };
}
