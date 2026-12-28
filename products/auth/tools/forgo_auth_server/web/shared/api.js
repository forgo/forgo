/**
 * API fetch wrapper for admin endpoints.
 * Handles JSON serialization, auth (cookie-based), and 401 redirects.
 */
const HEADERS = { 'Content-Type': 'application/json' };

export async function api(method, path, body) {
  const r = await fetch(path, {
    method,
    headers: HEADERS,
    credentials: 'same-origin',
    body: body ? JSON.stringify(body) : null,
  });
  if (r.status === 401) {
    window.location.href = '/admin/';
    return { status: 401, data: {} };
  }
  const data = await r.json();
  return { status: r.status, data };
}
