/**
 * Shared BYOK HTTPS JSON request helper for @xlmdomains/card-adapter issuer plugins.
 * Enforces HTTPS endpoints and scrubs upstream errors via scrubCardData.
 */
import { scrubCardData } from '../scrubber.js';

export async function byokPluginFetchJson(
  url,
  {
    method = 'POST',
    headers = {},
    body = undefined,
    fetchImpl = globalThis.fetch,
    pluginName = 'byok-plugin',
    timeoutMs = 10000,
  } = {}
) {
  const parsed = new URL(String(url));
  if (parsed.protocol !== 'https:') {
    throw new Error(`${pluginName}: HTTPS API endpoint required`);
  }
  const res = await fetchImpl(parsed.toString(), {
    method,
    headers,
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let json = null;
  if (text && text.trim().startsWith('{')) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  if (!res.ok) {
    const scrubbedErr = scrubCardData(json || text.slice(0, 240));
    throw new Error(
      `${pluginName} API error (${res.status}): ${typeof scrubbedErr === 'string' ? scrubbedErr : JSON.stringify(scrubbedErr)}`
    );
  }
  return json || {};
}
