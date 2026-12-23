/**
 * Drop-in Shadow-DOM Pay with Crypto button & Desktop Sheet launcher (`@xlmdomains/checkout/ui`).
 * Zero wallet SDKs, zero cross-origin iframes, strictly Zero-PII.
 */
import { XlmCheckoutError } from './shared.js';
import { openXlmCheckoutSheet, startXlmCheckout } from './client.js';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolveButtonPalette(theme = 'dark', accent = '#0369a1') {
  const isLight = String(theme).toLowerCase() === 'light';
  const cleanAccent = /^#[0-9a-fA-F]{6}$/.test(String(accent || '').trim())
    ? String(accent).trim()
    : '#0369a1';
  const r = parseInt(cleanAccent.slice(1, 3), 16);
  const g = parseInt(cleanAccent.slice(3, 5), 16);
  const b = parseInt(cleanAccent.slice(5, 7), 16);
  const rel = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  const luminance = 0.2126 * rel[0] + 0.7152 * rel[1] + 0.0722 * rel[2];
  const whiteContrast = 1.05 / (luminance + 0.05);
  const darkContrast = (luminance + 0.05) / 0.054;
  const btnText = darkContrast > whiteContrast ? '#090d14' : '#ffffff';
  return {
    bg: cleanAccent,
    btnText,
    muted: isLight ? '#334155' : '#cbd5e1',
    chipBg: isLight ? '#f1f5f9' : '#182235',
    chipText: isLight ? '#0f172a' : '#f1f5f9',
    chipBorder: isLight ? '#cbd5e1' : '#2a364c',
    badgeBg: isLight ? '#ecfdf5' : '#064e3b',
    badgeText: isLight ? '#065f46' : '#a7f3d0',
  };
}

/**
 * Mount a zero-dependency Pay with Crypto button inside a Shadow DOM container.
 * @param {HTMLElement} targetEl
 * @param {{
 *   label?: string,
 *   badge?: string,
 *   theme?: 'dark' | 'light',
 *   accent?: string,
 *   mode?: 'sheet' | 'redirect',
 *   branding?: 'compact' | 'none',
 *   sessionEndpoint?: string,
 *   createSession?: () => Promise<Record<string, unknown>>,
 *   onComplete?: (res: any) => void,
 *   onError?: (err: any) => void,
 * }} opts
 */
export function mountXlmPayButton(targetEl, opts = {}) {
  if (!targetEl || typeof targetEl.attachShadow !== 'function') {
    throw new XlmCheckoutError('DOM_REQUIRED', 'mountXlmPayButton requires a valid DOM container element');
  }
  const shadow = targetEl.shadowRoot || targetEl.attachShadow({ mode: 'open' });
  const pal = resolveButtonPalette(opts.theme, opts.accent);
  const label = String(opts.label || 'Pay with Crypto').trim();
  const badge = String(opts.badge || '').trim();
  const showBranding = opts.branding !== 'none';

  shadow.innerHTML = `
    <style>
      :host { display: block; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .wrap { display: flex; flex-direction: column; gap: 8px; }
      .btn {
        width: 100%; min-height: 48px; padding: 11px 18px; border: 0; border-radius: 12px;
        background: ${pal.bg}; color: ${pal.btnText}; font-size: 1rem; font-weight: 700;
        cursor: pointer; display: flex; align-items: center; justify-content: center; gap: 10px;
      }
      .btn:disabled { opacity: 0.6; cursor: wait; }
      .btn:focus-visible { outline: 2px solid ${pal.bg}; outline-offset: 2px; }
      .badge {
        font-size: 0.8125rem; font-weight: 700; padding: 2px 8px; border-radius: 999px;
        background: ${pal.badgeBg}; color: ${pal.badgeText};
      }
      .coins { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 0.8125rem; color: ${pal.muted}; }
      .chip {
        font-size: 0.8125rem; font-weight: 600; padding: 2px 8px; border-radius: 999px;
        background: ${pal.chipBg}; color: ${pal.chipText}; border: 1px solid ${pal.chipBorder};
      }
      .caption { font-size: 0.8125rem; color: ${pal.muted}; line-height: 1.4; }
      .caption a { color: inherit; font-weight: 600; }
      .status { font-size: 0.8125rem; color: ${pal.muted}; min-height: 1em; }
    </style>
    <div class="wrap">
      <button type="button" class="btn">
        <span class="btn-label">${escapeHtml(label)}</span>
        ${badge ? `<span class="badge">${escapeHtml(badge)}</span>` : ''}
      </button>
      <div class="coins" aria-label="Supported networks and assets">
        <span class="chip">XLM</span>
        <span class="chip">USDC</span>
        <span class="chip">ETH</span>
        <span class="chip">SOL</span>
        <span class="chip">BTC</span>
        <span>+10 networks</span>
      </div>
      ${showBranding ? `<div class="caption">Non-custodial checkout · Powered by <a href="https://xlm.domains/host" target="_blank" rel="noopener noreferrer">xlm.domains</a></div>` : ''}
      <div class="status" role="status" aria-live="polite"></div>
    </div>
  `;

  const btn = shadow.querySelector('.btn');
  const labelEl = shadow.querySelector('.btn-label');
  const statusEl = shadow.querySelector('.status');

  btn.addEventListener('click', async () => {
    btn.disabled = true;
    labelEl.textContent = 'Preparing secure checkout...';
    statusEl.textContent = '';
    try {
      let checkoutOpts = null;
      if (typeof opts.createSession === 'function') {
        checkoutOpts = await opts.createSession();
      } else if (opts.sessionEndpoint) {
        const res = await (opts.fetchImpl || globalThis.fetch)(opts.sessionEndpoint, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-XLM-Pay-Client': '1' },
          body: JSON.stringify(typeof opts.getPayload === 'function' ? opts.getPayload() : {}),
        });
        const data = await res.json().catch(() => null);
        if (!res.ok || !data) {
          throw new XlmCheckoutError('SESSION_CREATE_FAILED', data?.error || `Session endpoint returned HTTP ${res.status}`);
        }
        checkoutOpts = data;
      } else {
        throw new XlmCheckoutError('SESSION_SOURCE_REQUIRED', 'Provide createSession or sessionEndpoint to mountXlmPayButton');
      }

      if (opts.mode === 'redirect') {
        startXlmCheckout(checkoutOpts);
        return;
      }

      const handle = openXlmCheckoutSheet(checkoutOpts);
      if (handle.mode === 'popup') {
        statusEl.textContent = 'Complete payment in the secure Pay with Crypto window.';
        const result = await handle.promise;
        btn.disabled = false;
        labelEl.textContent = label;
        if (typeof opts.onComplete === 'function') opts.onComplete(result);
      }
    } catch (err) {
      btn.disabled = false;
      labelEl.textContent = label;
      statusEl.textContent = err?.message || 'Unable to launch checkout.';
      if (typeof opts.onError === 'function') opts.onError(err);
    }
  });

  return { destroy: () => { shadow.innerHTML = ''; } };
}

/**
 * Register a standalone `<xlm-pay>` Custom Element using `mountXlmPayButton`.
 */
export function registerXlmPayElement(tagName = 'xlm-pay') {
  if (typeof customElements === 'undefined' || customElements.get(tagName)) return;
  class XlmPayElement extends HTMLElement {
    connectedCallback() {
      mountXlmPayButton(this, {
        label: this.getAttribute('label') || 'Pay with Crypto',
        badge: this.getAttribute('badge') || '',
        theme: this.getAttribute('theme') || 'dark',
        accent: this.getAttribute('accent') || '#0369a1',
        mode: this.getAttribute('mode') || 'sheet',
        branding: this.getAttribute('branding') || 'compact',
        sessionEndpoint: this.getAttribute('order-endpoint') || this.getAttribute('session-endpoint') || '',
      });
    }
  }
  customElements.define(tagName, XlmPayElement);
}
