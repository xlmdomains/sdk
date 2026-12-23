/**
 * Drop-in Shadow-DOM Sign in with .xlm & Passkey buttons (`@xlmdomains/auth/ui`).
 * Zero external dependencies, WCAG 2.1 AA contrast, >=48px targets, >=13px captions.
 */
import { XlmAuthError } from './shared.js';
import {
  authenticateWithPasskey,
  enrollDomainPasskey,
  isPasskeySupported,
} from './passkey.js';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolveAuthPalette(theme = 'dark', accent = '#0369a1') {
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
    surface: isLight ? '#f8fafc' : '#182235',
    text: isLight ? '#0f172a' : '#f3f4f6',
    muted: isLight ? '#334155' : '#cbd5e1',
    border: isLight ? '#cbd5e1' : '#2a364c',
  };
}

/**
 * Mount a zero-dependency Sign in with .xlm button (plus optional Passkey unlock button) inside Shadow DOM.
 * @param {HTMLElement} targetEl
 * @param {{
 *   label?: string,
 *   passkeyLabel?: string,
 *   theme?: 'dark' | 'light',
 *   accent?: string,
 *   branding?: 'compact' | 'none',
 *   startEndpoint?: string,
 *   passkey?: boolean,
 *   enablePasskey?: boolean,
 *   passkeyStartEndpoint?: string,
 *   passkeyFinishEndpoint?: string,
 *   onStart?: (data: any) => void,
 *   onAuthenticated?: (res: any) => void,
 *   onError?: (err: any) => void,
 *   fetchImpl?: typeof fetch,
 * }} opts
 */
export function mountXlmAuthButton(targetEl, opts = {}) {
  if (!targetEl || typeof targetEl.attachShadow !== 'function') {
    throw new XlmAuthError('DOM_REQUIRED', 'mountXlmAuthButton requires a valid DOM container element');
  }
  const shadow = targetEl.shadowRoot || targetEl.attachShadow({ mode: 'open' });
  const pal = resolveAuthPalette(opts.theme, opts.accent);
  const label = String(opts.label || 'Sign in with .xlm').trim();
  const passkeyLabel = String(opts.passkeyLabel || 'Unlock with Passkey').trim();
  const showBranding = opts.branding !== 'none';
  const showPasskey = Boolean(
    opts.passkey !== false
    && (opts.passkeyStartEndpoint || opts.enablePasskey)
    && isPasskeySupported()
  );

  shadow.innerHTML = `
    <style>
      :host { display: block; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .wrap { display: flex; flex-direction: column; gap: 8px; }
      .btn {
        width: 100%; min-height: 48px; padding: 11px 18px; border-radius: 12px;
        font-size: 1rem; font-weight: 700; cursor: pointer;
        display: flex; align-items: center; justify-content: center; gap: 10px;
      }
      .btn:disabled { opacity: 0.6; cursor: wait; }
      .btn:focus-visible { outline: 2px solid ${pal.bg}; outline-offset: 2px; }
      .btn-primary { border: 0; background: ${pal.bg}; color: ${pal.btnText}; }
      .btn-secondary { border: 1px solid ${pal.border}; background: ${pal.surface}; color: ${pal.text}; }
      .caption { font-size: 0.8125rem; color: ${pal.muted}; line-height: 1.4; }
      .caption a { color: inherit; font-weight: 600; }
      .status { font-size: 0.8125rem; color: ${pal.muted}; min-height: 1em; }
    </style>
    <div class="wrap">
      <button type="button" class="btn btn-primary" data-role="xlm-auth">
        <span class="btn-label">${escapeHtml(label)}</span>
      </button>
      ${showPasskey ? `<button type="button" class="btn btn-secondary" data-role="passkey-auth"><span>${escapeHtml(passkeyLabel)}</span></button>` : ''}
      ${showBranding ? `<div class="caption">$0.00 gas signature · Powered by <a href="https://xlm.domains/host" target="_blank" rel="noopener noreferrer">xlm.domains</a></div>` : ''}
      <div class="status" role="status" aria-live="polite"></div>
    </div>
  `;

  const primaryBtn = shadow.querySelector('[data-role="xlm-auth"]');
  const primaryLabelEl = primaryBtn.querySelector('.btn-label');
  const passkeyBtn = shadow.querySelector('[data-role="passkey-auth"]');
  const statusEl = shadow.querySelector('.status');
  const fetchImpl = opts.fetchImpl || globalThis.fetch;

  primaryBtn.addEventListener('click', async () => {
    primaryBtn.disabled = true;
    primaryLabelEl.textContent = 'Opening Sign in with .xlm...';
    statusEl.textContent = '';
    try {
      const endpoint = opts.startEndpoint || '/api/auth/start';
      const res = await fetchImpl(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.authorizeUrl) {
        throw new XlmAuthError('AUTH_START_FAILED', data?.error || `HTTP ${res.status}`);
      }
      if (typeof opts.onStart === 'function') {
        opts.onStart(data);
        primaryBtn.disabled = false;
        primaryLabelEl.textContent = label;
        return;
      }
      const parsedAuthUrl = new URL(String(data.authorizeUrl));
      const host = parsedAuthUrl.hostname.toLowerCase();
      const isLocal = host === 'localhost' || host === '127.0.0.1';
      if (parsedAuthUrl.protocol !== 'https:' && !(parsedAuthUrl.protocol === 'http:' && isLocal)) {
        throw new XlmAuthError('INVALID_URL', 'authorizeUrl must use https://');
      }
      window.location.assign(parsedAuthUrl.toString());
    } catch (err) {
      primaryBtn.disabled = false;
      primaryLabelEl.textContent = label;
      statusEl.textContent = err?.message || 'Unable to start sign-in.';
      if (typeof opts.onError === 'function') opts.onError(err);
    }
  });

  if (passkeyBtn) {
    passkeyBtn.addEventListener('click', async () => {
      passkeyBtn.disabled = true;
      statusEl.textContent = 'Waiting for Face ID / Touch ID Passkey...';
      try {
        const res = await authenticateWithPasskey({
          startEndpoint: opts.passkeyStartEndpoint || '/api/auth/passkey/login/start',
          finishEndpoint: opts.passkeyFinishEndpoint || '/api/auth/passkey/login/finish',
          fetchImpl,
        });
        passkeyBtn.disabled = false;
        statusEl.textContent = 'Passkey verified.';
        targetEl.dispatchEvent(new CustomEvent('xlm-auth-success', { detail: res, bubbles: true }));
        if (typeof opts.onAuthenticated === 'function') opts.onAuthenticated(res);
      } catch (err) {
        passkeyBtn.disabled = false;
        statusEl.textContent = err?.message || 'Passkey sign-in failed.';
        if (typeof opts.onError === 'function') opts.onError(err);
      }
    });
  }

  return { destroy: () => { shadow.innerHTML = ''; } };
}

/**
 * Mount a post-login Passkey enrollment prompt inside a merchant admin console.
 */
export function mountPasskeyEnrollPrompt(targetEl, opts = {}) {
  if (!targetEl || typeof targetEl.attachShadow !== 'function') {
    throw new XlmAuthError('DOM_REQUIRED', 'mountPasskeyEnrollPrompt requires a valid DOM container element');
  }
  const shadow = targetEl.shadowRoot || targetEl.attachShadow({ mode: 'open' });
  const pal = resolveAuthPalette(opts.theme, opts.accent);
  const domainLabel = String(opts.domain || 'your .xlm domain').trim();

  if (!isPasskeySupported()) {
    shadow.innerHTML = '';
    return { destroy: () => { shadow.innerHTML = ''; } };
  }

  shadow.innerHTML = `
    <style>
      :host { display: block; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .banner {
        border: 1px solid ${pal.border}; background: ${pal.surface}; color: ${pal.text};
        border-radius: 14px; padding: 16px; display: flex; flex-direction: column; gap: 10px;
      }
      .title { margin: 0; font-size: 1rem; font-weight: 700; }
      .desc { margin: 0; font-size: 0.875rem; color: ${pal.muted}; line-height: 1.45; }
      .actions { display: flex; flex-wrap: wrap; gap: 10px; }
      .btn {
        min-height: 44px; padding: 9px 16px; border-radius: 10px; font-size: 0.9375rem; font-weight: 700; cursor: pointer;
      }
      .btn-primary { border: 0; background: ${pal.bg}; color: ${pal.btnText}; }
      .btn-ghost { border: 1px solid ${pal.border}; background: transparent; color: ${pal.muted}; }
      .status { font-size: 0.8125rem; color: ${pal.muted}; }
    </style>
    <div class="banner" role="region" aria-label="Passkey quick unlock setup">
      <p class="title">Skip wallet popups next time</p>
      <p class="desc">Bind a Face ID / Touch ID Passkey for <strong>${escapeHtml(domainLabel)}</strong>. Passkeys revoke automatically if your domain is transferred or locked.</p>
      <div class="actions">
        <button type="button" class="btn btn-primary" data-role="enroll">Enable Passkey Unlock</button>
        <button type="button" class="btn btn-ghost" data-role="dismiss">Not Now</button>
      </div>
      <div class="status" role="status" aria-live="polite"></div>
    </div>
  `;

  const enrollBtn = shadow.querySelector('[data-role="enroll"]');
  const dismissBtn = shadow.querySelector('[data-role="dismiss"]');
  const statusEl = shadow.querySelector('.status');

  enrollBtn.addEventListener('click', async () => {
    enrollBtn.disabled = true;
    statusEl.textContent = 'Creating hardware Passkey...';
    try {
      const res = await enrollDomainPasskey({
        startEndpoint: opts.startEndpoint || '/api/auth/passkey/register/start',
        finishEndpoint: opts.finishEndpoint || '/api/auth/passkey/register/finish',
        label: opts.label || '',
        fetchImpl: opts.fetchImpl || globalThis.fetch,
      });
      statusEl.textContent = 'Passkey enabled for one-tap admin unlock.';
      targetEl.dispatchEvent(new CustomEvent('xlm-passkey-enrolled', { detail: res, bubbles: true }));
      if (typeof opts.onEnrolled === 'function') opts.onEnrolled(res);
    } catch (err) {
      enrollBtn.disabled = false;
      statusEl.textContent = err?.message || 'Unable to enable Passkey.';
      if (typeof opts.onError === 'function') opts.onError(err);
    }
  });

  dismissBtn.addEventListener('click', () => {
    shadow.innerHTML = '';
    if (typeof opts.onDismiss === 'function') opts.onDismiss();
  });

  return { destroy: () => { shadow.innerHTML = ''; } };
}

/**
 * Register a standalone `<xlm-auth>` Custom Element backed by `mountXlmAuthButton`.
 */
export function registerXlmAuthElement(tagName = 'xlm-auth') {
  if (typeof customElements === 'undefined' || customElements.get(tagName)) return;
  class XlmAuthElement extends HTMLElement {
    connectedCallback() {
      const passkeyAttr = this.getAttribute('passkey');
      mountXlmAuthButton(this, {
        label: this.getAttribute('label') || 'Sign in with .xlm',
        passkeyLabel: this.getAttribute('passkey-label') || 'Unlock with Passkey',
        theme: this.getAttribute('theme') || 'dark',
        accent: this.getAttribute('accent') || '#0369a1',
        branding: this.getAttribute('branding') || 'compact',
        startEndpoint: this.getAttribute('start-endpoint') || '/api/auth/start',
        enablePasskey: passkeyAttr !== 'false' && passkeyAttr !== null,
        passkeyStartEndpoint: this.getAttribute('passkey-start-endpoint') || '',
        passkeyFinishEndpoint: this.getAttribute('passkey-finish-endpoint') || '',
      });
    }
  }
  customElements.define(tagName, XlmAuthElement);
}
