export function mountXlmPayButton(
  targetEl: HTMLElement,
  opts?: {
    label?: string;
    badge?: string;
    theme?: 'dark' | 'light';
    accent?: string;
    mode?: 'sheet' | 'redirect';
    branding?: 'compact' | 'none';
    sessionEndpoint?: string;
    getPayload?: () => Record<string, unknown>;
    createSession?: () => Promise<Record<string, unknown>>;
    onComplete?: (res: any) => void;
    onError?: (err: any) => void;
    fetchImpl?: typeof fetch;
  }
): { destroy: () => void };

export function registerXlmPayElement(tagName?: string): void;
