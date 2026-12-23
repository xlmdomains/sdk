export interface MountXlmAuthOptions {
  label?: string;
  passkeyLabel?: string;
  theme?: 'dark' | 'light';
  accent?: string;
  branding?: 'compact' | 'none';
  startEndpoint?: string;
  passkey?: boolean;
  enablePasskey?: boolean;
  passkeyStartEndpoint?: string;
  passkeyFinishEndpoint?: string;
  onStart?: (data: any) => void;
  onAuthenticated?: (res: any) => void;
  onError?: (err: any) => void;
  fetchImpl?: typeof fetch;
}

export interface MountPasskeyEnrollOptions {
  domain?: string;
  label?: string;
  theme?: 'dark' | 'light';
  accent?: string;
  startEndpoint?: string;
  finishEndpoint?: string;
  onEnrolled?: (res: any) => void;
  onDismiss?: () => void;
  onError?: (err: any) => void;
  fetchImpl?: typeof fetch;
}

export declare function mountXlmAuthButton(targetEl: HTMLElement, opts?: MountXlmAuthOptions): { destroy: () => void };
export declare function mountPasskeyEnrollPrompt(targetEl: HTMLElement, opts?: MountPasskeyEnrollOptions): { destroy: () => void };
export declare function registerXlmAuthElement(tagName?: string): void;
