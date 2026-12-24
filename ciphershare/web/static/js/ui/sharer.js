// Asks the program to open the Windows share window with a file attached.
// The user still picks the app and the chat and presses Send.
export class Sharer {
  constructor(api, toasts) {
    this.api = api;
    this.toasts = toasts;
  }

  // Middle of this window, so the share window opens over it.
  anchor() {
    return {
      x: Math.round(window.screenX + window.outerWidth / 2),
      y: Math.round(window.screenY + window.outerHeight / 2),
    };
  }

  async sharePackage(packageText, name) {
    await this.api.call('share', { kind: 'package', package: packageText, name, anchor: this.anchor() });
    this.toasts.show('Share window opened. Pick WhatsApp, then the chat, then Send.', 'ok', 7);
  }

  async sharePublicKey(fingerprint) {
    await this.api.call('share', { kind: 'public_key', fingerprint, anchor: this.anchor() });
    this.toasts.show('Share window opened with your public key attached.', 'ok', 7);
  }
}
