import { Files } from '../files.js';
import { ConfirmDialog } from './confirm-dialog.js';

// Adds a key file the user picked: a public key becomes a contact, a private
// key file one of the user's own key pairs once its passphrase has opened it.
export class KeyImporter {
  constructor(app) {
    this.app = app;
  }

  async importFile(loaded) {
    let text;
    try {
      text = Files.text(loaded.bytes);
    } catch (error) {
      throw new Error(`"${loaded.name}" is not a CipherShare key file.`);
    }
    let result = await this.app.api.call('keys/import', { text });
    if (result.needs_passphrase) {
      const passphrase = await ConfirmDialog.ask({
        title: 'Add this key pair',
        text: `"${loaded.name}" is the private key file of ${result.owner} (${result.short}…). `
          + 'Enter its passphrase to add it to this computer.',
        confirm: 'Add key pair',
        input: { label: 'Passphrase', type: 'password', autocomplete: 'off' },
      });
      if (passphrase === null) return null;
      result = await this.app.api.call('keys/import', { text, passphrase });
    }
    this.app.setKeys(result);
    this.app.toasts.ok(result.kind === 'contact'
      ? `Added ${result.key.owner} to the people you can send to.`
      : `Added the key pair of ${result.key.owner}.`);
    return result;
  }
}
