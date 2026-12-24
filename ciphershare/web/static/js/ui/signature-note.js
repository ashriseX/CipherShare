import { el } from '../dom.js';
import { icon } from './icon.js';
import { notice } from './notice.js';

// How the signature of a package is shown. "signature" is what the server
// reports: null for a package that is not signed, otherwise who it names as
// the signer and whether the signature could be checked.
export class SignatureNote {
  // A short line for a list of details.
  static summary(signature) {
    if (!signature) return ['None: the package does not show who sent it'];
    const { state, signer } = signature;
    if (state === 'unknown') {
      return [el('span', { class: 'mono', text: `${signer.short} …` }), ' ',
        el('span', { class: 'badge badge--warn', text: 'Not checked: key not on this computer' })];
    }
    if (state === 'invalid') {
      return [signer.owner, ' ', el('span', { class: 'badge badge--danger', text: 'Signature does not match' })];
    }
    return [signer.owner, ' ', signer.own ? el('span', { class: 'badge', text: 'Your key' })
      : signer.verified ? el('span', { class: 'badge badge--ok' }, icon('check'), 'Verified')
        : el('span', { class: 'badge badge--warn', text: 'Key not verified' })];
  }

  // A boxed message that says, in full, what the signature does and does not show.
  static notice(signature) {
    if (!signature) {
      return notice('info', 'Not signed',
        'This package does not show who made it. Anyone who has your public key could have sent it.');
    }
    const { state, signer } = signature;
    const fingerprint = `Fingerprint of the signing key:\n${signer.fingerprint_text}`;
    if (state === 'unknown') {
      return notice('warn', 'Signed, but the signature could not be checked',
        `The signer’s public key is not on this computer. Ask the sender for their public key file, add it on the Keys page and open the package again.\n\n${fingerprint}`);
    }
    if (state === 'invalid') {
      return notice('danger', 'The signature does not match',
        `This package was changed after it was signed, or it was not made by ${signer.owner}. It will not be decrypted.`);
    }
    if (signer.own) {
      return notice('ok', 'Signed by you', `It carries a valid signature from your own key pair “${signer.owner}”.`);
    }
    if (signer.verified) {
      return notice('ok', `Sent by ${signer.owner}`,
        `It carries a valid signature from ${signer.owner}’s key, which you have verified.`);
    }
    return notice('warn', `Signed with the key saved as “${signer.owner}”`,
      `The signature is valid, but you have not compared this key’s fingerprint with ${signer.owner} yet. Until you do, somebody else could have given you this key under that name. Compare it on the Keys page.\n\n${fingerprint}`);
  }
}
