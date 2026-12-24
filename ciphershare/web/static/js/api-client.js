import { ApiError } from './api-error.js';

// Talks to the CipherShare program running on this computer. Every call carries
// the token that the program wrote into this page when it served it.
export class ApiClient {
  constructor(documentRoot = document) {
    const meta = documentRoot.querySelector('meta[name="ciphershare-token"]');
    this.token = meta ? meta.content : '';
    this.leaving = false;
    window.addEventListener('pagehide', () => { this.leaving = true; });
  }

  async call(route, payload = {}) {
    let response;
    try {
      response = await fetch(`/api/${route}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CipherShare-Token': this.token },
        body: JSON.stringify(payload),
        cache: 'no-store',
        credentials: 'omit',
        redirect: 'error',
      });
    } catch (error) {
      throw new ApiError('CipherShare is not answering. It may have been closed; start it again.', 0);
    }
    let result = null;
    try {
      result = await response.json();
    } catch (error) {
      result = null;
    }
    if (!response.ok) {
      throw new ApiError((result && result.error) || `The request failed (${response.status}).`, response.status);
    }
    return result;
  }

  // Holds one connection open for as long as this page lives. The program
  // uses it to notice that its window was closed; the page uses it to notice
  // that the program stopped.
  async watchPresence(onLost) {
    try {
      const response = await fetch('/api/presence', {
        method: 'POST', headers: { 'X-CipherShare-Token': this.token }, cache: 'no-store',
      });
      const reader = response.body.getReader();
      for (;;) {
        const { done } = await reader.read();
        if (done) break;
      }
    } catch (error) { /* handled below */ }
    if (!this.leaving) onLost();
  }
}
