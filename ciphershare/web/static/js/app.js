import { ApiClient } from './api-client.js';
import { el, replace } from './dom.js';
import { ActivityPage } from './pages/activity-page.js';
import { AttackPage } from './pages/attack-page.js';
import { ComparePage } from './pages/compare-page.js';
import { DecryptPage } from './pages/decrypt-page.js';
import { EncryptPage } from './pages/encrypt-page.js';
import { IntegrityPage } from './pages/integrity-page.js';
import { KeysPage } from './pages/keys-page.js';
import { ScanPage } from './pages/scan-page.js';
import { Router } from './router.js';
import { icon } from './ui/icon.js';
import { Saver } from './ui/saver.js';
import { Sharer } from './ui/sharer.js';
import { Toasts } from './ui/toasts.js';

const NAVIGATION = [
  ['', [['encrypt', 'lock', 'Encrypt'], ['decrypt', 'unlock', 'Decrypt'], ['scan', 'search', 'Scan'], ['keys', 'key', 'Keys']]],
  ['Labs', [['compare', 'chart', 'Compare'], ['attack', 'target', 'Attack'], ['integrity', 'shield', 'Integrity']]],
  ['Session', [['activity', 'list', 'Activity']]],
];

// The whole interface: the things every page shares, the sidebar and the router.
export class App {
  constructor(host) {
    this.host = host;
    this.api = new ApiClient();
    this.toasts = new Toasts();
    this.saver = new Saver(this.toasts);
    this.sharer = new Sharer(this.api, this.toasts);
    this.state = null;
    this.keys = { own: [], contacts: [] };
  }

  async start() {
    try {
      [this.state, this.keys] = await Promise.all([this.api.call('state'), this.api.call('keys/list')]);
    } catch (error) {
      replace(this.host, el('p', { class: 'boot', text: error.message }));
      return;
    }
    const outlet = el('main', { class: 'main', id: 'main' });
    this.links = new Map();
    this.host.className = 'app';
    this.host.removeAttribute('aria-busy');
    replace(this.host, this.sidebar(), outlet);
    this.router = new Router(outlet, 'encrypt');
    for (const PageClass of [EncryptPage, DecryptPage, ScanPage, KeysPage, ComparePage, AttackPage, IntegrityPage, ActivityPage]) {
      this.router.add(new PageClass(this));
    }
    this.router.onChange = (route) => {
      for (const [name, link] of this.links) {
        if (name === route) link.setAttribute('aria-current', 'page');
        else link.removeAttribute('aria-current');
      }
    };
    this.router.show();
    this.api.watchPresence(() => this.connectionLost());
  }

  sidebar() {
    const { post_quantum: postQuantum, version } = this.state;
    const sections = NAVIGATION.map(([label, items]) => [
      label ? el('div', { class: 'nav-label', text: label }) : null,
      items.map(([route, glyph, text]) => {
        const link = el('a', { class: 'nav-item', href: `#/${route}`, title: text }, icon(glyph), el('span', { text }));
        this.links.set(route, link);
        return link;
      }),
    ]);
    const themeText = el('span', { class: 'theme-text' });
    const themeButton = el('button', { class: 'btn btn--ghost', type: 'button', onclick: () => this.toggleTheme(themeButton, themeText) });
    this.paintThemeButton(themeButton, themeText);
    return el('nav', { class: 'sidebar', 'aria-label': 'CipherShare' },
      el('div', { class: 'brand' }, el('img', { src: '/img/icon.svg', alt: '' }), el('span', { class: 'brand-name', text: 'CipherShare' })),
      sections,
      el('div', { class: 'sidebar-foot' },
        el('div', { class: 'status-chip' },
          el('span', { class: `dot${postQuantum.available ? '' : ' dot--off'}` }),
          el('div', {},
            el('strong', { text: postQuantum.available ? 'Post-quantum ready' : 'Post-quantum switched off' }),
            postQuantum.available ? `ML-KEM-768 · version ${version}` : 'Needs a newer "cryptography" package')),
        themeButton));
  }

  darkNow() {
    const chosen = document.documentElement.dataset.theme;
    if (chosen) return chosen === 'dark';
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  }

  paintThemeButton(button, text) {
    const dark = this.darkNow();
    text.textContent = dark ? 'Light theme' : 'Dark theme';
    button.replaceChildren(icon(dark ? 'sun' : 'moon'), text);
    button.setAttribute('aria-label', text.textContent);
  }

  toggleTheme(button, text) {
    const next = this.darkNow() ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('ciphershare-theme', next);
    } catch (error) { /* the choice simply lasts until the window closes */ }
    this.paintThemeButton(button, text);
  }

  // Replies that list the keys keep every page's copy up to date.
  setKeys(result) {
    if (result && result.own && result.contacts) this.keys = { own: result.own, contacts: result.contacts };
  }

  async connectionLost() {
    await new Promise((resolve) => window.setTimeout(resolve, 1200));
    try {
      await this.api.call('state');
      this.api.watchPresence(() => this.connectionLost());     // only the watching connection dropped
    } catch (error) {
      document.body.append(el('div', { class: 'stopped', role: 'alertdialog', 'aria-label': 'CipherShare has stopped' },
        el('div', { class: 'card' },
          icon('alert', 'icon--large'),
          el('h2', { text: 'CipherShare has stopped' }),
          el('p', { class: 'lead', text: 'The program behind this window is no longer running. Close this window and start CipherShare again.' }))));
    }
  }
}
