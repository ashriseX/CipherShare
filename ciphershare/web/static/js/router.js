// Shows one page at a time, chosen by the part of the address after "#".
export class Router {
  constructor(outlet, fallback) {
    this.outlet = outlet;
    this.fallback = fallback;
    this.pages = new Map();
    this.current = null;
    this.onChange = null;
    window.addEventListener('hashchange', () => this.show());
  }

  add(page) {
    this.pages.set(page.route, page);
  }

  go(route) {
    if (this.route() === route) this.show();
    else window.location.hash = `#/${route}`;
  }

  route() {
    const name = window.location.hash.replace(/^#\/?/, '');
    return this.pages.has(name) ? name : this.fallback;
  }

  show() {
    const route = this.route();
    const page = this.pages.get(route);
    if (this.current && this.current !== page) this.current.hidden();
    this.current = page;
    this.outlet.replaceChildren(page.element());
    document.title = `${page.title} · CipherShare`;
    if (this.onChange) this.onChange(route);
    page.shown();
    window.scrollTo(0, 0);
  }
}
