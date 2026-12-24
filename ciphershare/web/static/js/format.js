// Numbers, sizes and dates as people read them.
export class Format {
  static bytes(count) {
    if (count < 1024) return `${count} ${count === 1 ? 'byte' : 'bytes'}`;
    if (count < 1024 * 1024) return `${(count / 1024).toFixed(count < 10240 ? 1 : 0)} KB`;
    return `${(count / (1024 * 1024)).toFixed(count < 10485760 ? 2 : 1)} MB`;
  }

  static ms(value) {
    if (value === null || value === undefined || Number.isNaN(value)) return '–';
    if (value === 0) return '0 ms';
    if (value < 0.01) return `${(value * 1000).toFixed(1)} µs`;
    if (value < 1) return `${value.toFixed(3)} ms`;
    if (value < 100) return `${value.toFixed(2)} ms`;
    if (value < 10000) return `${Math.round(value)} ms`;
    return `${(value / 1000).toFixed(1)} s`;
  }

  static number(value, digits = 0) {
    return Number(value).toLocaleString('en-GB', { minimumFractionDigits: digits, maximumFractionDigits: digits });
  }

  static date(iso) {
    const date = new Date(iso);
    if (!iso || Number.isNaN(date.getTime())) return iso || '';
    return date.toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  static time(iso) {
    const date = new Date(iso);
    if (!iso || Number.isNaN(date.getTime())) return iso || '';
    return date.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  static initial(name) {
    return (String(name || '?').trim()[0] || '?').toUpperCase();
  }
}
