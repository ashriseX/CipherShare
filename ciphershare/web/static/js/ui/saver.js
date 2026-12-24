// Saves bytes or text to a place the user chooses.
export class Saver {
  constructor(toasts) {
    this.toasts = toasts;
  }

  async save(name, content, type = 'application/octet-stream') {
    const blob = new Blob([content], { type });
    if (typeof window.showSaveFilePicker === 'function') {
      try {
        const handle = await window.showSaveFilePicker({ suggestedName: name });
        const writable = await handle.createWritable();
        await writable.write(blob);
        await writable.close();
        this.toasts.ok(`Saved ${handle.name}`);
        return true;
      } catch (error) {
        if (error && error.name === 'AbortError') return false;   // the user closed the dialog
        // fall through to an ordinary download
      }
    }
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 30000);
    this.toasts.ok(`Saved ${name} to your Downloads folder`);
    return true;
  }

  text(name, text, type = 'text/plain;charset=utf-8') {
    return this.save(name, text, type);
  }
}
