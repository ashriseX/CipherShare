// Reading files the user picked, and converting to and from base64.
export class Files {
  static async read(file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    return { name: file.name, size: bytes.length, bytes, isText: Files.isText(bytes) };
  }

  static isText(bytes) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      return true;
    } catch (error) {
      return false;
    }
  }

  static text(bytes) {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  }

  static toBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let offset = 0; offset < bytes.length; offset += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(offset, offset + chunk));
    }
    return btoa(binary);
  }

  static fromBase64(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }
}
