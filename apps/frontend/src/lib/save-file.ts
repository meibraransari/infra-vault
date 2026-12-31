/** Hands a file to the browser, which saves it like any other download. */
export function saveFile(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Some browsers only start to read the file after the click has been handled
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
