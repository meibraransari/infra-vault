export const normalizeFolderPath = (folderPath: string): string =>
  folderPath.replace(/^\/+|\/+$/g, '').replace(/\/+/g, '/');

/**
 * Everything below a folder, but not the folder itself. Folder names may contain "_", which stands
 * for any character in SQL patterns: unescaped, "web_app" would include the subfolders of "web-app".
 */
export const belowFolder = (folderPath: string) => ({
  startsWith: `${folderPath.replace(/[\\%_]/g, '\\$&')}/`,
});

/** Database filter for a folder and everything below it. */
export const inFolderTree = (folderPath: string) => ({
  OR: [{ folderPath }, { folderPath: belowFolder(folderPath) }],
});

/** All folders above this one: "a/b/c" gives "a" and "a/b". */
export const parentFolders = (folderPath: string): string[] => {
  const names = folderPath.split('/').filter(Boolean);
  return names.slice(1).map((_name, index) => names.slice(0, index + 1).join('/'));
};
