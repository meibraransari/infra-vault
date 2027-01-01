/**
 * Checks that every container image is pinned by digest, so a build or a start always uses the
 * image that was tested.
 *
 *   node scripts/check-images.mjs                     base images and services of this repository
 *   node scripts/check-images.mjs --release <file>    also API_IMAGE, WEB_IMAGE and TRAEFIK_IMAGE from an env file
 *
 * Prints the inventory as JSON. Keep the --release output of every deployment: to roll back,
 * deploy with these three values of the previous one.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCKERFILES = ['apps/api/Dockerfile', 'apps/frontend/Dockerfile', 'deploy/traefik/Dockerfile'];
const COMPOSE_FILES = ['docker-compose.yml', 'docker-compose.dev.yml'];
const PINNED = /^[^\s@]+:[^\s@:]+@sha256:[0-9a-f]{64}$/;

export function imagesInDockerfile(text) {
  const stages = new Set();
  const images = [];
  for (const line of text.split(/\r?\n/)) {
    const from = line.match(/^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i);
    if (from) {
      if (!stages.has(from[1].toLowerCase()) && from[1] !== 'scratch') images.push(from[1]);
      if (from[2]) stages.add(from[2].toLowerCase());
    }
    const copy = line.match(/^\s*COPY\s+.*--from=(\S+)/i);
    if (copy && !stages.has(copy[1].toLowerCase()) && !/^\d+$/.test(copy[1])) images.push(copy[1]);
  }
  return images;
}

/** Images of a compose file. The images built from this repository are variables. */
export function imagesInCompose(text) {
  return [...text.matchAll(/^\s*image:\s*['"]?([^\s'"]+)/gm)]
    .map(match => match[1])
    .filter(image => !/^\$\{(API|WEB|TRAEFIK)_IMAGE:-/.test(image));
}

export function imagesInRelease(text) {
  return ['API_IMAGE', 'WEB_IMAGE', 'TRAEFIK_IMAGE'].map(name => {
    const value = text.match(new RegExp(`^${name}=(.*)$`, 'm'))?.[1].trim().replace(/^(['"])(.*)\1$/, '$2');
    return { name, image: value || '(not set)' };
  });
}

export const isPinned = image => PINNED.test(image);

function main(args) {
  const read = file => readFileSync(path.resolve(ROOT, file), 'utf8');
  const inventory = [
    ...DOCKERFILES.flatMap(file => imagesInDockerfile(read(file)).map(image => ({ usedIn: file, image }))),
    ...COMPOSE_FILES.flatMap(file => imagesInCompose(read(file)).map(image => ({ usedIn: file, image }))),
  ];
  if (args[0] === '--release') {
    if (!args[1]) throw new Error('Usage: check-images.mjs --release <env file>');
    inventory.push(
      ...imagesInRelease(readFileSync(path.resolve(args[1]), 'utf8')).map(({ name, image }) => ({ usedIn: name, image })),
    );
  }
  console.log(JSON.stringify(inventory, null, 2));
  const unpinned = inventory.filter(({ image }) => !isPinned(image));
  for (const { usedIn, image } of unpinned) console.error(`Not pinned as name:tag@sha256:digest: ${image} (${usedIn})`);
  process.exitCode = unpinned.length > 0 ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) main(process.argv.slice(2));
