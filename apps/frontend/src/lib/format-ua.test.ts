// Run with: node --test src/lib/format-ua.test.ts
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { summarizeUserAgent } from './format-ua.ts';

const WEBKIT = 'AppleWebKit/605.1.15 (KHTML, like Gecko)';
const BLINK = 'AppleWebKit/537.36 (KHTML, like Gecko)';
const IPHONE = `Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) ${WEBKIT}`;
const IPAD = `Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) ${WEBKIT}`;
const IPOD = `Mozilla/5.0 (iPod touch; CPU iPhone OS 15_8 like Mac OS X) ${WEBKIT}`;
const MAC_WEBKIT = `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ${WEBKIT}`;
const MAC_BLINK = `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ${BLINK}`;
const WINDOWS = `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${BLINK}`;
const LINUX = `Mozilla/5.0 (X11; Linux x86_64) ${BLINK}`;
const ANDROID = `Mozilla/5.0 (Linux; Android 14; Pixel 8) ${BLINK}`;

const CASES: Array<{ name: string; ua: string | null | undefined; expected: string }> = [
  { name: 'iPhone Safari', ua: `${IPHONE} Version/17.5 Mobile/15E148 Safari/604.1`, expected: 'Safari · iOS' },
  { name: 'iPad Safari', ua: `${IPAD} Version/17.5 Mobile/15E148 Safari/604.1`, expected: 'Safari · iOS' },
  { name: 'iPod Safari', ua: `${IPOD} Version/15.6 Mobile/15E148 Safari/604.1`, expected: 'Safari · iOS' },
  { name: 'iPhone Chrome (CriOS)', ua: `${IPHONE} CriOS/126.0.6478.54 Mobile/15E148 Safari/604.1`, expected: 'Chrome · iOS' },
  { name: 'iPhone Firefox (FxiOS)', ua: `${IPHONE} FxiOS/127.0 Mobile/15E148 Safari/605.1.15`, expected: 'Firefox · iOS' },
  { name: 'iPhone Edge (EdgiOS)', ua: `${IPHONE} Version/17.0 EdgiOS/126.0.2592.56 Mobile/15E148 Safari/605.1.15`, expected: 'Edge · iOS' },

  { name: 'macOS Safari', ua: `${MAC_WEBKIT} Version/17.5 Safari/605.1.15`, expected: 'Safari · macOS' },
  { name: 'macOS Chrome', ua: `${MAC_BLINK} Chrome/126.0.0.0 Safari/537.36`, expected: 'Chrome · macOS' },
  { name: 'macOS Edge', ua: `${MAC_BLINK} Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.68`, expected: 'Edge · macOS' },
  { name: 'macOS Firefox', ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:127.0) Gecko/20100101 Firefox/127.0', expected: 'Firefox · macOS' },

  { name: 'Windows Chrome', ua: `${WINDOWS} Chrome/126.0.0.0 Safari/537.36`, expected: 'Chrome · Windows' },
  { name: 'Windows Edge', ua: `${WINDOWS} Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.68`, expected: 'Edge · Windows' },
  { name: 'Windows Firefox', ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0', expected: 'Firefox · Windows' },

  { name: 'Linux Chrome', ua: `${LINUX} Chrome/126.0.0.0 Safari/537.36`, expected: 'Chrome · Linux' },
  { name: 'Linux Edge', ua: `${LINUX} Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.68`, expected: 'Edge · Linux' },
  { name: 'Linux Firefox', ua: 'Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0', expected: 'Firefox · Linux' },

  { name: 'Android Chrome', ua: `${ANDROID} Chrome/126.0.6478.71 Mobile Safari/537.36`, expected: 'Chrome · Android' },
  { name: 'Android Edge (EdgA)', ua: `${ANDROID} Chrome/126.0.6478.71 Mobile Safari/537.36 EdgA/126.0.2592.56`, expected: 'Edge · Android' },

  { name: 'curl', ua: 'curl/8.7.1', expected: 'curl CLI' },
  { name: 'Node.js fetch', ua: 'node', expected: 'Node.js / API Client' },
  { name: 'undici', ua: 'undici', expected: 'Node.js / API Client' },
  { name: 'unrecognised client', ua: 'SomeTool/1.0', expected: 'Browser · Device' },
  { name: 'the API placeholder for a missing header', ua: 'Unknown Client', expected: 'Unknown Client' },
  { name: 'empty string', ua: '', expected: 'Unknown Client' },
  { name: 'undefined', ua: undefined, expected: 'Unknown Client' },
  { name: 'null', ua: null, expected: 'Unknown Client' },
];

for (const { name, ua, expected } of CASES) {
  test(`${name} is shown as "${expected}"`, () => {
    assert.equal(summarizeUserAgent(ua), expected);
  });
}
