/** Imported before anything else, so an unsafe configuration stops the process with a clear message. */
import { assertRuntimeConfig, config } from './env';

try {
  for (const problem of assertRuntimeConfig()) console.warn(`[Config] ${problem}`);
} catch (err) {
  console.error(`[Config] ${err instanceof Error ? err.message : 'Invalid configuration'}`);
  process.exit(1);
}

if (config.IS_PRODUCTION && !config.REQUIRE_HTTPS) {
  console.warn('[Config] REQUIRE_HTTPS=false: passwords and secrets can be sent unencrypted. Use this only for testing.');
}
