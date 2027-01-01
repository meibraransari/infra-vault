import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
  {
    // The standalone server entry point and its helpers are CommonJS, so they have to use require().
    files: ["*.cjs"],
    rules: { "@typescript-eslint/no-require-imports": "off" },
  },
  {
    // A label that is only drawn next to its field says nothing to a screen reader, and a click on it does nothing.
    files: ["**/*.tsx"],
    rules: { "jsx-a11y/label-has-associated-control": ["error", { assert: "either", depth: 5 }] },
  },
]);

export default eslintConfig;
