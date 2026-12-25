import eslint from "@eslint/js";
import prettier from "eslint-config-prettier";
import vue from "eslint-plugin-vue";
import tseslint from "typescript-eslint";

export default tseslint.config(
  eslint.configs.recommended,
  ...tseslint.configs.recommended,
  ...vue.configs["flat/recommended"],
  // Formatting is Prettier's; ESLint keeps to what Prettier cannot judge.
  prettier,
  {
    files: ["**/*.vue"],
    languageOptions: { parserOptions: { parser: tseslint.parser } },
    rules: {
      "no-undef": "off",
      // Props are declared with TypeScript: `?:` already says a prop may be
      // left out, so no default has to be spelled for it.
      "vue/require-default-prop": "off",
      // A template tag without its script-setup import renders nothing at
      // runtime, silently. Every used App* component must be imported.
      "vue/no-undef-components": [
        "error",
        { ignorePatterns: ["RouterView", "RouterLink"] },
      ],
    },
  },
  { ignores: ["dist/**", "node_modules/**"] },
);
