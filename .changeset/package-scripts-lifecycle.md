---
"@senad-d/guardme": patch
---

A script of `package.json` started without `run` is inspected like `npm run`: `yarn build`, `pnpm lint`, `bun dev`. The commands that install (`npm install`, `npm ci`, `yarn`, `pnpm install`, `bun install`) inspect `preinstall`, `install`, `postinstall` and `prepare`, and `npm pack`, `npm publish` and `npm version` inspect their scripts. Before, a `postinstall` script ran unseen. With `--ignore-scripts` nothing is inspected.
