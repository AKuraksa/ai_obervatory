# 0001 · Narrow browser sensor

Proposed for an isolated experiment. Use TypeScript, Chromium MV3 and isolated, top-frame content scripts on explicitly approved HTTPS origins. Compare WXT's isolated entry and cleanup helpers with plain WebExtensions and a small bundler. Start plain unless an inspected WXT release produces equally narrow permissions, no development transport and simpler cleanup. Review final bundles on each target.

Page-world hooks would expose a bridge to untrusted page code and invite body inspection. Network proxies lack reliable interaction semantics and expand observation. Accept incomplete SPA and upload coverage. Revisit only after negative privacy tests and a measured compatibility gap.
