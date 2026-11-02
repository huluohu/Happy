// Reuse the canonical CORS lifecycle harness, with real browser visibility checks.
process.env.HAPPY_CORS_EXPOSE_VARIANT='1';
require('./check-cors-browser.cjs');
