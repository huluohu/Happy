// Named business-Host variant; shared lifecycle/async/focus owner stays in one harness.
process.env.HAPPY_PROXY_HOST_VARIANT='1';
require('./check-proxy-workflow-browser.cjs');
