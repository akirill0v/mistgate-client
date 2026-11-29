// What this checks: the app has no updater on macOS, so neither the start of the app nor the Settings button may
// reach the updater plugin there, while the Windows installer keeps both. It runs the real ui/src/updates.ts with a
// stand-in navigator and counts the plugin's calls. Run: node tools/check-updater-gating.mjs
import assert from 'node:assert/strict';

// The user agents the two webviews send: WKWebView on macOS, WebView2 on Windows.
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)';
const WIN = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0';

let ua = MAC;
Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { get userAgent() { return ua; } } });

// The plugin's only way out of the window: every check lands here. Offline, so a check that gets through fails quietly.
let calls = 0;
globalThis.window = { __TAURI_INTERNALS__: { invoke: (cmd) => { calls++; return Promise.reject(new Error('offline: ' + cmd)); } } };

const { isMacOS, updates } = await import('../src/updates.ts');

assert.equal(isMacOS(MAC), true, 'a macOS webview must be told apart');
assert.equal(isMacOS(WIN), false, 'a Windows webview must not be');

ua = MAC;
await updates.check(); // the Settings button
await updates.check(true); // the start of the app
assert.equal(calls, 0, 'the macOS .app reached the updater plugin');
assert.equal(updates.get().up, 'latest');
assert.equal(updates.get().checked, 0);

ua = WIN;
await updates.check();
assert.equal(calls, 1, 'the Windows installer stopped reaching the updater plugin');

console.log('updater gating: macOS checks nothing, Windows checks once');
