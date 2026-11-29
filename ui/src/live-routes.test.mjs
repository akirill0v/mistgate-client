// Run from ui/: node --test src/live-routes.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'vite';

test('macOS omits per-app commands and payloads; Windows keeps them', async () => {
  const vite = await createServer({ configFile: false, server: { middlewareMode: true }, appType: 'custom' });
  try {
    const { liveRoutes } = await vite.ssrLoadModule('/src/live-routes.ts');
    const calls = [];
    globalThis.window = { __TAURI_INTERNALS__: { invoke(cmd, args) {
      calls.push(args?.method ?? cmd);
      return Promise.resolve(cmd === 'pick_exe' ? '' : { apps: [] });
    } } };
    globalThis.document = { documentElement: { lang: 'en' }, querySelectorAll: () => [{ querySelector: () => ({ querySelector: () => null, classList: { toggle() {} } }) }] };
    const path = 'c:/test.exe';
    for (const [ua, supported] of [['Macintosh; Intel Mac OS X 10_15_7', false], ['Windows NT 10.0', true]]) {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: ua } });
      const routes = new (liveRoutes(class {
        forceUpdate() {}
        renderVals() { return { isApps: true, regs: [], sites: [], tiles: [], vPick: { apps() {} } }; }
      }))();
      const panel = routes.renderVals();
      assert.equal(panel.isApps, supported);
      assert.equal(panel.showAppsUnsupported, !supported);
      routes.shown = [path];
      await routes.loadApps();
      routes.pickApp();
      routes.paintIcons();
      assert.deepEqual(calls.splice(0), supported ? ['apps.list', 'pick_exe', 'app_icon'] : []);
      const rules = routes.wanted({ sites: { only: [['example.com']] }, xapps: { only: [path] } });
      assert.deepEqual(rules.vpn.sites, ['example.com']);
      assert.deepEqual(rules.vpn.apps, supported ? [path] : undefined);
    }
  } finally {
    await vite.close();
  }
});
