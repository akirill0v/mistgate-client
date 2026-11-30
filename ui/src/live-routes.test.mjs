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

test('cop and ru/Routes.logic.js Microsoft (ms) map cleanly via liveRoutes without reverting', async () => {
  const vite = await createServer({ configFile: false, server: { middlewareMode: true }, appType: 'custom' });
  try {
    const [{ liveRoutes }, { default: RuRoutesLogic }] = await Promise.all([
      vite.ssrLoadModule('/src/live-routes.ts'),
      vite.ssrLoadModule('/src/screens/ru/Routes.logic.js'),
    ]);
    const sent = [];
    const payload = {
      mode: 'smart', region: 'ru', effective: 'ru', available: true, entries: 1, updated_unix: 0,
      rules: { direct: { collections: ['geosite:github-copilot', 'geosite:microsoft'], sites: [] }, vpn: { collections: [], sites: [] } },
    };
    globalThis.localStorage = { getItem: () => null, setItem() {} };
    globalThis.window = {
      setTimeout, clearTimeout,
      __TAURI_INTERNALS__: {
        invoke(cmd, args) {
          if (args?.method === 'routes.set') {
            sent.push(args.params);
            return Promise.resolve({ ...payload, rules: args.params });
          }
          return Promise.resolve(args?.method === 'routes.get' ? payload : { lists: [], unique: 0, duplicates: 0 });
        },
      },
    };
    globalThis.document = {
      documentElement: { lang: 'ru' },
      querySelector: () => null,
      querySelectorAll: () => [],
    };
    Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: 'Macintosh; Intel Mac OS X 10_15_7' } });

    const Routes = liveRoutes(RuRoutesLogic);
    const routes = new Routes({});
    routes.state = { mode: 'except', cat: 'popular' };
    routes.setState = (next) => {
      routes.state = { ...routes.state, ...(typeof next === 'function' ? next(routes.state) : next) };
    };
    routes.forceUpdate = () => {};

    routes.applyRoutes(payload);
    assert.equal(routes.state.sel.except.cop, true);
    assert.equal(routes.state.sel.except.ms, true);
    assert.deepEqual(routes.wanted(routes.state).direct.collections, ['geosite:github-copilot', 'geosite:microsoft']);

    // componentDidUpdate must keep both tiles enabled without reverting them.
    routes.componentDidUpdate();
    assert.equal(routes.state.sel.except.cop, true);
    assert.equal(routes.state.sel.except.ms, true);
    assert.equal(sent.length, 0);

    // RuRoutes.logic.js renders Microsoft in popular and Copilot in ai cleanly with state intact.
    const popular = routes.renderVals();
    const msTile = popular.tiles.find((t) => t.name === 'Microsoft');
    assert.ok(msTile, 'expected Microsoft tile in ru/Routes.logic.js popular category');
    assert.equal(msTile.on, 'true');

    routes.setState({ cat: 'ai' });
    const ai = routes.renderVals();
    const copTile = ai.tiles.find((t) => t.name === 'Copilot');
    assert.ok(copTile, 'expected Copilot tile in ru/Routes.logic.js ai category');
    assert.equal(copTile.on, 'true');

    // Flipping Copilot off sends routes.set without github-copilot and does not revert ms.
    copTile.flip();
    routes.componentDidUpdate();
    assert.equal(routes.state.sel.except.cop, false);
    assert.equal(routes.state.sel.except.ms, true);
    assert.equal(sent.length, 1);
    assert.deepEqual(sent[0].direct.collections, ['geosite:microsoft']);
  } finally {
    await vite.close();
  }
});
