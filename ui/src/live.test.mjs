// Run from ui/: node --test src/live.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'vite';

test('liveHome and liveTray hide mockup demo data before the service responds or when it is down', async () => {
  const vite = await createServer({ configFile: false, server: { middlewareMode: true }, appType: 'custom' });
  try {
    const [{ liveHome }, { liveTray }, { default: MainLogic }, { default: TrayLogic }] = await Promise.all([
      vite.ssrLoadModule('/src/live.ts'),
      vite.ssrLoadModule('/src/live-tray.ts'),
      vite.ssrLoadModule('/src/screens/ru/Main.logic.js'),
      vite.ssrLoadModule('/src/screens/ru/Tray.logic.js'),
    ]);
    globalThis.document = { documentElement: { lang: 'ru' } };
    globalThis.localStorage = { getItem: () => null, setItem() {} };
    globalThis.window = {
      __TAURI_INTERNALS__: {
        invoke: () => Promise.reject({ code: 'service_down', message: 'down' }),
      },
    };

    const Home = liveHome(MainLogic);
    const home = new Home({});
    home.state = {};
    // Before first RPC completes: must stay off with no demo subscriptions/servers/plan/telegram.
    const initial = home.renderVals();
    assert.equal(initial.phase, 'off');
    assert.equal(initial.isOn, false);
    assert.equal(initial.hasPlan, false);
    assert.equal(initial.showBar, false);
    assert.deepEqual(initial.subs, []);
    assert.deepEqual(initial.rows, []);
    assert.equal(initial.hasSrv, false);
    assert.equal(initial.noSrvList, true);
    assert.equal(initial.srvN, 0);
    assert.equal(initial.tgN, 0);
    assert.equal(initial.hasTg, false);
    assert.notEqual(initial.sub.name, 'Моя подписка');

    // When service is down (cs: 'svc'): shows service-unavailable state, still no demo data.
    home.state = { cs: 'svc' };
    const down = home.renderVals();
    assert.equal(down.isSvc, true);
    assert.equal(down.hasPlan, false);
    assert.deepEqual(down.rows, []);
    assert.deepEqual(down.subs, []);
    assert.equal(down.seT, down.csT);
    assert.equal(down.seS, down.csS);

    // csFix re-probes the service instead of clearing cs via the mockup timer.
    home.setState = (next) => { home.state = { ...home.state, ...(typeof next === 'function' ? next(home.state) : next) }; };
    down.csFix();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(home.state.fix, false);
    assert.equal(home.state.cs, 'svc');

    // Tray also hides mockup subscription name and server rows while disconnected with no subs.
    const Tray = liveTray(TrayLogic);
    const tray = new Tray({});
    tray.state = {};
    const fly = tray.renderVals();
    assert.equal(fly.state, 'off');
    assert.equal(fly.subName, '');
    assert.deepEqual(fly.rows, []);
  } finally {
    await vite.close();
  }
});
