// The other screens on the real service: the VPN chip in their title bar, and Settings itself.
// As on Home, the design's logic stays as generated; these subclasses feed it the service's state and send its
// choices to the service. What the service has no setting for yet stays the design's local switch.
import { clock as hhmm, named as withName, reportOff, reportState, type ReportSub } from './report';
import { isMacOS, updates } from './updates';
import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type { DCLogic } from './dc';
import { version } from '../package.json';
import type { Sub } from './live';
import { words } from './live-i18n';
import { notifyOn, setNotify, startNotify, type NotifyKey } from './live-notify';

type Status = { state: string; server: string; server_id?: string; protocol?: string };
// the local proxy as `proxy.get` reports it; the password goes to this window only and is never kept or logged here
type Proxy = { on: boolean; lan: boolean; host: string; socks_port: number; http_port: number; user: string; password: string; error: string };
type LoginStatus = 'absent' | 'current' | 'stale' | 'foreign';
type Settings = { kill_switch: 'off' | 'while' | 'always'; lan: boolean; protocol: 'auto' | 'hysteria2' | 'awg' | 'vless' | 'trusttunnel'; game: boolean; autoconnect: boolean; whitelist_auto?: boolean };

const rpc = <T>(method: string, params: object = {}) => invoke<T>('rpc', { method, params });

// What this window remembers between screens and starts: the chosen subscription and server, the theme, the language.
export const pref = {
  get: (key: string) => { try { return localStorage.getItem(key) ?? ''; } catch { return ''; } },
  set: (key: string, value: string) => { try { localStorage.setItem(key, value); } catch { /* lasts this start */ } },
};
export function setTheme(theme: string) {
  pref.set('theme', theme);
  window.dispatchEvent(new CustomEvent('mg-theme', { detail: theme }));
}
// the screens of a language are loaded at start: changing it starts the window's page again
function setLang(lang: string) {
  pref.set('lang', lang);
  location.reload();
}

// Start at login has two halves: the shell starts the window, and the service connects on its own.
const flag = (key: string, fallback: boolean) => (pref.get(key) ? pref.get(key) === '1' : fallback);
export const shellPrefs = () => ({ auto: flag('auto', false), min: flag('min', true), tray: flag('tray', true) });
function applyShell(changed?: 'auto' | 'min' | 'tray') {
  const p = shellPrefs();
  void invoke('shell_prefs', { closeToTray: p.tray, minimized: p.min }).catch((error) => console.warn('Shell preferences:', error));
  // The macOS LaunchAgent uses the current minimized preference when the webview starts.
  if (!isMacOS() && (changed === 'auto' || changed === 'min')) {
    void invoke('autostart', { enabled: p.auto, minimized: p.min }).catch((error) => console.warn('Autostart:', error));
  }
}
export function startShell() {
  applyShell();
  startNotify();
  void listen<string>('mg://nav', (e) => window.dispatchEvent(new CustomEvent('mg-nav', { detail: e.payload })));
  // "Subscription page" in the side bar of every screen: the design links its sample address. The page of the
  // subscription shown is opened in the browser; a subscription without a page (pasted servers, a config) has none.
  document.addEventListener('click', (e) => {
    if (!(e.target as Element | null)?.closest?.('a.rb.sub')) return;
    e.preventDefault();
    void rpc<{ url: string }>('subs.link', { id: pref.get('sub') }).then((r) => invoke('open_url', { url: r.url }), () => {});
  }, true);
  // Quit: "exit" is 'keep' (the VPN stays on, the default) or 'disconnect'.
  // ponytail: no control for it in the design yet, and no "ask" (that needs a designed dialog).
  void listen('mg://quit', async () => {
    if (pref.get('exit') === 'disconnect') await Promise.race([rpc('disconnect').catch(() => {}), new Promise((r) => setTimeout(r, 2000))]);
    void invoke('quit_now');
  });
}

// The chip in the title bar of every screen but Home: connected or not, where to, and a button for it.
export function liveChip(Base: typeof DCLogic): typeof DCLogic {
  return class LiveChip extends (Base as any) {
    off: Promise<UnlistenFn>[] = [];
    server = '';
    proto = '';
    serverId = ''; // the server in use: names repeat, ids do not
    componentDidMount() {
      super.componentDidMount?.();
      this.off = [
        listen<Status>('mg://status', (e) => this.status(e.payload)),
        // the service went away or came back: no status event tells of it
        listen<{ up: boolean }>('mg://service', (e) => (e.payload.up ? rpc<Status>('status').then((s) => this.status(s), () => {}) : this.status({ state: 'off', server: '' }))),
      ];
      rpc<Status>('status').then((s) => this.status(s), () => this.status({ state: 'off', server: '' }));
      this.mounted();
    }
    componentWillUnmount() {
      super.componentWillUnmount?.();
      this.off.forEach((p) => void p.then((un) => un()));
    }
    mounted() {}
    status(s: Status) {
      this.server = s.state === 'connected' ? s.server : '';
      this.proto = s.state === 'connected' ? s.protocol ?? '' : '';
      this.serverId = s.state === 'connected' ? s.server_id ?? '' : '';
      this.setState({ vp: s.state === 'connected' ? 'on' : s.state === 'connecting' || s.state === 'reconnecting' ? 'ing' : 'off' });
    }
    renderVals() {
      const v = super.renderVals();
      if (v.tbs) {
        const off = (this.state?.vp ?? 'on') === 'off';
        Object.assign(v.tbs, {
          m: this.server, mc: this.server ? '' : 'hide',
          go: () => void rpc(off ? 'connect' : 'disconnect', off ? { server: pref.get('server') || 'auto', sub: pref.get('sub') } : {}).catch(() => {}),
        });
      }
      return v;
    }
  } as unknown as typeof DCLogic;
}

const PR: Record<string, Settings['protocol']> = { auto: 'auto', h2: 'hysteria2', awg: 'awg', vless: 'vless', tt: 'trusttunnel' };
const PR_BACK: Record<string, string> = { auto: 'auto', hysteria2: 'h2', awg: 'awg', vless: 'vless', trusttunnel: 'tt' };

// the design's own words for a switch it shows switched off, in the window's language
const repTexts = new Map<string, string>();
function repText(Base: typeof DCLogic, sub: 'old' | 'basic' | 'ok', what: 'repSub' | 'repLast' = 'repSub', on = false) {
  const key = document.documentElement.lang + '|' + sub + '|' + what + '|' + on;
  if (!repTexts.has(key)) { const l: any = new (Base as any)({ sub }); l.state = { on: { rep: on } }; repTexts.set(key, l.renderVals()[what]); }
  return repTexts.get(key)!;
}

// The design's words for each state of the update card, in the window's language. Its sample numbers are replaced
// by the real ones where the card is drawn.
const upTexts = new Map<string, any>();
function upText(Base: typeof DCLogic, up: string) {
  const key = document.documentElement.lang + '|' + up;
  if (!upTexts.has(key)) { const l: any = new (Base as any)({}); l.state = { up, upP: 0 }; upTexts.set(key, { ...l.renderVals().U }); }
  return upTexts.get(key);
}
const mb = (bytes: number) => (bytes / 2 ** 20).toFixed(1);

export function liveSettings(Base: typeof DCLogic): typeof DCLogic {
  return class LiveSettings extends (liveChip(Base) as any) {
    subs: Sub[] = [];
    loginBusy = false;
    setLoginState = (loginStatus: LoginStatus) => this.setState((old: any) => ({
      loginStatus, on: { ...old?.on, auto: loginStatus === 'current' || loginStatus === 'stale' },
    }));
    proxy: Proxy | null = null;
    loadProxy = () => rpc<Proxy>('proxy.get').then((p) => { this.proxy = p; this.setState({ px: !p.on ? 'off' : p.lan ? 'lan' : 'on' }); }, () => {});
    // the proxy starts and stops a moment after the setting changes: ask again once it has
    setProxy(patch: object) { void rpc('settings.set', patch).then(this.loadProxy).then(() => setTimeout(this.loadProxy, 700), () => {}); }
    mounted() {
      void this.loadProxy();
      if (isMacOS()) void invoke<LoginStatus>('autostart').then(this.setLoginState, (error) => console.error('Could not read next-login configuration:', error));
      const subs = (list: Sub[]) => { this.subs = list; this.forceUpdate(); };
      this.off.push(listen<{ subs: Sub[] }>('mg://subs', (e) => subs(e.payload.subs)));
      rpc<{ subs: Sub[] }>('subs.list').then((r) => subs(r.subs), () => {});
      // "Subscription page" inside the Subscription section is a link to the design's sample address
      document.addEventListener('click', this.onPage, true);
      this.off.push(listen<Settings>('mg://settings', (e) => this.apply(e.payload)));
      rpc<Settings>('settings.get').then((s) => this.apply(s), () => {});
      // a link from another screen may name the section it leads to
      let sec = '';
      try { sec = sessionStorage.getItem('mg.sec') ?? ''; sessionStorage.removeItem('mg.sec'); } catch { /* the first section */ }
      this.setState({ lg: document.documentElement.lang || 'en', ...(sec ? { sec } : {}) });
      // the update card follows the app's one updater
      const up = () => this.setState({ up: updates.get().up, upP: updates.get().pct });
      this.off.push(Promise.resolve(updates.on(up)));
      up();
    }
    runUpd() { /* the design plays an update here; the real one is in updates.ts */ }
    componentWillUnmount() {
      super.componentWillUnmount();
      document.removeEventListener('click', this.onPage, true);
    }
    componentDidUpdate(...a: unknown[]) {
      super.componentDidUpdate?.(...a);
      if (isMacOS()) {
        const row = document.querySelector('.sx-row:has(.g-computer):has(button.sw)');
        const text = row?.querySelector('.tx');
        const status = this.state?.loginStatus;
        const warning = status === 'stale' ? 'An outdated or invalid entry may still run at next login. Turn this off to remove it.'
          : status === 'foreign' ? 'Another definition occupies the login entry. Mistgate will not change it.' : '';
        let note = text?.querySelector('[data-login-status]');
        if (warning && text && !note) {
          note = document.createElement('span');
          note.setAttribute('data-login-status', '');
          note.setAttribute('role', 'status');
          text.append(note);
        }
        if (!warning) note?.remove();
        else if (note && note.textContent !== warning) note.textContent = warning;
      }
      // About: the design names the MIT licence; the code is under AGPL-3.0
      const text = document.querySelector('.sx-row:has(.g-code-brackets) .tx > span');
      if (text?.textContent?.includes('MIT')) {
        if (document.documentElement.lang === 'fa') text.classList.add('mo'); // "mo" keeps the Persian digit pass off the licence's name
        text.textContent = text.textContent.replace('MIT', 'AGPL-3.0');
      }
      // Updates: "What's new" lists the design's sample lines; here it is the release's own notes
      const news = document.querySelector('.sx-upd .up-new');
      if (news) {
        const u = updates.get(), head = news.querySelector('p.h'), list = news.querySelector('ul');
        news.classList.toggle('hide', !u.notes.length || !(u.up === 'available' || u.up === 'ready'));
        // the heading keeps the design's sentence; its sample version gives way to the real one each time
        const title = head?.firstChild;
        if (head && title?.nodeType === 3) {
          if (!head.hasAttribute('data-t')) head.setAttribute('data-t', title.textContent ?? '');
          const text = (head.getAttribute('data-t') ?? '').replace('1.5.0', u.version);
          if (title.textContent !== text) title.textContent = text;
        }
        if (list && list.getAttribute('data-for') !== u.version + '|' + u.notes.length) {
          list.setAttribute('data-for', u.version + '|' + u.notes.length);
          list.replaceChildren(...u.notes.map((line) => Object.assign(document.createElement('li'), { textContent: line })));
        }
      }
    }
    onPage = (e: MouseEvent) => {
      const t = e.target as Element | null;
      // Local proxy: "Copy" and "New" are plain buttons in the design. A row's Copy takes what the row shows, the
      // password's takes the password itself, shown or not.
      const row = t?.closest?.('.sx-row.ad'), button = t?.closest?.('.sx-row.ad .lsb');
      if (row && button && this.proxy) {
        if (button.querySelector('.g-refresh')) void rpc<Proxy>('proxy.password').then((p) => { this.proxy = p; this.forceUpdate(); }, () => {});
        else if (button.querySelector('.g-copy')) void navigator.clipboard?.writeText(row.querySelector('.g-key') ? this.proxy.password : row.querySelector('.mo')?.textContent ?? '').catch(() => {});
        return;
      }
      // About: the design links its sample address; the rows lead to the project's own pages
      const REPO = 'https://github.com/Mistgate/mistgate-client';
      for (const [glyph, url] of [['g-code-brackets', REPO], ['g-page-star', REPO + '/blob/main/THIRD_PARTY.md'], ['g-privacy-policy', REPO + '#privacy']]) {
        if (t?.closest?.(`.sx-row:has(.${glyph}) a`)) {
          e.preventDefault();
          void invoke('open_url', { url }).catch(() => {});
          return;
        }
      }
      if (!t?.closest?.('.sb-act a')) return;
      e.preventDefault();
      const id = this.sub()?.id;
      if (id) void rpc<{ url: string }>('subs.link', { id }).then((r) => invoke('open_url', { url: r.url }), () => {});
    };
    sub(): Sub | null { return this.subs.find((u) => u.id === pref.get('sub')) ?? this.subs[0] ?? null; }
    // The Subscription section: the subscription shown on Home, with the service's numbers.
    subVals(v: any, u: Sub) {
      const w = words(), now = Date.now() / 1000, DAY = 86400;
      const daysLeft = Math.ceil((u.expire_unix - now) / DAY), forever = u.expire_unix === 0, ended = !forever && u.expire_unix <= now;
      const capped = u.total_bytes > 0, left = Math.max(0, u.total_bytes - u.used_bytes);
      const why = u.error ? w.subErr[u.error === 'inactive' ? u.notice ?? '' : u.error] || (u.error === 'inactive' && u.notice) || '' : '';
      const stale = u.error && !why; // the last update failed: the saved copy is in use
      Object.assign(v.S, {
        name: u.name, ini: (u.name.trim()[0] ?? '?').toUpperCase(), logoC: 'hide', iniC: '', host: u.host,
        srcT: u.managed ? 'Mistgate' : u.kind === 'awg' ? w.file : w.link, srcCls: u.managed ? 'src-mg' : 'src-link',
        st: why || (ended ? w.expired : v.S.st), stC: why || ended ? 'bad' : stale ? 'warn' : 'ok', pageCls: u.kind === 'url' ? '' : 'hide',
        e: forever ? w.lifetime : w.date(u.expire_unix), eS: forever ? w.noEnd : ended ? w.expired : w.left(w.days(daysLeft)),
        eP: forever ? '100%' : `${Math.max(0, Math.min(100, Math.round((daysLeft / 30) * 100)))}%`, eC: ended ? 'bad' : !forever && daysLeft <= 3 ? 'warn' : '',
        d: capped ? w.size(left) : u.used_bytes ? w.size(u.used_bytes) : '—', dS: capped ? w.leftOf(w.size(u.total_bytes)) : u.used_bytes ? w.used : '',
        dP: capped ? `${Math.round((left / u.total_bytes) * 100)}%` : '100%', dC: capped && left / u.total_bytes < 0.1 ? 'warn' : '',
        // devices: only a panel that says
        v: u.devices_limit ? `${u.devices_used ?? 0} / ${u.devices_limit}` : '—', vS: '',
        vP: u.devices_limit ? `${Math.min(100, Math.round(((u.devices_used ?? 0) / u.devices_limit) * 100))}%` : '0%',
        vC: !u.devices_limit ? 'na' : (u.devices_used ?? 0) >= u.devices_limit ? 'warn' : '',
      });
      v.B = { show: 'hide', c: '', tone: '', t: '', s: '', b: '', bc: 'hide' };
      const busy = !!this.state?.syncing;
      Object.assign(v, {
        subDim: '', devGrp: 'hide', renaming: false, basicGrp: u.managed ? 'hide' : '', syncGrp: u.kind === 'url' ? '' : 'hide',
        syncT: busy ? v.syncT : stale ? w.stale(w.time(u.updated_unix), w.keep[u.error]) : w.synced(w.time(u.updated_unix)), syncS: '', syncCls: stale ? 'warn' : '',
        syncNow: () => {
          if (busy) return;
          this.setState({ syncing: true });
          void Promise.all([rpc('subs.refresh', { id: u.id }).catch(() => {}), new Promise((done) => setTimeout(done, 800))]).then(() => this.setState({ syncing: false }));
        },
      });
    }
    // into the design's own switches, so its notes and summaries follow
    apply(s: Settings) {
      this.setState((old: any) => ({
        ks: s.kill_switch, ksAsk: false, pr: PR_BACK[s.protocol] ?? 'auto',
        on: Object.assign({}, old?.on, { lan: s.lan, game: s.game, ...(!isMacOS() && { auto: s.autoconnect }), wl: !!s.whitelist_auto, min: shellPrefs().min, tray: shellPrefs().tray,
          nt: notifyOn('nt'), n0: notifyOn('n0'), n1: notifyOn('n1'), n2: notifyOn('n2'), n3: notifyOn('n3'), n4: notifyOn('n4') }),
      }));
    }
    save(patch: Partial<Settings>) {
      rpc<Settings>('settings.set', patch).then((s) => this.apply(s), () => {});
    }
    renderVals() {
      const v = super.renderVals();
      const on = Object.assign({ lan: true, game: false, wl: false }, this.state?.on);
      v.ksSet.off = () => this.save({ kill_switch: 'off' });
      v.ksSet.while = () => this.save({ kill_switch: 'while' });
      v.ksYes = () => this.save({ kill_switch: 'always' }); // "always" goes through the design's confirmation first
      if (isMacOS()) {
        const [, explanation, legacy, optOut, saveFailed] = words().ksUnavailable;
        const ksLegacy = !!this.state?.ks && this.state.ks !== 'off';
        Object.assign(v, { ksChoicesCls: 'hide', ksAsk: false, ksLegacy, ksOptOut: optOut,
          ksNote: [explanation, ksLegacy && legacy, this.state?.ksSaveFailed && saveFailed].filter(Boolean).join(' ') });
        v.ksSet.off = () => {
          this.setState({ ksSaveFailed: false });
          void rpc<Settings>('settings.set', { kill_switch: 'off' }).then((s) => this.apply(s), () => this.setState({ ksSaveFailed: true }));
        };
      }
      v.tg.lan = () => this.save({ lan: !on.lan });
      v.tg.game = () => this.save({ game: !on.game });
      v.tg.wl = () => this.save({ whitelist_auto: !on.wl }); // move to the channel for allowlists by itself
      // the window's own switches live with the window; "auto" is also the service's auto-connect
      const shell = shellPrefs();
      const flip = (key: 'auto' | 'min' | 'tray') => {
        pref.set(key, shell[key] ? '0' : '1');
        applyShell(key);
        this.setState((old: any) => ({ on: Object.assign({}, old?.on, { [key]: !shell[key] }) }));
      };
      // what is shown is the service's setting: flip that, and bring the window's own half in line with it
      v.tg.auto = async () => {
        const next = !on.auto;
        if (isMacOS()) {
          if (this.loginBusy) return;
          this.loginBusy = true;
          try {
            const previous = await invoke<LoginStatus>('autostart');
            this.setLoginState(previous);
            if (previous === 'foreign') throw new Error('Another definition occupies the Mistgate LaunchAgent path; it was not changed.');
            if (previous === 'stale' && !window.confirm('Remove the outdated or invalid Mistgate entry for next login?')) return;
            const enabled = previous === 'absent';
            const settings = await rpc<Settings>('settings.get');
            this.apply(await rpc<Settings>('settings.set', { autoconnect: enabled }));
            try {
              this.setLoginState(await invoke<LoginStatus>('autostart', { enabled }));
            } catch (error) {
              try {
                this.apply(await rpc<Settings>('settings.set', { autoconnect: settings.autoconnect }));
              } catch (rollbackError) {
                throw new Error(`Launch at login was not changed for the next login: ${error}. The service setting could not be restored: ${rollbackError}`);
              }
              throw error;
            }
          } catch (error) {
            window.alert(String(error));
          } finally {
            this.loginBusy = false;
          }
        } else {
          pref.set('auto', next ? '1' : '0');
          applyShell('auto');
          this.save({ autoconnect: next });
        }
      };
      // notifications: the window's own switches (live-notify reads them when something happens)
      for (const key of ['nt', 'n0', 'n1', 'n2', 'n3', 'n4'] as NotifyKey[]) {
        v.tg[key] = () => {
          setNotify(key, !notifyOn(key));
          this.setState((old: any) => ({ on: Object.assign({}, old?.on, { [key]: notifyOn(key) }) }));
        };
      }
      v.tg.min = () => flip('min');
      v.tg.tray = () => flip('tray');
      for (const k of Object.keys(PR)) v.prSet[k] = () => this.save({ protocol: PR[k] });
      // Privacy. Block reports: the person's switch for the subscription on screen, there only when its panel takes
      // them. The log is the service's.
      const u = this.sub();
      const rs = reportState(u as ReportSub | null);
      Object.assign(v, {
        repCls: rs.can ? '' : 'dis', repLs: rs.can ? '' : 'hide',
        // a link subscription has no panel to send to; a panel that says nothing of reports is too old; one that says
        // "no" has them switched off by its owner
        repSub: rs.link ? repText(Base, 'basic') : rs.can ? withName(repText(Base, 'ok'), u!.name) : (u as ReportSub | null)?.probe ? reportOff() : repText(Base, 'old'),
        // "Last sent today at 13:58 · 4 times this week": the time is the real one, the week's count is not kept
        repLast: rs.on && rs.at ? repText(Base, 'ok', 'repLast', true).split(' · ')[0].replace(/\d{1,2}[:.]\d{2}/, hhmm(rs.at)) : repText(Base, 'ok', 'repLast', false),
        clearLog: () => void rpc('log.clear').then(() => this.setState({ logCleared: true }), () => {}),
      });
      v.T.rep = rs.on ? 'on' : '';
      v.A.rep = rs.on ? 'true' : 'false';
      v.tg.rep = () => { if (rs.can && u) void rpc('report.set', { sub: u.id, on: !rs.on }).catch(() => {}); };
      // Sections drawn for the finished product and not in this build (Updates; Local proxy on an older service;
      // Subscription while there is none): shown dimmed and closed, so that the design's samples are not taken for the real state.
      if (u) this.subVals(v, u);
      const p = this.proxy;
      if (p) {
        const lan = p.on && p.lan;
        Object.assign(v, {
          pxTog: () => this.setProxy({ proxy: !p.on }), pxLanTog: () => this.setProxy({ proxy_lan: !p.lan }),
          pxHost: lan && p.host ? p.host : '127.0.0.1', pwd: this.state?.pwdShow ? p.password : '•'.repeat(p.password.length || 12),
        });
        if (p.error) v.pxSub = words().proxyBusy;
      }
      // the design's order: conn, sub, priv, look, notif, upd, proxy, about. Updates come with the Windows installer only,
      // so the macOS .app shows its section dimmed and closed instead of a check that cannot work.
      const soon = new Set([...(u ? [] : [1]), ...(p ? [] : [6]), ...(isMacOS() ? [5] : [])]);
      v.nav = v.nav.map((n: any, i: number) => (soon.has(i) ? { ...n, c: 'soon', b: '', bc: 'hide', go: () => {} } : n));
      v.ver = version;
      // Updates: the design's card and words, the updater's state and numbers
      const us = updates.get(), U = { ...v.U, ...upText(Base, us.up) }, cut = (text: string) => text.split(' · ')[0];
      const named = (text: string) => String(text ?? '').replace('1.5.0', us.version).replace('1.4.2', version);
      U.t = named(U.t);
      U.s = named(U.s);
      if (us.up === 'latest') {
        const at = us.checked ? new Date(us.checked) : null;
        U.s = at ? U.s.replace(/\d{1,2}[:.]\d{2}/, String(at.getHours()).padStart(2, '0') + ':' + String(at.getMinutes()).padStart(2, '0')) : cut(U.s);
        U.do = () => void updates.check();
      } else if (us.up === 'available') {
        const day = us.date ? new Date(us.date).toLocaleDateString(document.documentElement.lang || 'en', { month: 'short', day: 'numeric' }) : '';
        U.s = [us.size ? cut(U.s).replace(/[\d.,]+/, mb(us.size)) : '', day].filter(Boolean).join(' · ');
        U.do = () => void updates.download();
      } else if (us.up === 'downloading') {
        // the design's line with its two sample sizes; its guess of the seconds left is not made here
        let n = 0;
        const sample = cut(String(v.U.s ?? ''));
        U.s = us.size ? sample.replace(/[\d.,]+/g, () => (n++ ? mb(us.size) : mb((us.size * us.pct) / 100))) : '';
        U.bc = 'lsb dis'; // the download cannot be stopped half-way
        U.do = () => {};
      } else if (us.up === 'ready') {
        U.do = () => void updates.install();
        U.do2 = () => {};
        U.b2 = ''; // "Later" is leaving the page: the button stays ready
      } else if (us.up === 'failed' || us.up === 'badsig') {
        U.do = () => void updates.download();
      } else U.do = () => {};
      U.p = us.pct + '%';
      U.barC = us.up === 'downloading' ? '' : 'hide';
      U.newC = (us.up === 'available' || us.up === 'ready') && us.notes.length ? '' : 'hide';
      U.b2c = U.b2 ? '' : 'hide';
      U.logo = v.U.logo;
      v.U = U;
      v.tg.au = () => { updates.setAuto(!updates.auto()); this.setState((old: any) => ({ on: Object.assign({}, old?.on, { au: updates.auto() }) })); };
      v.T.au = updates.auto() ? 'on' : '';
      v.A.au = updates.auto() ? 'true' : 'false';
      v.copyVer = () => { void navigator.clipboard?.writeText('Mistgate ' + version).catch(() => {}); this.setState({ verCopied: true }); };
      v.excCls = 'hide'; // "Allowed while blocked" lists the design's sample addresses; the service has the LAN switch only
      v.tmSet.dark = () => setTheme('dark');
      v.tmSet.light = () => setTheme('light');
      const lang = document.documentElement.lang || 'en';
      const order = ['en', 'ru', 'zh', 'fa', 'tr']; // the design's list, in its order
      v.langs = v.langs.map((l: any, i: number) => ({
        ...l, c: order[i] === lang ? 'on' : '', a: order[i] === lang ? 'true' : 'false',
        go: () => (order[i] === lang ? this.setState({ lo: false }) : setLang(order[i])),
      }));
      return v;
    }
  } as unknown as typeof DCLogic;
}
