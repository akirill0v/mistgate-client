// The Home screen on the real service. The design's logic class stays as generated (it plays a mock connection and
// sample subscriptions); in the app window this subclass takes its place: the power button calls the service, and the
// phase, the step, the timer, the traffic, the subscriptions and their servers come from the service (docs/ipc.md).
// Where the design computes a text itself (titles, hints, button labels) its text is kept and only the data changes.
import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type { DCLogic } from './dc';
import { FLAG } from './flags';
import { words } from './live-i18n';
import { pref } from './live-settings';

type Status = { state: string; step: string; since_unix: number; server: string; server_id?: string; protocol: string; error: string;
  purpose?: string; whitelist_by_rule?: boolean; whitelist_hint?: boolean }; // the channel for allowlists: in use, chosen by the rule, worth offering
type Traffic = { rx_bps: number; tx_bps: number; rtt_ms: number };
// node, country, city, via (direct | relay | warp) and ipv6 come from a panel's client API only
export type Server = { id: string; name: string; protocol: string; node?: string; country?: string; city?: string; via?: string; ipv6?: boolean; load?: string; version?: string;
  label?: string; node_label?: string; via_country?: string; ipv6_egress?: boolean; insecure?: boolean; purpose?: string }; // the owner's names, where a relay enters, IPv6 out
export type Sub = {
  id: string; kind: 'url' | 'links' | 'awg'; managed?: boolean; name: string; host: string; updated_unix: number; expire_unix: number;
  used_bytes: number; total_bytes: number; error: string; notice?: string; unsupported: number; servers: Server[];
  unsupported_kinds?: Record<string, number>; // what the servers that were not read are, by kind
  // a Mistgate panel only: MTProto proxies as links Telegram opens, and this person's devices
  telegram?: { node?: string; country?: string; city?: string; via?: string; via_country?: string; ipv6?: boolean; link: string }[];
  devices_used?: number; devices_limit?: number;
};

const rpc = <T = Status>(method: string, params: object = {}) => invoke<T>('rpc', { method, params });
// The design words four steps; its second ("UDP looks blocked") is a detector's line, not a step of ours.
const STEP: Record<string, number> = { resolve: 0, handshake: 2, tunnel: 3, verify: 3 };
export const PROTO: Record<string, [fam: string, label: string, full: string]> = {
  hysteria2: ['h2', 'HY2', 'Hysteria2'], awg: ['awg', 'AWG 3.1', 'AmneziaWG'], vless: ['vless', 'VLESS', 'VLESS'],
  // TrustTunnel has a family of its own where the design draws one (ttFamily, set by Home); in a language whose
  // screens are older it wears the VLESS colour and icon.
  trusttunnel: ['vless', 'TT', 'TrustTunnel'],
};
// The servers a panel marks as its channel for allowlists: a slow last resort, never a row of the list.
export const wlOf = (servers: Server[]) => servers.filter((x) => x.purpose === 'whitelist');
export const wlName = (x: Server) => countryName((x.country ?? '').toLowerCase()) || x.node_label || x.city || flagOf(x.name).text;
export const wlFlag = (x: Server) => FLAG[(x.country ?? '').toLowerCase()] ?? flagOf(x.name).flag;
const mbps = (bps: number) => (bps / 1e6).toFixed(1);
const DAY = 86400;

// "🇩🇪 Germany" -> the design's flag for "de" and the name without the emoji. A name is shown as the subscription
// gives it; a flag appears only when the name carries one the design has.
export function flagOf(name: string) {
  const m = name.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u);
  if (!m) return { flag: '', text: name };
  const cc = [...m[0]].map((c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 97)).join('');
  return { flag: FLAG[cc] ?? '', text: name.replace(m[0], '').trim() || name };
}

// One row per node, with its protocols in the menu. A plain subscription names its entries for people
// ("de · HY2 · WARP", "be · HY2 · через RU"), and the panel may word them differently.
// ponytail: grouped by the first part of the name; an entry that does not parse is a row of its own. The client
// API's servers[].paths (protocol, via, ipv6) replace this guess when the panel has it switched on.
type Entry = { s: Server; fam: string; label: string; full: string };
type Node = { key: string; name: string; flag: string; via: string; extra: string; entries: Entry[] };
const PROTO_WORD = /^(hy2|hysteria ?2?|awg( ?[\d.]+)?|amneziawg( ?[\d.]+)?)$/i;
const VIA_WORD = /^(через|via)\s+\S/i;
// The rows of one list of servers are built once: a screen asks several times a render, and the list is the same
// array until the service sends another. The result is only read.
const builtNodes = new WeakMap<Server[], { lang: string; tt: string; nodes: Node[] }>();
export function nodesOf(servers: Server[]): Node[] {
  const lang = document.documentElement.lang, tt = PROTO.trusttunnel[0], had = builtNodes.get(servers);
  if (had?.lang === lang && had.tt === tt) return had.nodes;
  const nodes = buildNodes(servers);
  builtNodes.set(servers, { lang, tt, nodes });
  return nodes;
}
function buildNodes(servers: Server[]): Node[] {
  const out = new Map<string, Node>();
  for (const s of servers) {
    if (s.purpose === 'whitelist') continue; // the channel for allowlists has a card of its own
    if (s.node) {
      // the panel's own structure: one node, its paths as the protocol menu
      let [fam, label, full] = PROTO[s.protocol] ?? ['', s.protocol, s.protocol];
      // two AmneziaWG paths of one node differ by their generation
      if (s.protocol === 'awg' && s.version) [label, full] = ['AWG ' + s.version, full + ' ' + s.version];
      const cc = (s.country ?? '').toLowerCase();
      const tail = (s.via === 'warp' ? ' · WARP' : s.via && s.via !== 'direct' ? ' · ' + s.via : '') + (s.ipv6 ? ' · IPv6' : '');
      let node = out.get(s.node);
      if (!node) out.set(s.node, (node = { key: s.node, name: s.node_label || countryName(cc) || s.city || s.name, flag: FLAG[cc] ?? '', via: '', extra: countryName(cc) ? s.city ?? '' : '', entries: [] }));
      const entry = { s, fam, label: label + tail, full: full + tail + (s.label ? ' · ' + s.label : '') }; // the owner's name of the profile
      // the plain path first: it is what a press on the row connects to
      const plainPath = (x: Server) => (!x.via || x.via === 'direct') && !x.ipv6;
      if (tail) node.entries.push(entry); else node.entries.splice(node.entries.findIndex((e) => !plainPath(e.s)) >>> 0, 0, entry);
      continue;
    }
    const { flag, text } = flagOf(s.name);
    const [name, ...rest] = text.split(' · ').map((x) => x.trim());
    const [fam, label, full] = PROTO[s.protocol] ?? ['', s.protocol, s.protocol];
    let via = '', warp = false;
    const extra: string[] = [];
    for (const t of rest) {
      if (PROTO_WORD.test(t)) continue;
      if (/^warp$/i.test(t)) warp = true;
      else if (VIA_WORD.test(t)) via = t;
      else extra.push(t);
    }
    const key = [flag, name, via, ...extra].join('|');
    let node = out.get(key);
    if (!node) out.set(key, (node = { key, name, flag, via, extra: extra.join(' · '), entries: [] }));
    node.entries.push({ s, fam, label: warp ? label + ' · WARP' : label, full: warp ? full + ' · WARP' : full });
  }
  // nodes of one country with no city to tell them apart are numbered, as the design does ("Germany 2")
  const seen = new Map<string, number>();
  for (const n of out.values()) {
    if (n.extra || n.via) continue;
    const k = (seen.get(n.name) ?? 0) + 1;
    seen.set(n.name, k);
    if (k > 1) n.extra = String(k);
  }
  return [...out.values()];
}
// a number follows the name; a city comes after the design's dot
export const sufOf = (n: Node) => (!n.extra ? '' : /^\d+$/.test(n.extra) ? ' ' + n.extra : ' · ' + n.extra);
// "DE" -> "Germany", in the window's language
const regionNames = new Map<string, string>(); // "locale|cc" -> name: one formatter call per country, not per render
function countryName(cc: string) {
  if (!/^[a-z]{2}$/.test(cc)) return '';
  const locale = words().locale, key = locale + '|' + cc;
  if (!regionNames.has(key)) {
    try { regionNames.set(key, new Intl.DisplayNames([locale], { type: 'region' }).of(cc.toUpperCase()) ?? ''); } catch { regionNames.set(key, ''); }
  }
  return regionNames.get(key)!;
}
const quality = (ms: number) => (ms <= 50 ? 'q3' : ms <= 90 ? 'q2' : 'q1'); // the design's three bars

// Latency numbers outlive the screen: Home is built again on every visit, the numbers stay until the window closes.
// How Telegram proxies are switched on, for the empty Telegram tab. The names in quotes are the panel's own.
const TG_HELP: Record<string, { head: string; steps: string[]; open: string }> = {
  en: { head: 'How to turn them on', open: 'Open subscription page', steps: [
    'Whoever runs your server opens the Mistgate panel: “Profiles” → “New profile” → “MTProto”, puts the profile on servers and adds it to your group',
    'In “Users”, on your card, they switch “Telegram Proxy” on',
    'The proxies appear here after the next update of the subscription' ] },
  ru: { head: 'Как их включить', open: 'Открыть страницу подписки', steps: [
    'Тот, кто держит ваш сервер, открывает панель Mistgate: «Profiles» → «New profile» → «MTProto», ставит профиль на серверы и добавляет его в вашу группу',
    'В «Users», в вашей карточке, включает «Telegram-прокси»',
    'Прокси появятся здесь после следующего обновления подписки' ] },
  zh: { head: '如何开启', open: '打开订阅页面', steps: [
    '由管理您服务器的人打开 Mistgate 面板：“Profiles” → “New profile” → “MTProto”，把配置放到服务器上并加入您的分组',
    '在“Users”中您的卡片里打开“Telegram Proxy”',
    '订阅下次更新后，代理会显示在这里' ] },
  fa: { head: 'چطور روشن می‌شوند', open: 'باز کردن صفحهٔ اشتراک', steps: [
    'کسی که سرور شما را اداره می‌کند پنل Mistgate را باز می‌کند: «Profiles» ← «New profile» ← «MTProto»، پروفایل را روی سرورها می‌گذارد و به گروه شما اضافه می‌کند',
    'در «Users»، در کارت شما، «Telegram Proxy» را روشن می‌کند',
    'پس از به‌روزرسانی بعدی اشتراک، پروکسی‌ها اینجا دیده می‌شوند' ] },
  tr: { head: 'Nasıl açılır', open: 'Abonelik sayfasını aç', steps: [
    'Sunucunuzu yöneten kişi Mistgate panelini açar: “Profiles” → “New profile” → “MTProto”, profili sunuculara koyar ve grubunuza ekler',
    '“Users” içinde, kartınızda “Telegram Proxy” anahtarını açar',
    'Vekiller, aboneliğin bir sonraki güncellemesinden sonra burada görünür' ] },
};
// "Where do I get a link?": the design links a sample address. The answer is short enough to give on the spot.
const WHERE: Record<string, string> = {
  en: 'From whoever runs your VPN server. Open the subscription page they gave you and copy the link there, or press “Add to Mistgate” on it.',
  ru: 'У того, кто держит ваш VPN-сервер. Откройте страницу подписки, которую вам дали, и скопируйте ссылку там — или нажмите на ней «Добавить в Mistgate».',
  zh: '向管理您 VPN 服务器的人索取。打开对方给您的订阅页面，在那里复制链接，或在页面上点击“添加到 Mistgate”。',
  fa: 'از کسی که سرور VPN شما را اداره می‌کند. صفحهٔ اشتراکی را که به شما داده‌اند باز کنید و لینک را از آنجا کپی کنید، یا در همان صفحه «افزودن به Mistgate» را بزنید.',
  tr: 'VPN sunucunuzu yöneten kişiden. Size verilen abonelik sayfasını açın ve bağlantıyı oradan kopyalayın ya da sayfadaki “Mistgate’e ekle” düğmesine basın.',
};
// The add sheet, when some servers of the subscription cannot be used: how many, and of which kinds.
const UNREAD: Record<string, (n: number, kinds: string) => string> = {
  en: (n, kinds) => `${n} more not added: the app can’t use ${kinds}`,
  ru: (n, kinds) => `Ещё ${n} не добавлено: приложение не умеет ${kinds}`,
  zh: (n, kinds) => `另有 ${n} 个未添加：应用不支持 ${kinds}`,
  fa: (n, kinds) => `${n} مورد دیگر اضافه نشد: برنامه از ${kinds} پشتیبانی نمی‌کند`,
  tr: (n, kinds) => `${n} tane daha eklenmedi: uygulama ${kinds} kullanamıyor`,
};
const KIND: Record<string, string> = { trojan: 'Trojan', ss: 'Shadowsocks', ssr: 'ShadowsocksR', vmess: 'VMess', tuic: 'TUIC', wireguard: 'WireGuard', hysteria: 'Hysteria 1', socks5: 'SOCKS5', http: 'HTTP', other: '…' };
const kindList = (kinds?: Record<string, number>) => Object.keys(kinds ?? {}).map((k) => KIND[k] ?? k.replace(/^vless/, 'VLESS')).join(', ');
const BACK: Record<string, string> = { en: 'Cancel', ru: 'Отмена', zh: '取消', fa: 'لغو', tr: 'İptal' };
const PINGS: Record<string, number> = {};
// The one path that is measured for a node's number: the row shows a round trip to the node, and every path of it
// would give the same. A path that reaches the node itself before one through a relay; VLESS first (one TCP connect),
// then Hysteria2, AmneziaWG last: its handshake is a burst of junk packets under the device's key, and one per path
// of every node on each start of the window looks like a flood from this address.
const PROBE_ORDER = ['vless', 'trusttunnel', 'hysteria2', 'awg'];
const probe = (n: { entries: { s: Server }[] }): string[] => {
  const rank = (s: Server) => (!s.via || s.via === 'direct' ? 0 : 10) + (PROBE_ORDER.indexOf(s.protocol) + 1 || 9);
  const first = [...n.entries].sort((a, b) => rank(a.s) - rank(b.s))[0];
  return first ? [first.s.id] : [];
};
// where each server is (its name and addresses), for the hint on a row: two nodes of one country look the same
const HOSTS: Record<string, { host: string; ips: string[] }> = {};
let hostsFor = '';
// "via RU" for each relay path whose entry is a server of the list, as Home words it: Diagnostics names its rows
// the same way. ponytail: filled when Home draws (it is the first screen); empty before that, the row says "relay".
export const VIA: Record<string, string> = {};
// The route mode in the design's words; `sample` is its own line for Smart ("all except RU sites").
export function routeWords(r: { mode: string; effective: string }, sample: string) {
  const [only, all, smart] = words().modes;
  // Smart without a region has no "except … sites": the mode's own name
  const region = /^[a-z]{2}$/.test(r.effective) ? r.effective.toUpperCase() : '';
  return r.mode === 'smart' ? (region ? sample.replace('RU', region) : smart) : r.mode === 'selected' ? only : all;
}
let pingedAtStart = false; // the first list of the session is measured without being asked

export function liveHome(Base: typeof DCLogic): typeof DCLogic {
  return class LiveHome extends (Base as any) {
    off: Promise<UnlistenFn>[] = [];
    live: Status | null = null;
    traffic: Traffic | null = null;
    subsList: Sub[] | null = null; // null until the service has answered
    pending: { text: string; sub: Sub } | null = null; // the subscription on the confirm sheet
    lastText = '';
    refusal = ''; // why the add sheet's link failed, in words: the panel's own when it refuses (device limit, expired…), else ours
    offered = ''; // a link from a mistgate:// link, waiting to be put into the link field
    pasted = ''; // what was pasted into the link field, with its line breaks (the field itself drops them)
    onPaste = (e: ClipboardEvent) => {
      if ((e.target as Element | null)?.closest?.('.onb-in')) this.pasted = e.clipboardData?.getData('text') ?? '';
    };
    onEnter = (e: KeyboardEvent) => {
      if (e.key === 'Enter' && (e.target as Element | null)?.closest?.('.onb-in')) this.addFromField();
    };
    // Esc, or a click outside it, closes the subscription switcher
    onKeyDown = (e: KeyboardEvent) => {
      this.onEnter(e);
      if (e.key === 'Escape') { this.closeSubs(); if (this.adding && this.st().add === 'none') this.addMode(false); }
      // the design's hint on the search field
      if (e.ctrlKey && e.key.toLowerCase() === 'k') { e.preventDefault(); document.querySelector<HTMLInputElement>('.servers input[type=search]')?.focus(); }
    };
    // the search field is plain markup in the design: what is typed narrows the list
    onSearch = (e: Event) => {
      const t = e.target as HTMLInputElement | null;
      if (t?.matches?.('.servers input[type=search]')) this.setState({ q: t.value });
    };
    onClickAway = (e: MouseEvent) => {
      const t = e.target as Element;
      if (!t.closest('.subsel') && !document.querySelector('.pop-h')?.parentElement?.contains(t)) this.closeSubs();
    };
    closeSubs() { if (this.st().subsPop) this.setState({ subsPop: false, mFor: undefined }); }
    tipLast: unknown = null; // the card keeps its last content while it fades out
    route: { mode: string; effective: string } | null = null; // the route mode, for the chip beside the state
    rmId = '';

    componentDidMount() {
      super.componentDidMount();
      this.off = [
        listen<Status>('mg://status', (e) => this.apply(e.payload)),
        // a window hidden to the tray draws nothing: the numbers are there when it is shown again
        listen<Traffic>('mg://traffic', (e) => { this.traffic = e.payload; if (!document.hidden) this.forceUpdate(); }),
        listen<{ subs: Sub[] }>('mg://subs', (e) => this.applySubs(e.payload.subs)),
        listen<{ up: boolean }>('mg://service', (e) => (e.payload.up ? this.sync() : this.setState({ cs: 'svc', wave: false }))),
        listen<{ mode: string; effective: string }>('mg://routes', (e) => { this.route = e.payload; this.paint(); }),
        // a subscription link from a mistgate:// link: put into the form like a pasted one, never fetched or added by itself
        listen('mg://add', () => this.takeLink()).then((off) => { this.takeLink(); return off; }),
      ];
      document.addEventListener('paste', this.onPaste, true);
      document.addEventListener('click', this.onWhere, true);
      document.addEventListener('keydown', this.onKeyDown, true);
      document.addEventListener('input', this.onSearch, true);
      document.addEventListener('click', this.onClickAway);
      document.addEventListener('click', this.onTg);
      window.addEventListener('storage', this.onStore);
      // the choice made before the window went to another screen, or was closed
      this.setState({ sel: pref.get('server') || 'auto', liveSub: pref.get('sub') || undefined, pings: { ...PINGS } }, () => this.sync());
    }
    componentWillUnmount() {
      super.componentWillUnmount();
      document.removeEventListener('paste', this.onPaste, true);
      document.removeEventListener('click', this.onWhere, true);
      document.removeEventListener('keydown', this.onKeyDown, true);
      document.removeEventListener('input', this.onSearch, true);
      document.removeEventListener('click', this.onClickAway);
      document.removeEventListener('click', this.onTg);
      window.removeEventListener('storage', this.onStore);
      this.off.forEach((p) => void p.then((un) => un()));
    }

    // the tray panel chose a server: this window is hidden, not gone, and must not put its old choice back
    onStore = (e: StorageEvent) => {
      if (e.key === 'server' && (e.newValue || 'auto') !== this.st().sel) this.setState({ sel: e.newValue || 'auto' });
    };

    componentDidUpdate() {
      super.componentDidUpdate?.();
      this.paint();
      const field = this.offered ? document.querySelector<HTMLInputElement>('.onb-in input') : null;
      if (field) { field.value = this.pasted = this.offered; this.offered = ''; field.focus(); }
    }
    // Words the design has as plain markup: the route chip (always "all except RU sites" there) and the link field's hint.
    paint() {
      const r = this.route;
      document.querySelectorAll<HTMLElement>('.rchip').forEach((a) => {
        const t = [...a.childNodes].find((n) => n.nodeType === Node.TEXT_NODE);
        if (!t || !r) return;
        a.dataset.smart ??= t.nodeValue ?? '';
        const text = routeWords(r, a.dataset.smart);
        if (t.nodeValue !== text) t.nodeValue = text;
      });
      this.paintTg(); this.paintTgHelp(); this.paintAddBack(); this.paintWhere(); this.paintUnread();
      const field = document.querySelector<HTMLInputElement>('.onb-in input');
      if (field?.placeholder.includes('vless://')) field.placeholder = field.placeholder.replace('vless://', 'hysteria2://');
    }

    // The Telegram tab with no proxies, on a Mistgate panel's subscription: under the design's empty state, how they
    // are switched on in the panel (the panel's own menu and control names, which it shows in English) and a button to
    // the person's page on that panel. The app cannot tell the server's owner from anyone else, nor a panel that has
    // none from one too old to send them, so the words fit all of them.
    // ponytail: the button opens the subscription page; the panel's admin address is not in what the panel sends.
    paintTgHelp() {
      const empty = document.querySelector('.empty.srv-e:has(> .e-ic path[d^="M21 3"])');
      const sub = this.sub();
      const old = empty?.querySelector('.mg-tg-help');
      if (!empty || !sub?.managed || (sub.telegram?.length ?? 0) > 0) return void old?.remove();
      if (old) return;
      const w = TG_HELP[document.documentElement.lang] ?? TG_HELP.en;
      const box = document.createElement('div');
      box.className = 'mg-tg-help';
      const head = Object.assign(document.createElement('b'), { textContent: w.head });
      const list = document.createElement('ol');
      for (const step of w.steps) list.append(Object.assign(document.createElement('li'), { textContent: step }));
      const open = Object.assign(document.createElement('button'), { className: 'lsb', textContent: w.open });
      open.onclick = () => void rpc<{ url: string }>('subs.link', { id: sub.id }).then((r) => invoke('open_url', { url: r.url }), () => {});
      box.append(head, list, open);
      empty.append(box);
    }
    // The Telegram tab: the design draws three sample rows as plain markup. They are filled with the subscription's
    // proxies; more proxies than rows get copies of the first row, fewer hide the rest. No latency: nothing measures it yet.
    viaWord = 'via';
    paintTg() {
      const list = document.querySelector('.list.tg');
      const proxies = this.sub()?.telegram ?? [];
      if (!list) return;
      // copies made earlier are kept and filled again: a row replaced between press and release would lose the click
      const rows = [...list.querySelectorAll<HTMLElement>('.r.tgr')];
      if (!rows.length) return;
      rows.slice(Math.max(proxies.length, rows.filter((r) => !r.dataset.tgx).length)).forEach((r) => r.remove());
      proxies.forEach((p, i) => {
        let row = rows[i];
        if (!row) {
          row = rows[0].cloneNode(true) as HTMLElement;
          row.dataset.tgx = '1';
          list.appendChild(row);
        }
        if (row.style.display) row.style.display = '';
        row.dataset.tg = String(i);
        const cc = (p.country ?? '').toLowerCase(), img = row.querySelector('img'), name = row.querySelector('.nm b'), meta = row.querySelector('.mt');
        if (img) { if (FLAG[cc]) img.setAttribute('src', FLAG[cc]); else img.removeAttribute('src'); img.setAttribute('alt', ''); }
        const title = (countryName(cc) || p.city || 'Telegram') + (countryName(cc) && p.city ? ' · ' + p.city : '');
        if (name && name.textContent !== title) name.textContent = title;
        row.querySelector('.tgo')?.setAttribute('aria-label', title); // the design's label names its sample place
        const note = 'MTProto' + (p.via === 'relay' && p.via_country ? ` · ${this.viaWord} ${p.via_country}` : '') + (p.ipv6 ? ' · IPv6' : '');
        const text = meta && [...meta.childNodes].reverse().find((n) => n.nodeType === Node.TEXT_NODE);
        if (text && text.nodeValue !== note) text.nodeValue = note;
        const sig = row.querySelector<HTMLElement>('.sig');
        if (sig) sig.style.display = 'none';
      });
      rows.slice(proxies.length).forEach((row) => { if (row.isConnected && row.style.display !== 'none') row.style.display = 'none'; });
    }
    // a press on a proxy's button: Telegram's own "add this proxy" page, which hands the link to the app
    onTg = (e: MouseEvent) => {
      const row = (e.target as Element | null)?.closest?.('.tgo')?.closest<HTMLElement>('.r.tgr');
      const link = row && this.sub()?.telegram?.[Number(row.dataset.tg)]?.link;
      // only Telegram's own page, whatever a subscription put in the link
      const url = link?.replace(/^tg:\/\/proxy\?/, 'https://t.me/proxy?') ?? '';
      if (url.startsWith('https://t.me/proxy?')) void invoke('open_url', { url }).catch(() => {});
    };

    sync() {
      this.ask('status');
      rpc<{ mode: string; effective: string }>('routes.get').then((r) => { this.route = r; this.paint(); }, () => {});
      rpc<{ subs: Sub[] }>('subs.list').then((r) => this.applySubs(r.subs), () => {});
    }
    ask(method: string, params?: object) {
      rpc(method, params).then((s) => this.apply(s), (err) => {
        // a failed call still comes back as a status event when the service is up; without the service, say so
        if (err?.code === 'service_down' || err?.code === 'timeout') this.setState({ cs: 'svc', wave: false });
        else if (method !== 'status') this.ask('status'); // a refused call sends no event: show what is true
      });
    }
    apply(s: Status) {
      const was = this.live?.state;
      this.live = s;
      if (s.state !== 'connected') this.traffic = null;
      const next: Record<string, unknown> = { sw: false, cs: '', wave: false };
      if (s.state !== 'connecting') next.wlTry = false; // "Try" on the hint shows busy until the connect ends either way
      if (!s.whitelist_hint) next.wlHintOff = false; // "Not now" lasts as long as this hint does
      if (s.state === 'connected') {
        Object.assign(next, { phase: 'on', secs: Math.max(0, Math.floor(Date.now() / 1000) - s.since_unix), wave: was === 'connecting' });
        if (next.wave) { clearTimeout(this.t2); this.t2 = setTimeout(() => this.setState({ wave: false }), 1900); }
      } else if (s.state === 'connecting') Object.assign(next, { phase: 'ing', cstep: STEP[s.step] ?? 0 });
      else if (s.state === 'reconnecting') Object.assign(next, { phase: 'ing', cs: s.error === 'offline' ? 'offline' : 'rec' });
      else if (s.state === 'blocked') Object.assign(next, { phase: 'off', cs: 'ks' });
      else if (s.state === 'error' && s.error === 'no_subscription') next.phase = 'off';
      else if (s.state === 'error') Object.assign(next, { phase: 'off', cs: s.error === 'offline' ? 'offline' : 'error' });
      else next.phase = 'off';
      this.setState(next);
    }

    // ---- subscriptions
    sub(): Sub | null {
      const list = this.subsList ?? [];
      return list.find((u) => u.id === this.st().liveSub) ?? list[0] ?? null;
    }
    applySubs(list: Sub[]) {
      this.subsList = list;
      const sub = this.sub();
      // the design's own switches: which sample plan it thinks is shown (5 none, 4 expired) and whether it has servers
      const expired = !!sub && sub.expire_unix > 0 && sub.expire_unix * 1000 < Date.now();
      const sel = sub?.servers.some((s) => s.id === this.st().sel) ? this.st().sel : 'auto';
      pref.set('sub', sub?.id ?? '');
      pref.set('server', sel);
      this.setState({ si: !sub || this.adding ? 5 : expired ? 4 : 0, svN: sub?.servers.length ? 8 : 0, subst: 'ok', liveSub: sub?.id, sel });
      const ids = sub ? sub.id + ':' + sub.servers.map((n) => n.id).join(',') : '';
      if (sub && ids !== hostsFor) {
        hostsFor = ids;
        rpc<{ hosts: typeof HOSTS }>('servers.hosts', { sub: sub.id }).then((r) => { Object.assign(HOSTS, r.hosts); this.forceUpdate(); }, () => {});
      }
      if (sub?.servers.length && !pingedAtStart) {
        pingedAtStart = true;
        this.pingNodes(sub.servers);
      }
    }
    connect() {
      const sel = this.st().sel;
      this.ask('connect', { server: sel && sel !== 'auto' ? sel : 'auto', sub: this.sub()?.id ?? '' });
    }
    // picked: the protocol was chosen in the protocol menu (the design words that "Picked by you"; its own switch
    // for it is `prof`, a protocol of its sample node)
    choose(id: string, picked = false) {
      pref.set('server', id);
      this.setState({ sel: id, pop: false, prof: picked ? 'h2' : 'auto' }, () => {
        if (this.live && ['connected', 'connecting', 'reconnecting'].includes(this.live.state)) this.connect();
      });
    }
    // node by node, as the design staggers it: the numbers arrive down the list
    pingNodes(servers: Server[]) {
      nodesOf(servers).forEach((n, i) => setTimeout(() => this.ping(probe(n)), i * 140));
    }
    // latency to the given servers, measured by the service outside the tunnel
    ping(ids: string[]) {
      const sub = this.sub();
      if (!sub || !ids.length) return;
      const mark = (on: boolean) => Object.fromEntries(ids.map((id) => [id, on]));
      this.setState((old: any) => ({ checking: { ...old?.checking, ...mark(true) } }));
      rpc<{ rtt: Record<string, number> }>('servers.ping', { sub: sub.id, servers: ids }).then((r) => r.rtt, () => ({} as Record<string, number>)).then((rtt) => {
        // a server that did not answer keeps no number
        Object.assign(PINGS, Object.fromEntries(ids.map((id) => [id, rtt[id] ?? 0])));
        pref.set('pings', JSON.stringify(PINGS)); // the quick panel is another window: it reads the numbers from here
        // from the state as it is then: two answers in one tick must not undo each other
        this.setState((old: any) => ({ pings: { ...PINGS }, checking: { ...old?.checking, ...mark(false) }, flash: { ...old?.flash, ...mark(true) } }));
        setTimeout(() => this.setState((old: any) => ({ flash: { ...old?.flash, ...mark(false) } })), 750); // the design's flash on a fresh number
      });
    }
    // A link the app already has is not added again (the panel would refuse this device's second enrolment, and the
    // sheet would call a good link a bad one): its subscription is simply chosen.
    takeLink() {
      void invoke<string>('take_link').then(async (url) => {
        if (!url) return;
        // on a cold start the list may not be here yet
        const list = this.subsList ?? (await rpc<{ subs: Sub[] }>('subs.list').then((r) => r.subs, () => [] as Sub[]));
        for (const u of list) {
          const have = await rpc<{ url: string }>('subs.link', { id: u.id }).then((r) => r.url, () => '');
          if (have && have.trim() === url.trim()) { this.adding = false; pref.set('sub', u.id); return this.setState({ liveSub: u.id, add: 'none', subsPop: false }, () => this.applySubs(this.subsList ?? [])); }
        }
        // Nothing is fetched for a link that came from outside: it is put into the form, and the user's own press on
        // the button sends it. (A page could otherwise make the service call any address by getting one click.)
        this.offered = url;
        this.addMode(true);
      }, () => {});
    }
    // preview first: nothing is added until the user presses the button on the sheet
    addSeq = 0;
    startAdd(text: string) {
      text = text.trim();
      if (!text) return;
      this.lastText = text;
      this.pending = null;
      this.setState({ add: 'check', subsPop: false });
      // an answer counts only for the newest request, and only while its sheet is still open
      const seq = ++this.addSeq, stale = () => seq !== this.addSeq || this.st().add !== 'check';
      rpc<Sub>('subs.preview', { text }).then(
        (sub) => { if (stale()) return; this.pending = { text, sub }; this.setState({ add: 'basic' }); },
        (err) => {
          if (stale()) return;
          this.addFailed(err);
        },
      );
    }
    // The sheet for a link that failed. No answer from the service or the provider is not a bad link: it gets the
    // "try again" sheet. The words, when there are any, replace the design's text, which would only guess.
    addFailed(err: any) {
      const w = words(), code = String(err?.code ?? '');
      const kinds = kindList(err?.unsupported_kinds);
      this.refusal = code === 'refused' ? String(err.message ?? '')
        : code === 'no_servers' ? (kinds && kinds !== KIND.other ? w.onlyKinds(kinds) : w.addErr.no_servers)
        : w.addErr[code] ?? w.subErr[code] ?? '';
      this.setState({ add: ['offline', 'fetch_failed', 'service_down', 'timeout'].includes(code) ? 'offline' : 'badlink' });
    }
    // One more subscription: the design's own first-subscription form, in place of the stage, with a way back.
    // (It used to read the clipboard at once and call whatever was there a bad link.)
    adding = false;
    addMode(on: boolean) {
      this.adding = on;
      this.setState({ subsPop: false, add: 'none' }, () => this.applySubs(this.subsList ?? []));
    }
    // a press on "Where do I get a link?" shows the answer under the form, a second press takes it away. Drawn again
    // after every update: the form is redrawn from the design's markup, which has no such line.
    whereOpen = false;
    onWhere = (e: MouseEvent) => {
      if (!(e.target as Element | null)?.closest?.('.onb .onb-alt a')) return;
      e.preventDefault();
      this.whereOpen = !this.whereOpen;
      this.paintWhere();
    };
    paintWhere() {
      const onb = document.querySelector('.onb'), old = onb?.querySelector('.mg-where');
      if (!onb || !this.whereOpen) return void old?.remove();
      if (!old) onb.append(Object.assign(document.createElement('p'), { className: 'mg-where', textContent: WHERE[document.documentElement.lang] ?? WHERE.en }));
    }
    paintUnread() {
      const facts = document.querySelector('.sheet .ad-f, .ad-f');
      const sub = this.st().add === 'basic' || this.st().add === 'confirm' ? this.pending?.sub : null;
      const old = facts?.parentElement?.querySelector('.mg-unread');
      if (!facts || !sub?.unsupported) return void old?.remove();
      const text = (UNREAD[document.documentElement.lang] ?? UNREAD.en)(sub.unsupported, kindList(sub.unsupported_kinds) || '…');
      if (old) { if (old.lastChild?.textContent !== text) old.lastChild!.textContent = text; return; }
      const note = Object.assign(document.createElement('p'), { className: 'ad-note mg-unread' });
      note.append(Object.assign(document.createElement('span'), { className: 'gl g-info-circle' }), text);
      facts.after(note);
    }
    paintAddBack() {
      const alt = document.querySelector('.onb .onb-alt');
      const old = alt?.querySelector('.mg-back');
      if (!alt || !this.adding || !this.subsList?.length) return void old?.remove();
      if (old) return;
      const back = Object.assign(document.createElement('button'), { className: 'mg-back', textContent: BACK[document.documentElement.lang] ?? BACK.en });
      back.onclick = () => this.addMode(false);
      alt.append(document.createElement('i'), back);
    }
    fromClipboard() {
      this.refusal = '';
      invoke<string>('clipboard_text').then((t) => (t.trim() ? this.startAdd(t) : this.setState({ add: 'badlink', subsPop: false })),
        () => this.setState({ add: 'badlink', subsPop: false }));
    }
    addFromField() {
      const typed = (document.querySelector('.onb-in input') as HTMLInputElement | null)?.value ?? '';
      const same = (a: string, b: string) => a.replace(/\s/g, '') === b.replace(/\s/g, '');
      if (typed.trim()) this.startAdd(this.pasted && same(typed, this.pasted) ? this.pasted : typed);
      else this.fromClipboard();
    }
    addFromFile() {
      const input = Object.assign(document.createElement('input'), { type: 'file', accept: '.conf,.txt,text/plain' });
      // a subscription is small; anything else was picked by mistake
      input.onchange = () => { this.refusal = ''; const f = input.files?.[0]; if (f && f.size <= 1 << 20) void f.text().then((t) => this.startAdd(t)); else if (f) this.setState({ add: 'badlink', subsPop: false }); };
      input.click();
    }

    // the mock's own timers must not move the phase
    runSteps() {}
    switchTo(id: string) { this.choose(id); }
    setPhase(p: string) { if (p === 'off') this.ask('disconnect'); else this.connect(); }
    toggle() {
      if (this.blk || this.cs === 'svc') return;
      // off, failed, or held closed after a retry that cannot succeed: the button connects; otherwise it stops
      const idle = !this.live || ['off', 'error', 'blocked'].includes(this.live.state);
      if (!idle) return this.ask('disconnect');
      this.setState({ phase: 'ing', cs: '', cstep: 0, wave: false }); // the button answers at once; the service confirms
      this.connect();
    }

    // The channel for allowlists in the design's logic is its sample: `wl` (none, yes), `wlN` (how many) and the
    // choice 'wl'. Shown those switches for one render, it words the card, the bar and the hover card in the window's
    // language; the data is put in after.
    wls(): Server[] { return this.subsList ? wlOf(this.sub()?.servers ?? []) : []; }
    wlUsed(): boolean { const s: Status | null = this.live; return !!s && s.purpose === 'whitelist' && ['connected', 'connecting', 'reconnecting'].includes(s.state); }
    wlPicked(): boolean { const wls = this.wls(); return wls.length > 0 && (this.wlUsed() || wls.some((x) => x.id === this.st().sel)); }
    renderVals() {
      const wls = this.wls(), wlSel = this.wlPicked(), real = this.state;
      let v: any;
      this.state = { ...real, phase: real?.phase ?? 'off', wl: wls.length ? 'yes' : 'none', wlN: wls.length > 1 ? 3 : 1, ...(wlSel ? { sel: 'wl' } : {}) };
      try { v = super.renderVals(); } finally { this.state = real; }
      PROTO.trusttunnel[0] = 'isTt' in (v.cur ?? {}) ? 'tt' : 'vless';
      const s: Status | null = this.live;
      const on = !!s && s.state === 'connected';
      if (on && this.traffic) {
        v.down = mbps(this.traffic.rx_bps);
        v.up = mbps(this.traffic.tx_bps);
        v.msTxt.cur = v.cur.ms = this.traffic.rtt_ms ? String(this.traffic.rtt_ms) : '—'; // 0: not measured yet
      } else if (on) v.down = v.up = '0.0';
      // "Unblock": open the network, stay off. Held by the "always" kill switch, that means stepping it down:
      // the service opens the network and reports off.
      v.csUnblock = () => (s?.error === 'kill_switch' ? void rpc('settings.set', { kill_switch: 'while' }).catch(() => {}) : this.ask('disconnect'));
      v.csFix = () => {
        if (this.st().fix) return;
        this.setState({ fix: true });
        rpc<Status>('status').then(
          (st) => { this.setState({ fix: false }); this.apply(st); this.sync(); },
          () => this.setState({ fix: false, cs: 'svc', wave: false }),
        );
      };
      v.det = { on: false }; // the detector's chip is the design's sample until the detectors exist
      if (v.isErr) v.csS = s?.error === 'kill_switch_unsupported' ? words().ksUnavailable[2] : '';
      if (this.subsList) {
        this.subsVals(v, on ? s : null);
      } else {
        // Before the service answers (or while it is down), never show the design mockup's sample data.
        const title = v.isSvc ? v.csT : '';
        const note = v.isSvc ? v.csS : '';
        Object.assign(v, {
          hasPlan: false,
          sub: { name: title || '—', ini: '—', tone: 'add', host: '', st: '', stCls: '', meta: note, metaC: v.isSvc ? 'stale' : '', src: '', srcT: '', srcCls: 'hide' },
          subs: [], subsOpen: false, toggleSubs: () => {},
          rows: [], rowsBad: [], badLbl: 'hide', srvN: 0, hasSrv: false, noSrvList: true, seT: title, seS: note,
          tgN: 0, noTg: true, hasTg: false, tgeT: title, tgeS: note,
          showBar: false, tipC: '', tip: { pl: [] },
          down: '0.0', up: '0.0', timer: '0:00:00',
        });
        if (v.wl) Object.assign(v.wl, { has: false, hint: false, onNow: false });
      }
      if (wlSel) v.msTxt.cur = v.cur.ms = '—'; // the channel has no latency number
      return v;
    }

    // the channel a press on the card connects to: the one in use, the one chosen, the one chosen last time, the first
    wlCur(wls: Server[]): Server {
      const s: Status | null = this.live;
      return (this.wlUsed() && wls.find((x) => x.id === s!.server_id)) || wls.find((x) => x.id === this.st().sel) || wls.find((x) => x.id === pref.get('wl')) || wls[0];
    }
    // The card under the list, the bar under the button and the hint, on the subscription's own channels. The words
    // are the design's (see renderVals); its sample country gives way to the channel's.
    wlVals(v: any, wls: Server[], wlSel: boolean, on: Status | null) {
      const has = wls.length > 0 && !!v.wl.has;
      if (!has) { Object.assign(v.wl, { has: false, hint: false, onNow: false }); return; }
      const c = this.wlCur(wls), sample: string = v.wl.country ?? '';
      const go = (id: string) => { pref.set('wl', id); this.choose(id); };
      const trying = !!this.st().wlTry && this.st().phase === 'ing';
      Object.assign(v.wl, {
        has, flag: wlFlag(c), country: wlName(c), multi: wls.length > 1,
        list: wls.map((x) => ({ n: wlName(x), flag: wlFlag(x), c: x.id === c.id ? 'on' : '', on: x.id === c.id ? 'true' : 'false', pick: () => go(x.id) })),
        rcls: wlSel ? 'on' : '', on: wlSel ? 'true' : 'false', now: !!on && on.purpose === 'whitelist', onNow: !!on && on.purpose === 'whitelist',
        sub: sample ? String(v.wl.sub).replace(' · ' + sample, ' · ' + wlName(c)) : v.wl.sub,
        pick: () => { if (!wlSel) go(c.id); },
        // the service says when the ordinary servers have failed for a reason of the network
        hint: !this.st().wlHintOff && (!!this.live?.whitelist_hint || trying),
        // a failed session is not running: choosing alone would not connect
        tryGo: () => { if (trying) return; pref.set('wl', c.id); pref.set('server', c.id); this.setState({ sel: c.id, pop: false, wlTry: true, phase: 'ing', cs: '', cstep: 0, wave: false }, () => this.connect()); },
      });
      if (wlSel && v.cur?.isWl) Object.assign(v.cur, { flag: wlFlag(c), country: wlName(c), title: wlName(c), flagLabel: wlName(c) });
    }

    subsVals(v: any, on: Status | null) {
      const w = words();
      const list = this.subsList!;
      const sub = this.sub();
      const sel: string = this.st().sel || 'auto';
      const now = Date.now() / 1000;

      const card = (u: Sub) => {
        const daysLeft = Math.ceil((u.expire_unix - now) / DAY);
        const ended = u.expire_unix > 0 && u.expire_unix <= now;
        const forever = u.expire_unix === 0;
        const st = forever ? w.noEndCap : ended ? w.expired : w.left(w.days(daysLeft));
        const tone = ended ? 'bad' : !forever && daysLeft <= 3 ? 'warn' : '';
        const capped = u.total_bytes > 0;
        const left = Math.max(0, u.total_bytes - u.used_bytes);
        const file = u.kind === 'awg'; // pasted links are links; an AmneziaWG config is a file
        return {
          name: u.name, ini: (u.name.trim()[0] ?? '?').toUpperCase(), tone: 'lav', host: u.host, st, stCls: tone,
          // a stopped subscription says why (a panel that is inactive puts its status, or its own text, in the notice)
          meta: u.error ? w.subErr[u.error === 'inactive' ? u.notice ?? '' : u.error] || (u.error === 'inactive' && u.notice) || w.stale(w.time(u.updated_unix), w.keep[u.error]) : `${w.servers(nodesOf(u.servers).length)} · ${forever ? w.noEnd : ended ? w.expiredMeta(w.date(u.expire_unix)) : w.left(w.days(daysLeft))}`,
          metaC: u.error ? 'stale' : '',
          tV: forever ? w.lifetime : ended ? w.expired : w.days(daysLeft), tS: forever ? w.noEnd : ended ? w.expiredOn(w.date(u.expire_unix)) : w.until(w.date(u.expire_unix)),
          tP: forever ? '100%' : `${Math.max(0, Math.min(100, Math.round((daysLeft / 30) * 100)))}%`, tG: forever ? 'inf' : tone, tN: 1, tInf: forever, tFin: !forever,
          dV: ended ? '—' : capped ? w.size(left) : u.used_bytes ? w.size(u.used_bytes) : '—', dS: ended ? w.renew : capped ? w.leftOf(w.size(u.total_bytes)) : u.used_bytes ? w.used : '',
          dP: capped ? `${Math.round((left / u.total_bytes) * 100)}%` : '100%', dG: capped ? '' : 'inf', dN: 1, dInf: !capped, dFin: capped,
          // devices: only a Mistgate panel reports them
          vV: u.devices_limit ? `${u.devices_used ?? 0} / ${u.devices_limit}` : '—', vS: '', vP: u.devices_limit ? `${Math.min(100, Math.round(((u.devices_used ?? 0) / u.devices_limit) * 100))}%` : '0%',
          vG: u.devices_limit && (u.devices_used ?? 0) >= u.devices_limit ? 'warn' : '', vN: 1, vInf: false, vFin: true,
          src: file ? 'file' : 'link', srcT: file ? w.file : w.link, srcCls: file ? 'src-file' : 'src-link',
        };
      };

      // ---- the subscription card and the switcher
      if (sub) v.sub = card(sub);
      const mFor = this.st().mFor;
      const rmT = v.subs?.[1]?.rmT ?? 'Remove';
      v.subs = list.map((u, i) => ({
        ...card(u), i, cls: u.id === sub?.id ? 'on' : '', on: u.id === sub?.id ? 'true' : 'false',
        // choosing a subscription also leaves the "add one more" form
        pick: () => { this.adding = false; this.whereOpen = false; this.setState({ liveSub: u.id, subsPop: false, mFor: undefined, sel: 'auto' }, () => this.applySubs(list)); },
        mOpen: mFor === i, menu: () => this.setState({ mFor: mFor === i ? undefined : i }),
        // the design words the dialog from its own sample at this index: 1 is its "link" sample ("Remove", not "Sign out")
        ask: () => { this.rmId = u.id; this.setState({ rmAsk: 1, mFor: undefined }); }, rmT,
      }));
      if (v.rmOpen) {
        const name = list.find((u) => u.id === this.rmId)?.name ?? '';
        v.rmTitle = v.rmTitle.replace(v.rmName, name);
        v.rmName = name;
        v.rmDo = () => { void rpc('subs.remove', { id: this.rmId }).catch(() => {}); this.setState({ rmAsk: null, subsPop: false }); };
      }
      const baseToggle = v.toggleSubs;
      v.toggleSubs = (e?: { currentTarget?: Element }) => {
        // the "Add subscription" row of the switcher shares the switcher's handler in the design
        if (e?.currentTarget?.classList.contains('add')) this.addMode(true);
        else baseToggle();
      };
      v.addSub = () => this.addFromField();
      v.addFile = () => this.addFromFile();
      v.refCls = this.st().ref ? 'busy' : '';
      v.refreshSub = () => {
        if (!sub || this.st().ref) return;
        this.setState({ ref: true });
        // the button turns for a moment even when the panel answers at once
        void Promise.all([rpc('subs.refresh', { id: sub.id }).catch(() => {}), new Promise((done) => setTimeout(done, 800))]).then(() => this.setState({ ref: false }));
      };
      // Telegram proxies come from a Mistgate panel only; their rows are plain markup, filled in paintTg
      const tgN = sub?.telegram?.length ?? 0;
      Object.assign(v, { tgN, noTg: tgN === 0, hasTg: tgN > 0, tgOpen: () => {} });
      // "Fix it" when the service does not answer: ask again (the design's sample only hides the notice)
      v.csFix = () => { this.setState({ fix: true }); this.sync(); setTimeout(() => this.setState({ fix: false }), 1400); };

      // ---- servers: one row per node
      const servers = sub?.servers ?? [];
      const nodes = nodesOf(servers);
      const wls = wlOf(servers), wlSel = this.wlPicked();
      const has = (n: Node, id: string) => n.entries.some((e) => e.s.id === id);
      // the numbers of the whole session, not this visit's copy: a ping that ends after the screen was left still shows
      const pings: Record<string, number> = PINGS, checking: Record<string, boolean> = this.st().checking ?? {}, flash: Record<string, boolean> = this.st().flash ?? {};
      // the card beside a row under the pointer: where the server is and what it offers (the design's own card;
      // its "straight to server" wording comes from the design's sample row)
      const direct: string = (v.rows as any[] | undefined)?.find((r) => !r.via)?.tipD?.route ?? '';
      // A relay is another server's address: when a path enters at the address of a server in this list, it goes
      // "via" that server's country, in the design's own wording of the mark ("via RU").
      const sample = (v.rows as any[] | undefined)?.find((r) => r.via && r.mark && !r.bare);
      const viaWord: string = sample ? String(sample.mark).replace(sample.via, '').trim() : 'via';
      const entryAt = new Map<string, string>(); // a directly reached address -> its country code
      for (const x of servers) {
        const h = HOSTS[x.id]?.host;
        if (h && x.country && (!x.via || x.via === 'direct')) entryAt.set(h, x.country.toUpperCase());
      }
      this.viaWord = viaWord;
      // the panel names the relay's country; an older panel does not, and the entry address tells
      const through = (x: Server) => { const cc = x.via === 'relay' ? x.via_country || entryAt.get(HOSTS[x.id]?.host ?? '') : ''; return cc ? `${viaWord} ${cc}` : ''; };
      for (const x of servers) { const t = through(x); if (t) VIA[x.id] = t; else delete VIA[x.id]; }
      // a node reached only through relays says so on its row
      const viaOf = (n: Node) => n.via || (n.entries.every((e) => e.s.via === 'relay') ? through(n.entries[0].s) : '');
      // a server whose certificate the subscription asks not to check says so: the design's amber mark on the row
      // (over the relay mark, which the card still words), and in full in the protocol menu; the card's route line has no room for it
      const bareOf = (n: Node) => n.entries.some((e) => e.s.insecure);
      const LOAD: Record<string, number> = { low: 25, medium: 55, high: 85 };
      const tipOf = (n: Node, ms: string) => {
        const at = n.entries.map((e) => HOSTS[e.s.id]).find(Boolean);
        const kinds = [...new Set(n.entries.map((e) => e.s.via).filter((k) => k && k !== 'direct'))] as string[];
        const plain = n.entries.some((e) => !e.s.via || e.s.via === 'direct');
        const load = LOAD[n.entries[0].s.load ?? ''] ?? 0; // 0: the panel did not say, the line is hidden
        return {
          flag: n.flag, title: n.name + sufOf(n), city: n.entries[0].s.node ? n.entries[0].s.city ?? '' : '',
          host: at?.host ?? '—', ip: at ? (at.ips[0] ?? (/^[\d.:a-f]+$/i.test(at.host) ? at.host : '—')) + (at.ips.length > 1 ? ` +${at.ips.length - 1}` : '') : '—',
          route: viaOf(n) || (plain || !kinds.length ? direct : kinds.map((k) => (k === 'warp' ? 'WARP' : k)).join(' · ')),
          pl: [...new Map(n.entries.map((e) => [e.fam, { c: e.fam, t: PROTO[e.s.protocol]?.[2] ?? e.s.protocol }])).values()],
          load, loadC: load > 70 ? 'hi' : '', ms, msC: ms === '—' ? 'nov' : '', isWl: false, notWl: true, kc: '',
        };
      };
      // the server in use, by its id: names repeat (two servers of one country)
      const inUse = (e: Entry) => !!on && (on.server_id ? e.s.id === on.server_id : e.s.name === on.server);
      const row = (n: Node) => {
        const ids = n.entries.map((e) => e.s.id);
        const best = Math.min(...ids.map((id) => pings[id] || Infinity));
        const busy = ids.some((id) => checking[id]);
        const fams = new Set(n.entries.map((e) => e.fam));
        const ms = best === Infinity ? '—' : String(best);
        return {
          tipD: tipOf(n, ms), hout: () => this.setState({ tipId: '' }),
          // placed as the design places it: left of the list, level with the row, kept inside the list
          hin: (e: any) => {
            const el: HTMLElement = e.currentTarget, r = el.getBoundingClientRect(), sv = el.closest('.servers')!.getBoundingClientRect(), rtl = getComputedStyle(el).direction === 'rtl';
            const tall = (document.querySelector('.stip') as HTMLElement | null)?.offsetHeight || 250;
            this.setState({ tipId: n.key, tipX: Math.round(rtl ? sv.right + 10 : sv.left - 282), tipY: Math.round(Math.max(sv.top, Math.min(r.top - 10, sv.bottom - tall))) });
          },
          key: n.key, id: n.name, country: n.name, suf: sufOf(n), bare: bareOf(n), mark: bareOf(n) ? w.noCert : viaOf(n), mkc: bareOf(n) ? 'upd' : viaOf(n) ? '' : 'hide', flag: n.flag, via: viaOf(n), hasVia: !!viaOf(n),
          now: !!on && n.entries.some((e) => inUse(e)),
          h2: fams.has('h2'), vless: fams.has('vless'), awg: fams.has('awg'), tt: fams.has('tt'), label: [...new Set(n.entries.map((e) => e.full))].join(', '),
          rcls: has(n, sel) ? 'on' : '', on: has(n, sel) ? 'true' : 'false', pick: () => { if (!has(n, sel)) this.choose(ids[0]); },
          vd: '', vt: '', vi: 'check', vc: 'hide', vo: 0, vrow: '', pisC: '',
          sigX: best === Infinity ? 'nov' : '', sig: (best === Infinity ? '' : quality(best)) + (busy ? ' busy' : '') + (ids.some((id) => flash[id]) ? ' flash' : ''), ping: () => this.ping(probe(n)), ms: best === Infinity ? '—' : String(best),
        };
      };
      // the search: a country, a city, the panel's own wording, or a piece of the address
      const q = String(this.st().q ?? '').trim().toLowerCase();
      const found = (n: Node) => !q || [n.name, n.extra, n.via, ...n.entries.flatMap((e) => [e.s.name, e.s.city, e.s.country, HOSTS[e.s.id]?.host])].some((x) => x?.toLowerCase().includes(q));
      const allIds = servers.map((n) => n.id);
      const bestAll = Math.min(Infinity, ...allIds.map((id) => pings[id] || Infinity));
      Object.assign(v, {
        rows: nodes.filter(found).map(row), rowsBad: [], badLbl: 'hide', srvN: nodes.length, hasSrv: nodes.length > 0, noSrvList: nodes.length === 0,
        isAuto: sel === 'auto' && !wlSel, autoCls: sel === 'auto' && !wlSel ? 'on' : '', pickAuto: () => this.choose('auto'),
        pingAll: () => this.pingNodes(servers), allBusy: allIds.some((id) => checking[id]) ? 'busy' : '',
      });
      const tipRow = (v.rows as any[]).find((x) => x.key === this.st().tipId);
      const wlTip = this.st().tipId === 'wl' && wls.length > 0 && !!v.tip?.isWl; // the design's own card for the channel
      if (wlTip) {
        const c = this.wlCur(wls), at = HOSTS[c.id];
        // no UDP through the channel, on any panel so far: the card says what that means
        this.tipLast = { ...v.tip, flag: wlFlag(c), title: wlName(c), host: at?.host ?? '—', ip: at?.ips[0] ?? '—', noUdp: true };
      } else if (tipRow) this.tipLast = tipRow.tipD;
      // a row that went away under the pointer (its subscription removed, the list redrawn) never says "pointer left":
      // without this its card stayed on screen, empty
      else if (!wlTip) v.tipC = '';
      v.tip = this.tipLast ?? v.rows[0]?.tipD ?? { pl: [] };
      // the Auto row carries the best number of the list (the design keys it to its sample node "de")
      v.sigCls.de = bestAll === Infinity ? 'nov' : quality(bestAll);
      v.msTxt.de = bestAll === Infinity ? '—' : String(bestAll);
      // the bar under the button: the node and protocol in use, or the ones a press would connect to
      // Auto connects to the server that answers quickest: the bar shows the one the numbers point to
      const quick = (n: Node) => Math.min(...n.entries.map((e) => pings[e.s.id] || Infinity));
      const quickest = nodes.reduce<Node | undefined>((a, n) => (quick(n) < (a ? quick(a) : Infinity) ? n : a), undefined);
      const node = (on && nodes.find((n) => n.entries.some((e) => inUse(e)))) || nodes.find((n) => has(n, sel)) || quickest || nodes[0];
      if (node && !wlSel) {
        // (the plain path first in the list: Auto does not choose a relay or a WARP exit when a plain path exists)
        const entry = (on && node.entries.find((e) => inUse(e))) || node.entries.find((e) => e.s.id === sel) || node.entries[0];
        const picked = this.st().prof === 'h2' && sel !== 'auto';
        Object.assign(v.cur, {
          country: node.name, suf: sufOf(node), title: node.name, flag: node.flag, fam: entry.fam, label: entry.label,
          isH2: entry.fam === 'h2', isAwg: entry.fam === 'awg', isVless: entry.fam === 'vless', isTt: entry.fam === 'tt',
          // the design says "direct" after the dot; a node reached through another says so in the subscription's words
          srvSub: viaOf(node) ? String(v.cur.srvSub).split(' · ')[0] + ' · ' + viaOf(node) : v.cur.srvSub,
        });
        if (!on || !this.traffic) v.msTxt.cur = v.cur.ms = '—';
        Object.assign(v, {
          profs: node.entries.map((e) => ({
            fam: e.fam, label: through(e.s) ? e.label.replace('relay', through(e.s)) : e.label, full: (through(e.s) ? e.full.replace('relay', through(e.s)) : e.full) + (e.s.insecure ? ' · ' + w.noCertFull : ''), isH2: e.fam === 'h2', isVless: e.fam === 'vless', isAwg: e.fam === 'awg', isTt: e.fam === 'tt',
            cls: picked && e.s.id === sel ? 'on' : '', on: picked && e.s.id === sel ? 'true' : 'false', pick: () => this.choose(e.s.id, true),
          })),
          profAuto: !picked, poAutoCls: picked ? '' : 'on',
          pickProfAuto: () => this.choose(sel === 'auto' ? 'auto' : node.entries[0].s.id),
        });
      }

      if (v.wl) this.wlVals(v, wls, wlSel, on);

      // ---- the add sheet: the design's "from a file" variant is the basic mode's confirm
      const p = this.pending;
      if (v.ad.isCheck) v.ad.host = /^https:\/\/[^\s]+$/.test(this.lastText) && URL.canParse(this.lastText) ? new URL(this.lastText).host : ''; // the host only: no user, password or query
      if (v.ad.isConfirm && p) {
        const link = p.sub.kind !== 'awg'; // the design's "file on this PC" wording is for a config file only
        Object.assign(v.ad, {
          name: p.sub.name, host: link ? p.sub.host : v.ad.host, srcT: link ? w.link : v.ad.srcT, srcI: link ? 'link' : v.ad.srcI,
          f1: String(nodesOf(p.sub.servers).length), f2: String(new Set(p.sub.servers.map((n) => n.protocol)).size),
          goT: w.add(w.servers(nodesOf(p.sub.servers).length)),
          go: () => {
            this.setState({ add: 'check' });
            rpc<Sub>('subs.add', { text: p.text }).then(
              // the list may have arrived before this answer: re-derive the screen for the new choice
              (added) => {
                this.pending = null;
                this.adding = false;
                // with the list asked again: this answer can come before the list that has the new subscription
                this.setState({ add: 'none', liveSub: added.id, sel: 'auto' }, () => rpc<{ subs: Sub[] }>('subs.list').then((r) => this.applySubs(r.subs), () => {}));
              },
              (err) => this.addFailed(err),
            );
          },
        });
        if (p.sub.expire_unix) Object.assign(v.ad, { f3: w.date(p.sub.expire_unix), f3s: w.validUntil });
      }
      if (v.ad.isErr) {
        if (this.refusal) v.ad.ep = this.refusal;
        const retry = this.st().add === 'offline';
        // "Paste another link" leads to the form, where a link can be typed, pasted or taken from a file
        v.ad.b1Go = () => (retry ? this.startAdd(this.lastText) : this.st().add === 'badlink' ? this.addMode(true) : this.setState({ add: 'none' }));
        v.ad.b2Go = () => this.setState({ add: 'none' });
      }
    }
  } as unknown as typeof DCLogic;
}
