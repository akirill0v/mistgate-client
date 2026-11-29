# Установка и сборка Mistgate на macOS (Apple Silicon)

Подробная инструкция по локальной сборке, установке, проверке, обновлению и удалению клиента Mistgate на macOS (`arm64`).

> [!IMPORTANT]
> Это локальная **неподписанная** сборка для Apple Silicon (`arm64`). У неё нет подписи Apple Developer ID, нотаризации, установщика `.dmg` и автообновления в приложении. Не устанавливайте неподписанные бинарники из непроверенных источников.

---

## 1. Архитектура и модель безопасности

На macOS Mistgate разделён на два процесса:

1. **Системный демон `com.mistgate.clientd`** (`/Library/PrivilegedHelperTools/com.mistgate.clientd`) — запускается через `launchd` от `root`, поднимает `utun`, настраивает маршруты и supplemental DNS, хранит зашифрованные подписки в `/Library/Application Support/Mistgate` (ключ шифрования — в связке ключей `System`).
2. **Оконный интерфейс `Mistgate.app`** — запускается от обычного пользователя без `root`-прав и общается с демоном по Unix-сокету `/Library/Application Support/MistgateIPC/mistgate.sock`.

Перед любыми запросами обе стороны проверяют права:
- демон проверяет UID вызывающего процесса через ядро и сверяет его со списком `/Library/Application Support/Mistgate/allowed-uids.json` (автоматически никто не добавляется — UID вносится командой `allow-uid`);
- UI проверяет, что сокет принадлежит `root` (`UID 0`), а каталог `/Library/Application Support/MistgateIPC` защищён от записи другими пользователями.

---

## 2. Что работает и какие есть ограничения

### Поддерживается
- **Все 4 протокола:** Hysteria2, AmneziaWG, VLESS и TrustTunnel.
- **Туннель и маршрутизация:** `utun` с общим netstack, физически привязанный uplink (`IP_BOUND_IF` / `IPV6_BOUND_IF`) и набор маршрутов `captureRoutes` (16 префиксов IPv4/IPv6 без `0.0.0.0/1` и `::/1`, чтобы не ломать fallback-маршрутизацию XNU).
- **DNS:** supplemental DNS на `utun` через `scutil`, автоматический откат при отключении или смене сети.
- **Проверка сети (диагностика):** измерение задержки и проверка профилей с привязкой к физическому интерфейсу.
- **Оболочка macOS:** главное окно, иконка в строке меню (tray) и быстрая панель, системные уведомления, ссылки `mistgate://add?url=...`, автозапуск через `~/Library/LaunchAgents/mistgate.plist`.

### Ограничения текущей версии
- **Нет раздельного туннелирования по приложениям (Per-app split tunneling):** правила для отдельных программ на macOS не реализованы и не применяются.
- **Нет Kill switch:** экспериментальный PF-адаптер не подключён к системному VPN; защищённый режим на macOS недоступен и **не блокирует** трафик при падении или отключении туннеля.
- **Сравнение физического DNS в диагностике** на macOS не выполняется (в отчёте диагностики отображается `unknown`).
- **ACL связки ключей (`System Keychain`) для неподписанного демона:** при замене локальной сборки `com.mistgate.clientd` на другой неподписанный бинарник macOS может не дать новому бинарнику доступ к старому ключу в System Keychain, из-за чего сохранённые подписки станут нечитаемыми. Перед заменой бинарника сохраняйте старую копию демона и каталог данных; не удаляйте ключ вслепую.

---

## 3. Требования для сборки

Проверьте, что вы работаете на Apple Silicon (`uname -m` должно вывести `arm64`) и установлены:

- **Xcode Command Line Tools:**
  ```sh
  xcode-select --install
  ```
- **Go `1.27.4`** (или версия, указанная в `core/go.mod`) — сборка демона на macOS требует `cgo`.
- **Rust и Cargo** (актуальный stable toolchain через `rustup`).
- **Node.js 22+** и **pnpm 10+**.

---

## 4. Сборка приложения и демона

Перейдите в каталог репозитория (для актуальной ветки macOS-порта убедитесь, что вы находитесь в нужном worktree/ветке) и соберите `Mistgate.app`:

```sh
cd ui
pnpm install --frozen-lockfile
export CC="$(xcrun --find clang)"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export LIBRARY_PATH="$SDKROOT/usr/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
pnpm bundle
```

Что делает `pnpm bundle`:
1. `tools/prepare-bundle.mjs` собирает `arm64`-демон `mistgate-clientd` (Go, `CGO_ENABLED=1`) в `ui/src-tauri/bin/mistgate-clientd`.
2. `tools/tauri-bundle.mjs` собирает фронтенд и упаковывает неподписанное приложение `ui/src-tauri/target/release/bundle/macos/Mistgate.app` (внутри него — бинарник UI `Contents/MacOS/mistgate` и ресурс `Contents/Resources/mistgate-clientd`).

> [!NOTE]
> Для быстрой проверки кода перед установкой можно отдельно прогнать тесты и проверки из корня репозитория:
> ```sh
> (cd core && go test ./...)
> (cd ui && pnpm typecheck && pnpm build)
> (cd ui/src-tauri && cargo check --locked)
> ```

---

## 5. Установка и первый запуск

Выполняйте команды **из обычной оболочки пользователя**, который будет открывать GUI (не из-под `sudo -s` / `su`), чтобы `$(id -u)` вычислился как ваш пользовательский UID (обычно `501`), а не `0`.

### Вариант A: установка с копированием `Mistgate.app` в `/Applications` (рекомендуется для повседневного использования)

```sh
# Из каталога ui/
app_src="src-tauri/target/release/bundle/macos/Mistgate.app"
app="/Applications/Mistgate.app"
daemon="/Library/PrivilegedHelperTools/com.mistgate.clientd"

sudo /usr/bin/ditto "$app_src" "$app"
sudo /usr/bin/install -d -o root -g wheel -m 0755 /Library/PrivilegedHelperTools
sudo /usr/bin/install -o root -g wheel -m 0755 "$app/Contents/Resources/mistgate-clientd" "$daemon"
sudo "$daemon" install
sudo "$daemon" allow-uid "$(id -u)"
open "$app"
```

### Вариант B: запуск прямо из каталога сборки (удобно при разработке)

```sh
# Из каталога ui/
app="src-tauri/target/release/bundle/macos/Mistgate.app"
daemon="/Library/PrivilegedHelperTools/com.mistgate.clientd"

sudo /usr/bin/install -d -o root -g wheel -m 0755 /Library/PrivilegedHelperTools
sudo /usr/bin/install -o root -g wheel -m 0755 "$app/Contents/Resources/mistgate-clientd" "$daemon"
sudo "$daemon" install
sudo "$daemon" allow-uid "$(id -u)"
open "$app"
```

> [!TIP]
> Если вы переносите собранный `Mistgate.app` на другой Mac (через архив/AirDrop/браузер), macOS может пометить его атрибутом карантина. При необходимости снимите карантин на целевой машине:
> ```sh
> sudo xattr -dr com.apple.quarantine /Applications/Mistgate.app
> ```

Что делает `sudo "$daemon" install` ([service_darwin.go](../core/cmd/mistgate-clientd/service_darwin.go#L99)):
- проверяет, что бинарник `/Library/PrivilegedHelperTools/com.mistgate.clientd` и его родительские каталоги принадлежат `root` и не доступны на запись посторонним;
- создаёт `/Library/Application Support/Mistgate` (`0700`, `root:wheel`) и `/Library/Application Support/MistgateIPC` (`0755`);
- записывает и проверяет `/Library/LaunchDaemons/com.mistgate.clientd.plist`;
- запускает службу через `launchctl bootstrap system /Library/LaunchDaemons/com.mistgate.clientd.plist`.

---

## 6. Проверка работы после установки

### 1. Служба и IPC-сокет
```sh
sudo /bin/launchctl print system/com.mistgate.clientd
ls -la "/Library/Application Support/MistgateIPC/mistgate.sock"
```
Служба должна быть в состоянии `running`, а сокет — присутствовать в `MistgateIPC`.

### 2. Проверка активного туннеля
Подключитесь через UI (или добавьте подписку / профиль и нажмите «Подключиться»), затем проверьте:
```sh
ifconfig | grep -A4 '^utun'
route -n get 1.1.1.1
route -n get -ifscope en0 1.1.1.1   # замените en0 на ваш физический интерфейс, если используете другой
scutil --dns
```
Ожидаемое поведение:
- `route -n get 1.1.1.1` указывает на `interface: utun*`;
- `route -n get -ifscope en0 1.1.1.1` указывает на физический интерфейс `en0` (через него идёт сам транспортный трафик к VPN-серверу);
- в `scutil --dns` появляется временный ключ `State:/Network/Service/com.mistgate.tunnel.utun*/DNS`.

### 3. Проверка отката после отключения
Нажмите «Отключить» в UI и повторите проверки:
- временные маршруты `utun*` должны исчезнуть;
- ключ `com.mistgate.tunnel.*` в `scutil --dns` должен удалиться;
- `route -n get 1.1.1.1` должен снова указывать на физический интерфейс.

---

## 7. Режим разработки UI и обновление демона

### Запуск UI в dev-режиме (против уже установленного системного демона)
```sh
cd ui
pnpm tauri dev
```
Окно в dev-режиме подключается к тому же сокету `/Library/Application Support/MistgateIPC/mistgate.sock`.

### Обновление после пересборки
Перед заменой демона обязательно отключите VPN и полностью закройте приложение Mistgate (включая иконку в строке меню):

```sh
cd ui
pnpm bundle   # если пересобирали код

app="/Applications/Mistgate.app"   # или src-tauri/target/release/bundle/macos/Mistgate.app
daemon="/Library/PrivilegedHelperTools/com.mistgate.clientd"

sudo "$daemon" uninstall
sudo /usr/bin/ditto "src-tauri/target/release/bundle/macos/Mistgate.app" "$app"   # если используете /Applications
sudo /usr/bin/install -o root -g wheel -m 0755 "$app/Contents/Resources/mistgate-clientd" "$daemon"
sudo "$daemon" install
open "$app"
```

> [!WARNING]
> Из-за отсутствия стабильной подписи кода пересборка `mistgate-clientd` может изменить ACL-идентификатор бинарника в глазах macOS System Keychain, и новый бинарник не сможет расшифровать старый файл подписок. При обновлении тестовой сборки будьте готовы повторно добавить подписку, либо предварительно сохраните резервную копию старого `com.mistgate.clientd` и `/Library/Application Support/Mistgate`.

---

## 8. Удаление

1. Отключите VPN и закройте приложение Mistgate (через меню трея → «Выход» или `Cmd+Q`).
2. Остановите и удалите системный `launchd`-сервис:
   ```sh
   sudo /Library/PrivilegedHelperTools/com.mistgate.clientd uninstall
   ```
   Эта команда проверяет целостность `/Library/LaunchDaemons/com.mistgate.clientd.plist`, выгружает `system/com.mistgate.clientd` и удаляет только сам `.plist`.
3. Если нужно удалить все файлы приложения, данные и настройки автозапуска:
   ```sh
   rm -rf /Applications/Mistgate.app
   rm -f ~/Library/LaunchAgents/mistgate.plist
   sudo rm -f /Library/PrivilegedHelperTools/com.mistgate.clientd
   sudo rm -rf "/Library/Application Support/Mistgate" "/Library/Application Support/MistgateIPC"
   ```
   *(При желании также можно удалить запись Mistgate из связки ключей `System` через приложение «Связка ключей».)*

---

## 9. Частые проблемы и восстановление

### UI пишет, что служба недоступна (`The Mistgate service is not available` / «Служба не отвечает»)
- Проверьте статус демона: `sudo /bin/launchctl print system/com.mistgate.clientd`.
- Если демон перезапускается с ошибкой (`last exit code = 1`, `state = spawn scheduled`), посмотрите причину в логе запусков:
  ```sh
  sudo cat "/Library/Application Support/Mistgate/crash.log"
  ```
  (или временно остановите `launchd`-службу и запустите `sudo /Library/PrivilegedHelperTools/com.mistgate.clientd run -data "/Library/Application Support/Mistgate"` в терминале, чтобы увидеть вывод напрямую).
- Если в ошибке указан `OSStatus -25308` / `-25293` (несоответствие ACL записи в `System.keychain` после пересборки неподписанного бинарника):
  - **Чистый сброс** (подписку нужно будет добавить заново):
    ```sh
    sudo /Library/PrivilegedHelperTools/com.mistgate.clientd uninstall
    sudo security delete-generic-password -s "com.mistgate.client.subscriptions" -a "aes-256-v1" /Library/Keychains/System.keychain
    sudo rm -f "/Library/Application Support/Mistgate/subscriptions.bin"
    sudo /Library/PrivilegedHelperTools/com.mistgate.clientd install
    ```
  - **Сохранить старую подписку**: откройте «Связку ключей» → `Система` → `com.mistgate.client.subscriptions` → вкладка «Доступ», добавьте новый `/Library/PrivilegedHelperTools/com.mistgate.clientd` и выполните `sudo /bin/launchctl kickstart -k system/com.mistgate.clientd`.
- Проверьте, что ваш UID добавлен в список разрешённых:
  ```sh
  id -u
  sudo cat "/Library/Application Support/Mistgate/allowed-uids.json"
  ```
  Если вашего UID там нет (или вы случайно запустили `allow-uid` из root-оболочки и добавили `0`), выполните из своей обычной пользовательской оболочки:
  ```sh
  sudo /Library/PrivilegedHelperTools/com.mistgate.clientd allow-uid "$(id -u)"
  ```

### Ошибка подключения из-за конфликта маршрутов (`route ... already exists`)
- Отключите другие активные VPN-клиенты (например, Netlane, WireGuard, OpenVPN, Tunnelblick и др.) — особенно если они оставили маршруты `0.0.0.0/1` или `::/1`.
- Если сторонний клиент уже выключен, но маршруты зависли, проверьте `netstat -rn -f inet` и `netstat -rn -f inet6`.

### Ошибка `launchctl bootstrap` или `bootout` при установке/удалении
- При сбое `bootstrap` проверенный plist сохраняется в `/Library/LaunchDaemons/com.mistgate.clientd.plist`. Проверьте состояние через `sudo /bin/launchctl print system/com.mistgate.clientd`, устраните причину и повторите `sudo "$daemon" install`.
- При сбое `bootout` сначала убедитесь, что служба действительно отсутствует в `launchd` (`sudo /bin/launchctl print system/com.mistgate.clientd` возвращает ошибку «Could not find service»), и только после этого выполните:
  ```sh
  sudo /Library/PrivilegedHelperTools/com.mistgate.clientd uninstall --already-unloaded
  ```

### Автозапуск не включается или сообщает о чужом файле
- Mistgate управляет только `~/Library/LaunchAgents/mistgate.plist` и отказывается перезаписывать файл, если не может подтвердить, что он принадлежит Mistgate. Проверьте содержимое `~/Library/LaunchAgents/mistgate.plist` вручную перед удалением или заменой.
