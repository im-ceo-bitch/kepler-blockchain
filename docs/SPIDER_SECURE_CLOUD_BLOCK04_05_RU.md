# Spider Secure Cloud 1.0 — Blocks 04–05

## Границы

Обновление для `kepler-blockchain`, накопительное 01–05. Без изменений Rust, Swift, consensus, genesis, пользовательских сценариев и существующих рабочих процессов. Поддерживается **только** существующий layout `testnet/messenger_names_lab.py` (`spider-names-devnet-1`, 4 валидатора с равным весом и нулевым SPD, loopback), один существующий Relay и один существующий Mailbox с Ed25519 libp2p keys, опциональный co-located APNs. Не поддерживается mainnet, другой формат экземпляра, произвольная топология и автоматическое восстановление после частично выполненного cutover. Не запускать `init`, не удалять signer/OWNER, certified/LOCK, votes, locks, timeouts, reactor, не менять ключи/genesis. Неподтверждённые операции, находившиеся только в RAM, могут потребовать повторной клиентской отправки; HTTP 202 не финальность. Другие независимые Relay/Mailbox не переносятся и не отключаются без отдельного плана.

**Один VPS — контролируемый пилот, не публичный distributed production.** Текущий клиент требует настоящие независимые HTTPS-источники и минимум 2 Relay / 3 Mailbox. Нельзя имитировать их DNS-алиасами, клонами одного ключа или снятием preflight. Если других узлов нет, полный пользовательский тест с действующим клиентом остаётся заблокирован. Никакой автоматической миграции внешних узлов, выпуска TestFlight, изменения Cloudflare или покупки VPS. Текущая реализация names lab не разрешает WAN BFT. VPS остаётся единой точкой отказа, а доступ гипервизора к бинарнику/памяти не исключён.

## 1. Первый шаг: сборка

Исправление совместимости ZIP Installer: он запрещает символ `@` в пути. Репозиторный шаблон называется `spider-cloud-validator-template.service`; сборщик помещает его в подписанный runtime как штатный `spider-cloud-validator@.service`. Содержимое unit не менялось. Старый ZIP 01–03 мог быть отклонён по этой причине; использовать именно новый накопительный архив. Если старый файл был установлен вручную, новый сборщик читает только template.

Установить накопительный `spider-update.zip` в корень **kepler-blockchain**. Отдельный `spider-cloud-candidate.yml` положить в `.github/workflows/` вручную; заменяет только ранее подготовленный candidate workflow. Не включать его в ZIP. Запустить workflow по инструкции Blocks 02–03, дождаться реального успешного Rust build и checks, проверить итоговый artifact и SHA исходных ревизий. Не подписывать непроверенный кандидат. Сгенерировать/хранить release-signing key отдельно, stage подписанный binary-only архив, bootstrap/host select. VPS: предварительно Linux x86_64, 2 vCPU, 4 GB RAM, 40+ GB SSD; размер и производительность уточнить по действительному cold snapshot и нагрузке. `systemd` MemoryMax — лимиты, не измеренное потребление. Пакет обновления содержит **операторские Python/shell helpers**, но не требует отправки закрытых Rust/Swift исходников на VPS. На сервер переносить только проверенные helpers в root-owned 0700 каталог, signed runtime, public key и отдельно защищённое состояние. Никаких GitHub tokens/компиляторов на VPS.

## 2. BLOCK 04 — подготовка на MacBook

Требуется Python 3.11+, OpenSSL 3 (на macOS системный LibreSSL может не поддержать нужное чтение Ed25519 PKCS#8; выбрать доверенный OpenSSL 3 в PATH). Все пути ниже назначить из **реального работающего экземпляра**. Использовать приватный каталог на шифрованном диске, без symlink/Hardlink (на macOS предпочтительно канонический `/private/...`, а не `/var/...`). Никогда не добавлять snapshot в Git, облачные публичные папки, ZIP Installer, CI artifacts или чат. Не передавать секретные ключи помощнику.

Пока исходная сеть работает, остановить новые пользовательские операции/перевести в maintenance; дождаться финализации отправленных регистраций. Сохранить публичные pins из доверенной конфигурации клиента и подтвердить их независимо от сервера. Создать кандидат контрольной точки:

```sh
python3 tools/spider_cloud_migrate.py checkpoint \
  --names "$NAMES_INSTANCE" --expected-genesis "$PINNED_GENESIS" \
  --expected-validator-set "$PINNED_VALIDATOR_SET" --output "$PRIVATE/checkpoint.json"
```

Утилита опрашивает четыре локальных RPC, выбирает минимальную общую высоту и сверяет block/identity state roots. Это **кандидат**, не независимая криптографическая проверка. Доверенным Light Node клиентом проверить доказательства по закреплённому набору валидаторов, chain continuity, сохранённую высоту и существующий ID/имя, затем подтвердить `checkpoint.json`. Поля: `chain_id`, `genesis_hash`, `validator_set_hash`, `height`, `latest_hash`, `state_root` (ledger), `identity_state_root` (identity section). Если данные не сходятся, не продолжать. Не заменять pins новыми из непроверенной сети.

Далее корректно остановить **все** исходные writers: supervisor names lab, все четыре валидатора, Gateway, выбранные Relay/Mailbox/APNs, nginx ingress, все provisioners и local writers; отключить launchd/autostart и любой внешний автоматический рестарт. Проверить процессы и listening ports на MacBook, заблокировать внешний ingress. Не просто отключить Wi-Fi. Advisory flock supervisor помогает исключить параллельный supervised run только во время копирования, но не доказывает fencing других машин, ручных процессов или будущих запусков. Оригинальный MacBook и его validator keys остаются fenced после окончания скрипта. Сохранить неизменяемую холодную копию на доверенном зашифрованном диске.

```sh
python3 tools/spider_cloud_migrate.py prepare \
  --names "$NAMES_INSTANCE" --checkpoint "$PRIVATE/checkpoint.json" \
  --relay-key "$OLD_RELAY_KEY" --mailbox-key "$OLD_MAILBOX_KEY" \
  --mailbox-db "$OLD_MAILBOX_DB" --admission "$OLD_MAILBOX_ADMISSION" \
  --relay-listen "$NEW_RELAY_LISTEN_TCP" --relay-public "$NEW_RELAY_PUBLIC_WITH_PEER" \
  --relay-quic "$NEW_RELAY_LISTEN_QUIC" --mailbox-listen "$NEW_MAILBOX_LISTEN_TCP" \
  --output "$PRIVATE/cold-bundle" --confirm-source-fenced
# Если фактически есть работающий APNs на этой же БД, добавить:
# --push-config "$OLD_PRIVATE_PUSH_JSON"
```

Relay public multiaddr содержит прежний Peer ID, слушает тот же TCP/UDP порт (firewall Block 03), Mailbox отдельный TCP port. Не использовать придуманные адреса. Поддерживается штатный protobuf Ed25519 key encoding, из него выводится Peer ID; нельзя создать новый ключ при несовпадении. APNs optional перенос требует реальный существующий state DB и cert, прежние routes; перемещаются только пути, ключи/маршруты остаются неизменными. Не подменять APNs sandbox/production. При отсутствии APNs не заявлять работу уведомлений.

Сохраняются все regular files/dirs валидаторских state trees, включая signer и reactor, а не только история блоков; сверяются source vs copy SHA256, membership, Ed25519 public keys, genesis canonical commitment, common chain continuity и checkpoint по четырём журналам. Скопированная SQLite DB и WAL проверяются integrity/FK и консолидируются **только в копии**. Копирование с работающими writers запрещено. Структурная проверка не заменяет штатный Rust replay всех подписей и исполнения блока. Сохраняется настоящий источник, не создавать данные для прохождения preflight. Утилита печатает SHA256 `manifest.json` — записать независимо в доверенном канале. Ограничение до 30 GiB на tree; потребуются дополнительные staging/free disk. При нехватке диска остановиться, а не удалять журналы.

## 3. Доставка и импорт на VPS

Сначала собрать/проверить/подписать runtime Block 02, настроить SSH, firewall, root-owned ops helpers, выбрать релиз Block 03, закрыть public ingress на время cutover. Проверить host SSH fingerprint у провайдера по независимому каналу. Перенести `cold-bundle` по защищённому SCP/SFTP на private 0700 staging (или зашифрованный транспорт с отдельной доверенной процедурой расшифрования). Отдельный encrypted offline backup и проверка восстановления обязательны. Не публиковать manifest (содержит hashes секретных файлов). Держать минимум пространства для bundle + staging copy + final state; после успешной проверки удалить лишние временные копии с учётом ограничений SSD/снимков провайдера. Не хранить офлайн backup decryption key на VPS.

На VPS root из проверенного root-owned каталога helpers:

```sh
sudo python3 -I spider_cloud_migrate.py verify --bundle "$VPS_PRIVATE_BUNDLE" --manifest-sha256 "$TRUSTED_MANIFEST_SHA256"
sudo python3 -I spider_cloud_migrate.py import --bundle "$VPS_PRIVATE_BUNDLE" --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --confirm-source-fenced
```

Импорт только в пустые state directories после bootstrap и выбора релиза. Точная сверка manifest/inventory, запрет ссылок, существующих файлов и повторного импорта, владельцы service accounts, 0600/0700. Никаких стартов. Межфайловый импорт не полностью атомарен: сбой может оставить частичный импорт, но без approval. При частичном импорте не продолжать, не добавлять marker вручную, сохранить диагностический отчёт, использовать новый чистый VPS/staging после проверки. При восстановлении не переносить `migration-approved` из бэкапа в активную систему без нового проверенного cutover. Вся операция требует доверия к root; compromised root может обходить local checks.

TLS, DNS, публичные signed Directory records — отдельная операторская процедура по `docs/MESSENGER_NETWORK_INTEGRATION_1_RU.md`. Не переносить закрытые данные в directory. Перепубликовать только действительные, ещё не истёкшие device-signed записи штатным `publish-directory.py`, проверяя членство и адреса; не создавать новые private keys. Старые HTTPS URLs/peer pins сохраняются, если это возможно; согласованные новые адреса должны пройти существующий Messenger network preflight и client config update. Не подменять независимые origins. Проверить nginx -t, сертификат, запрет прямого публичного RPC, IP-based rate limits, Cloudflare DNS-only для P2P и по умолчанию для ingress. Самостоятельно не включать DNS proxy для raw TCP/QUIC.

## 4. Переключение и тесты BLOCK 05

На новом VPS, после проверенного импорта и fencing старых процессов, при закрытом публичном ingress и выключенном autostart, запустить:

```sh
sudo python3 -I spider_cloud_cutover.py start --confirm-source-fenced --confirm-private-ingress
# Добавить --with-push только если реальные APNs данные были импортированы и готовы к тесту.
```

Проверяет selected release hashes, Linux ELF, installed units и отсутствие drop-ins, root import record, точные файлы и права; создаёт одноразовую attempted запись и marker. Запускает validators, ждёт replay и совпадения checkpoint RPC всех четырёх, затем gateway/snapshot, Relay/Mailbox (и опциональный Push). При исключении удаляет marker и пытается stop/disable; если stop не подтверждён, немедленно изолировать VPS через console провайдера. Нет автоматического rollback или запуска старой сети. После первой попытки состояние могло измениться: повторный `start` запрещён, нужна ручная проверка актуальной цепочки и controlled recovery. Нельзя откатить signing state к старой копии — даже если состояние БД кажется прежним. В случае reboot после boot enable запускается та же актуальная state, не старый snapshot.

Проверить реальные независимые nodes и клиентский preflight до подачи трафика. В контролируемой среде открыть HTTPS/relay/mailbox только после сетевой проверки. Провести фактический load-smoke на localhost (без пользовательских сообщений):

```sh
sudo python3 -I spider_cloud_cutover.py load --rps 2 --seconds 60 --output /root/spider-read-smoke.json
sudo python3 -I spider_cloud_cutover.py template --output /root/spider-acceptance.json
```

`load` только последовательные read-only запросы, максимум 8 в секунду, не выше текущего gateway лимита при одиночном тесте. Не запускать параллельно с другим тестом или на насыщенном публичном сервере. Выдаёт p95, число запросов, RAM/disk; **не** измеряет пользовательскую ёмкость, доставку сообщений или реальную WAN latency. Любой сбой блокирует итог. Для реального capacity test отдельно измерить CPU, RSS, сеть, throughput/latency двух клиентов и плановую многопользовательскую нагрузку; не экстраполировать из HTTP read smoke. При 4 GB RAM не поднимать memory caps вслепую; если фактическая нагрузка не вмещается, уменьшить scope или повысить тариф.

`template` создаёт пустой checklist с false; изменить только после реального выполнения и записать ссылки/описания доказательств без секретов. Не ставить true на основании unit-тестов. Реальные тесты: MacBook физически выключен, autostart отключён; клиент независимо проверил финальность; существующий Spider ID/имя и повторное подключение; два физических iPhone в разных сетях, сообщения в обе стороны и доставка после offline; E2EE/подмена ключей/identity; реальный TLS/публичные адреса и закрытие внутреннего RPC; Peer ID прежние; backup restore вне VPS; лог-аудит; реальная нагрузка в бюджете; restart с проверкой checkpoint и актуальной высоты; Signal licensing approval; APNs delivery если включён. Дополнительно для публичного релиза проверить independent node inventory и реальные failure domains, а не aliases. Все критерии требуют человеческой/клиентской проверки, не доказаны автоматом.

После controlled restart/recovery теста и актуальной проверки вручную провести наблюдение:

```sh
sudo python3 -I spider_cloud_cutover.py observe --seconds 900 --interval 15 --output /root/spider-observation.json
sudo python3 -I spider_cloud_cutover.py enable --attestation /root/spider-acceptance.json \
  --observation /root/spider-observation.json --confirm-source-fenced --confirm-single-host-pilot
```

`observe` проверяет progression и отсутствие regressions, статус каждого сервиса, рестарты и invocation IDs, RAM/disk. При `enable` требуется не менее 15 минут и 16 samples, свежий отчёт текущего boot/invocations, заполненный операторский checklist, актуальный probe. Это **только boot enable для single-host pilot**. Локальные отчёты не являются криптографическим доказательством внешних тестов; root может подделать их. Для публичного production gate намеренно нет команды обхода independent-node/client release требований. После boot enable физически перезагрузить VPS под контролем оператора, проверить chain, все услуги и повторить тесты; если нет — закрыть ingress. Для maintenance с сохранённым approval остановить writers штатным systemctl, выполнить cold backup Block 03, проверить encrypted offsite recovery, возобновить **только тот же актуальный VPS state**, затем повторить проверки. Не возобновлять на MacBook без нового согласованного обратного переноса актуальной signing state и fencing VPS.

Аварийная остановка:

```sh
sudo python3 -I spider_cloud_cutover.py stop --confirm-stop
```

Удаляет approval, stop/disable всех Spider Cloud services. Это намеренно не reversible one-click restart, требует ручного recovery review. Оригинальный MacBook остаётся fenced. Если остановка не подтверждается, изолировать VPS через console, не активировать старые ключи. Утилиты не редактируют DNS/launchd, не покупают VPS и не меняют приложения. Автоматический мониторинг/alerts и unattended backup schedule пока требуют отдельной настройки реального хоста; не обещать их как выполненные.

## 5. Проверки этого пакета

Новые тесты в `tests/test_spider_cloud_migration.py`: синтетический layout, реальные OpenSSL public keys и SQLite, реальный локальный HTTP mock, импорт в временные каталоги с моками systemd/ownership, проверка fencing/manifest/tampering и fail-closed сценариев. Не содержат реальных приватных данных. Запуск:

```sh
python3 -m unittest discover -s tests -p 'test_spider_cloud_*.py'
```

Rust/Cargo отсутствуют в текущей среде, live VPS не предоставлен, поэтому сборка/реплей Rust, ownership и systemd в реальной среде, реальные сертификаты, APNs, iPhone/E2EE, DNS и нагрузка **не подтверждены**. Нельзя объявлять production release завершённым только по этому ZIP. Блоки 04/05 реализуют инструменты и fail-closed процедуру, выполнение миграции и приёмка остаются отдельным практическим шагом.
