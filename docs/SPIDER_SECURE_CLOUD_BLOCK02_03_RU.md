# Spider Secure Cloud 1.0 — Blocks 01–03

Инженерный кандидат для **kepler-blockchain**. Основа: предоставленные ZIP kepler-blockchain-main 2 и kepler-spider-main. Патч накопительный, содержит два файла BLOCK 01. Не меняет ни Rust/Swift-код, ни Cargo.lock, ни genesis/consensus, ни UI, ни протоколы. Не переносит живое состояние. BLOCK 04/05 и release gates существующего Messenger остаются обязательными. Один VPS — пилот, не независимые валидаторы, relay/mailbox или production acceptance. Бюджет 2 vCPU/4 GB/40 GB x86_64 Ubuntu 24.04 — гипотеза, требуется измерение всех процессов. Никакого `init` для действующего состояния.

## 1. Установка патча в GitHub

1. В **закрытый kepler-blockchain** загрузить основной архив под именем `spider-update.zip` в корень. Существующий Spider Chain — ZIP Installer компилирует/тестирует staged tree и применяет её при успехе. Не включать `.github` в архив: installer запрещает эти пути. Он также может выполнить rustfmt над уже существующим кодом — поведение исходного installer, не часть данного патча.
2. Отдельный предоставленный `spider-cloud-candidate.yml` вручную добавить в `.github/workflows/spider-cloud-candidate.yml` в том же репозитории. Ни один существующий workflow не заменяется. Workflow только `workflow_dispatch` на main, не запускает TestFlight и не публикует на VPS.
3. Если Messenger закрыт, создать fine-grained GitHub token только Contents: Read для kepler-spider, сохранить в Actions secret **SPIDER_MESSENGER_READ_TOKEN** в kepler-blockchain. Не помещать значение в код/чат/логи/VPS. Workflow предполагает оба репозитория у одного владельца и имя `kepler-spider`; если отличается — изменить поле repository вручную. Использовать доверенные GitHub runners и проверить зафиксированные SHA actions. Runner видит исходники; политика защиты от VPS не равна защите от CI provider.
4. Запустить Actions → Spider Secure Cloud — unsigned Linux candidate → Run workflow. Ввести фактический проверенный полный commit SHA Messenger и sequence (первый новый релиз 1). Дождаться фактического статуса workflow, не обходить ошибки. После успеха скачать artifact `spider-unsigned-1` (архив + baseline report). Отдельный офлайн ключ подписи не является GitHub secret.

Альтернатива — доверенный Linux x86_64 компьютер или собственный runner. В обоих чистых git checkout на зафиксированных commit:

```sh
# Rust stable, C toolchain, Python 3.11+, binutils, nginx, OpenSSL 3
python3 -m venv /private/build-venv
. /private/build-venv/bin/activate
pip install -r /private/kepler-blockchain/gateway/requirements-ci.txt
bash /private/kepler-blockchain/tools/spider_cloud_build.sh \
  /private/kepler-blockchain /private/kepler-spider /private/new-candidate 1
```

Baseline запускает существующие Python проверки, locked Rust tests/build для пяти бинарников. Стриппинг, remap path prefixes и ELF-проверки без изменения исходников. Не гарантируется отсутствие всех строк исходных путей, встроенных алгоритмов, сообщений об ошибках или обратной разработки. Lockfiles и зафиксированные Git revisions проверяются; это не доказательство бит-в-бит воспроизводимости или отсутствия уязвимостей. Перед подписью отдельно провести проверку advisories (например `cargo audit --file Cargo.lock` в chain, соответствующий lockfile в Messenger, доверенная установленная версия cargo-audit), review лицензий и зависимостей. Не считать отсутствие сканера успешным результатом. Проверить содержимое artifact, отчёт, source revisions, результаты тестов и происхождение CI. Внешние Rust зависимости и актуальная база advisories требуют сети на builder, не VPS.

## 2. Офлайн подпись (BLOCK 02)

В доверенной Linux-среде с OpenSSL 3, отдельно от CI и VPS. Создать релизный ключ **один раз**, с парольной защитой. Это не genesis/root/user identity key.

```sh
umask 077
openssl genpkey -algorithm ED25519 -aes-256-cbc -out release.private.pem
openssl pkey -in release.private.pem -pubout -out release.pub.pem
python3 tools/spider_cloud_release.py fingerprint --public-key release.pub.pem
python3 tools/spider_cloud_release.py sign --archive spider-runtime.tar.gz \
  --key release.private.pem --signature spider-runtime.sig
python3 tools/spider_cloud_release.py verify --archive spider-runtime.tar.gz \
  --signature spider-runtime.sig --public-key release.pub.pem --fingerprint "$REVIEWED_FINGERPRINT"
```

Сохранить приватный ключ и пароль отдельно, защищённая офлайн резервная копия; fingerprint закрепить независимым каналом. На сервере только public key. Ed25519 подписывает весь архив, включая манифест и хеши всех файлов. Подписывать только проверенную сборку. Подпись не подтверждает корректность исходников или отсутствие вредоносного кода в доверенной сборке. Ротация ключа — отдельная контролируемая церемония, автоматической замены pin нет. Root/user keys не входят в CI или runtime package. У рабочих validator/node/relay/mailbox ключей и APNs-сертификата свои отдельные приватные runtime-файлы, которые необходимы процессам на VPS; они потенциально доступны провайдеру VPS. E2EE и signed identity operations сохраняются без изменения, но реальная криптографическая приёмка — BLOCK 05. Обычный VPS не защищает от гипервизора/root, возможны копирование бинарников, чтение памяти, подмена trust pin и удаление файлов. Confidential Computing — отдельный этап и бюджет.

Runtime allowlist: пять ELF x86_64 (`spider-validator`, `spider-identity-gateway`, `spyder-relay`, `spyder-mailbox`, `spyder-push`), пять unit-файлов, штатный операторский `render-ingress.py`, `manifest.json`. Нет Rust/Swift source tree, `.git`, компилятора, CI-токена, пользовательских БД, runtime keys. Операционные скрипты Python/bash — не исходники движка. Подпись detached, публичный ключ вне пакета. Ограничения 256 MiB compressed, 512 MiB expanded, 256 MiB per file. Если лимит превышен, не обходить без анализа размера.

## 3. VPS (BLOCK 03) — подготовка, не переключение сети

Выбрать fresh Ubuntu 24.04 x86_64 с systemd и публичным IPv4, SSH/console доступом. Установить обновления безопасности и runtime tools:

```sh
sudo apt update
sudo apt upgrade
sudo apt install -y python3 openssl binutils nginx curl ca-certificates ufw gnupg unattended-upgrades
```

Убедиться, что `/usr/bin/curl` поддерживает HTTP2, systemd работает, дисковая ёмкость достаточна. Настроить non-root admin с SSH key; проверить вход во второй SSH-сессии и доступ к console провайдера. `sshd-hardening.conf` — отдельный reviewed drop-in: сохранить как `/etc/ssh/sshd_config.d/00-spider-hardening.conf`, только после проверенного ключевого входа, затем `sudo sshd -t`, проверить effective `sshd -T` (включая Match для admin), reload `ssh` и новый вход. Не отключать доступ наугад. Настроить unattended security updates с контролируемым reboot window. Перед firewall проверить реальные порты и IPv4/IPv6, console доступ; скрипт только для пустого неактивного UFW, иначе ручное объединение. Формат:

```sh
sudo bash firewall.sh "$ADMIN_CIDR" "$SSH_PORT" "$HTTPS_PORT" "$RELAY_PORT" "$MAILBOX_PORT" --confirm-console-access
```

SSH только с конкретной admin сетью, HTTPS публичный, relay TCP+UDP (QUIC), mailbox TCP (если реальные multiaddrs отличаются, вручную согласовать firewall). Не открывать validator/gateway RPC. Провайдерский firewall согласовать. Не добавлять Docker/привилегированные контейнеры: systemd native runtime выбран ради малого RAM. Не копировать репозитории на VPS: через SSH/SCP с предварительно проверенным host key передать только проверенные ops helpers (`host.sh`, `firewall.sh`, `health.sh`, `backup.sh`, `sshd-hardening.conf`, `spider_cloud_release.py`), public key, подписанный runtime и подпись. Root должен установить проверенные admin helpers в root-owned каталог, не выполнять изменяемые сторонним пользователем скрипты. На сервере нет GitHub token или build key. Приватный upload не доступен nginx.

```sh
sudo bash host.sh bootstrap release.pub.pem "$REVIEWED_FINGERPRINT"
sudo python3 -I spider_cloud_release.py stage --archive spider-runtime.tar.gz \
  --signature spider-runtime.sig --fingerprint "$REVIEWED_FINGERPRINT"
sudo bash host.sh select 1 --confirm-stopped
sudo bash host.sh status
```

`stage` использует закреплённый root-owned public key, проверяет подпись до извлечения, проверяет хеши, ELF и строгий allowlist, запрещает дубликаты, symlink/special file, traversal, downgrade относительно сохранённых releases. Staging в root-only temp, rename в `/opt/spider-cloud/releases/1`. `select` устанавливает systemd units и атомарно переключает symlink `/opt/spider-cloud/current`; не запускает и не включает их. Блокирует выбор при active services/approval marker. Удаление root-ом истории releases может обойти anti-rollback; не удалять историю без контролируемого журнала. Нет auto-deploy на живой сервер в этом патче: безопасная автоматизация сборки и ручное подписанное staging/selection; автоматическое включение отложено до проверки состояния в BLOCK 04. При неудачном релизе не откатывать БД и код автоматически.

### Runtime layout для BLOCK 04 (не создавать новые ключи и не запускать сейчас)

- `/etc/spider-cloud/validator-{0,1,2,3}.json`: existing configs с точным существующим genesis, membership, private key, loopback ports; изменить только подтверждённые файловые пути на `/var/lib/spider-cloud/validator-N`; владелец соответствующий `spider-vN`, 0600. Каждый валидатор отдельный service user и state directory 0700. `wallet_devnet_live` и остальные параметры проверить по исходному live instance; нельзя ослаблять loopback. Не заменять конфигурации примерами.
- `/etc/spider-cloud/gateway.token` (existing token, 0600, spider-gateway) и root-owned `gateway.env` с числовыми `GATEWAY_PORT`, `READ_PORT`, `SUBMIT_PORT` — текущие реальные порты, не произвольные новые.
- `/etc/spider-cloud/relay.env`: root-owned `LISTEN_TCP`, `PUBLIC_TCP`, `LISTEN_QUIC` с корректными существующими/пересогласованными multiaddrs. `relay/key.protobuf` в state path, private 0600. Нативный relay и mailbox не HTTP proxy. `/etc/spider-cloud/mailbox.env`: `LISTEN_ADDRESS`; `mailbox/mailbox.sqlite`, `key.protobuf`, `admission.hex` — existing migrated files, SQLite WAL/SHM согласованно обработать при остановке всех писателей.
- `/etc/spider-cloud/push.json`: прежняя схема `environment`, `topic`, `certificate`, `mailbox_db`, `state_db`, `routes`; private 0600, APNs cert в `/var/lib/spider-cloud/push` private 0600. Push опциональный и не запускается до реального APNs test. Текущий Rust требует 0600 mailbox DB и читает SQLite: worker и mailbox имеют общий UID; mount isolation закрывает ключи/admission в push и push-конфиг/state в mailbox, но это не строгая изоляция одинаковых UID. Read-only mailbox bind и WAL совместимость проверить на целевом Linux с живой SQLite; при проблеме не ослаблять разрешения вслепую. Не обещать независимую security boundary этих двух процессов.
- Все units требуют root-controlled `/etc/spider-cloud/migration-approved` (отсутствует по умолчанию). BLOCK 04 должен проверить данные, владельцев/права, root marker и физическое fencing прежних валидаторов перед запуском. Не создавать marker сейчас.
- Unit Restart=on-failure, bounded retries, resource limits, no capabilities, no core dumps, private tmp/devices, filesystem restrictions, internal gateway/validator loopback firewall. MemoryHigh/Max — стартовые ограничения; измерить и адаптировать без OOM restart loop. `host.sh status` и `health.sh pilot` или `pilot-with-push` — базовая локальная диагностика, без чтения секретов. Централизованные alerts, длительные нагрузочные тесты и real liveness отдельно. Логи journald ограничить по retention/disk, не публиковать; провести аудит actual logs, не утверждать отсутствие всех чувствительных строк.

### DNS и HTTPS

Cloudflare только DNS (DNS-only по умолчанию), HTTPS на nginx с действительным сертификатом; не возвращать старый Cloudflare Worker chat backend. Cloudflare proxy не включать без проверки origin trust, IP-based rate limiting, клиентских pins и protocol support. Прямые TCP/QUIC multiaddrs отдельно. Не использовать несколько DNS aliases одного VPS как независимые origins. Штатный подписанный `/opt/spider-cloud/current/ops/render-ingress.py` формирует ограниченный ingress для существующих endpoints, с токеном в закрытом include. Не открывать финансовые/внутренние RPC. Операторские TLS ключи/сертификат и nginx private include хранить в `/etc/spider-cloud` (регулярные файлы, не symlink); публичный signed Directory в отдельной root-owned папке `/var/lib/spider-cloud/directory`, только публичные записи. Пример вызова описан в `docs/MESSENGER_NETWORK_INTEGRATION_1_RU.md`; использовать фактические параметры. `nginx -t` перед reload, не выводить `nginx -T` в CI. DNS/TLS фактически не настроены. Обеспечить безопасное обновление сертификата и backup private include. Не запускать public traffic до BLOCK 04/05.

## 4. Backup & recovery

Отдельный backup encryption key (OpenPGP) создать на доверенном офлайн компьютере, экспортировать только public key. На VPS root создать `/root/spider-backup-public` mode 0700 и импортировать public key: `gpg --homedir /root/spider-backup-public --import backup.pub.asc`. Независимо сверить fingerprint (40 hex), не импортировать secret key. Ключ резервной копии отличается от релизного и validator keys. На сервере backup writer не может расшифровать копии, но обычный VPS видит открытые runtime данные до шифрования.

```sh
# Только согласованная остановка всех writers (включая сторонние), без split brain
sudo bash backup.sh /private-backup/spider-state.gpg "$BACKUP_FINGERPRINT" --confirm-all-writers-stopped
# Передать зашифрованный файл за пределы VPS; проверить полученный hash по отдельному каналу.
# На доверенном компьютере, на зашифрованном диске:
python3 tools/spider_cloud_restore.py --archive spider-state.gpg \
  --keyring /private/offline-backup-keyring --output /private/recovery-staging
```

Backup scope `/etc/spider-cloud`, `/var/lib/spider-cloud` (включая закрытые ingress/TLS-файлы, если размещены по указанному стандарту). Не включает внешние файлы, signing/root keys, SSH, recovery keyring. Сохранить separately inventory, signed releases, configuration outside these paths. Шифрование/дешифрование с проверкой GPG integrity, извлечение только в новый приватный staging с проверкой путей, размера и типов. Содержимое бэкапа не аутентифицирует автора (публичным ключом может зашифровать любой); сверять отдельный trusted backup hash, genesis, финализированное состояние и validator set. Recovery не восстанавливает UID и не запускает узлы: восстановление owner/mode, reconciliation и fenced cutover — BLOCK 04. Не хранить копии только на VPS. Автоматический online backup и расписание с внешним хранилищем не включены: пока неизвестна реальная схема писателей и consistency. Cold backup не останавливает production автоматически. Это преднамеренная защита от аварии.

## 5. Статус проверок и границы

В локальной среде: 147 Python-тестов исходного blockchain; 11+10 Python-тестов Messenger provisioning/inventory, mailbox SQL и 770 source integrity checks; 15 новых тестов release/restore на синтетических ELF (реальные OpenSSL Ed25519, strip, SHA-256, tamper rejection, temporary root staging, GPG fixture recovery). `systemd-analyze verify` пяти unit-файлов с подстановкой `/usr/bin/true` вместо недоступных Rust binaries — exit 0; shell syntax и YAML parse. Не использовались live keys, реальные пользовательские данные, настоящий VPS. Cargo/rustc отсутствуют, workflow не запускался, Rust Linux build, systemd runtime sandbox/cgroups, nginx публичный TLS, UFW/SSH реальные изменения, ресурсы, backup реальной БД, APNs/E2EE/пользовательская приёмка не проверены. Не считать Blocks 02/03 production-ready, пока эти проверки не пройдены. Архив — инженерные инструменты и конфигурации, не готовые Rust binary artifacts.
