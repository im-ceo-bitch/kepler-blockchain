# Spider Secure Cloud 1.0 — BLOCK 01, Linux baseline

Это дополнение к kepler-blockchain-main, без изменения существующего кода, консенсуса, genesis, workflow или клиентского UI. Не является завершённой Linux-приёмкой, релизом или защитой бинарника. Использует оба репозитория, находящиеся на доверенной машине сборки, **не на VPS**.

## Аудит входных архивов
- Blockchain: `Cargo.toml` spider-chain 0.5.2, Rust 2021, SQLite bundled, rustls/ring, готовый Cargo.lock. Нативные `spider-validator`, `spider-identity-gateway`. `src/bft_runtime.rs` ограничивает валидаторы loopback. `testnet/messenger_names_lab.py` — нулевой SPD names devnet, четыре процесса на одном хосте; не публичный mainnet. Не использовать `init` при переносе существующей сети. `spider-node serve` — исследовательский RPC, не публичный production API.
- Messenger: `modules/spyder-communication/Cargo.toml`, `Cargo.lock`, libp2p TCP/QUIC/Noise и SQLite bundled. `deploy/messenger/build-nodes.sh` уже собирает relay/mailbox/push, systemd units для relay/mailbox уже присутствуют. Push использует `/usr/bin/curl` с HTTP/2 и сертификатом APNs. iOS SwiftUI не переносится на Linux; только серверные компоненты.
- Legacy Cloudflare Worker не является заменой нативных узлов. Nginx ingress из blockchain поддерживает узкий набор identity endpoints; внутренний Bearer-токен нельзя публиковать. P2P TCP/UDP требуют собственного доступного адреса и корректных портов; обычный HTTP proxy не заменяет их.
- `deploy/messenger/inventory.py` требует 2–4 relay и 3–64 mailbox с различными заявленными failure domains и адресами в каждой группе. `docs/MESSENGER_NETWORK_INTEGRATION_1_RU.md` требует два независимых HTTPS proof и directory origin для конфигурации пилота; алиасы одного VPS не независимы. Один VPS — ограниченный пилот/один домен отказа, а не выполнение полной топологии. Не ослаблять проверки, не подменять pins.
- `docs/messenger/block10/release-status.json` сохраняет 17 blocked gates, groups deferred. Документация Final Production Acceptance 04 требует реальную приёмку, в том числе E2EE, APNs, физические iPhone. Не выдавать наличие исходников за готовность.

## Проверка на доверенном Linux
Предпочтительно Ubuntu 24.04 x86_64, Rust stable (репозиторий требует не ниже 1.89 для некоторых операций), Python 3.11+, C toolchain, git, OpenSSL, curl с HTTP/2. Установить Python test dependency из `gateway/requirements-ci.txt` в venv. Lockfiles не менять. При наличии сетевых ограничений или несовместимости Cargo сохранить ошибку и не запускать обновление зависимостей вслепую.

```
python3 tools/spider_cloud_baseline.py --chain "$PWD" --messenger /absolute/kepler-spider-main --output /absolute/private/new-cloud-baseline --build
```

Выходной каталог должен отсутствовать и находиться вне обоих репозиториев, его родитель уже существует. Скрипт запускает существующие Python проверки, целевые Rust тесты и release build пяти бинарников; target directories и логи — отдельно. Сборка может загружать зафиксированные зависимости. Не выполняет развёртывание, не запускает живую сеть, не принимает ключи/снимки БД. Логи хранить приватно. Даже успешный результат не является подтверждением production security или полного Rust/Apple test matrix. Без `--build` выполняется только локальная исходная baseline; код возврата 2 означает Linux-сборка не подтверждена.

## Тесты на переданных ZIP
147 Python tests blockchain PASS; 11 inventory + 10 provision tests PASS; mailbox SQL PASS (не Rust); source integrity 770 SHA-256 entries PASS. Cargo/rustc отсутствовали, реальная Linux release build, нагрузка и перенос состояния не выполнены. Не менять существующие workflows или source snapshot.

## До покупки/переноса
1. Получить успешную Linux baseline на доверенном runner. Для покупки 2 vCPU/4 GB RAM/40 GB диск — только стартовая гипотеза; измерить RSS всех валидаторов и gateway, relay/mailbox/push, диск и нагрузку до переключения. Сборка вне дешёвого VPS.
2. Локально определить действующий chain ID, genesis hash, validator set hash, высоту и hash финализированного блока, путь к state и БД, версии бинарников, конфиг и peer IDs. Передать только публичные метаданные; секреты и данные пользователей не загружать в чат или Git.
3. Определить, какие действующие процессы и независимые узлы реально работают. Если это один MacBook, переносить целостный существующий instance с согласованной остановкой писателей и проверенными зашифрованными резервными копиями; не выполнять init, не запускать одинаковые validator keys на двух активных экземплярах.
4. BLOCK 02 — минимальный signed runtime bundle. Никаких исходников или токенов GitHub на VPS. Нужны также проверенные runtime config и зависимости, а не только ELF. BLOCK 03 — защищённый хост и DNS; BLOCK 04 — миграция; BLOCK 05 — реальные тесты, включая отключение MacBook. Обычный VPS не обеспечивает защиты исполняемого кода от гипервизора.
