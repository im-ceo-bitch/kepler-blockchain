# Spider Messenger — Block 02 / Spyder Light Node (research candidate)

База: предоставленный spider-chain 0.5.2. Это блок 02 плана Messenger, не старый Block 02 SpiderBFT.

## Что добавлено
- `src/light_node.rs`: единое переносимое ядро на Rust для двух существующих сетей (`spider-devnet-1` V1, `spider-identity-devnet-1` V2). Один экземпляр = одна закреплённая сеть. Проверяет хеш genesis, идентичность сети, хеш и корректность статического validator set, непрерывность высот/parent, timestamp monotonicity, точный `FinalityEvidence::verify_certificate` (proposal, prevote, precommit и view-change), identity operations commitment и формат roots. Не исполняет весь ledger. Снимки проверяются локально по хешу из сертификата. Пакетная проверка атомарна, не более 128 записей / 16 MiB, каждая до 4 MiB.
- Checkpoint включает anchor, высоту, hash, timestamp, balance root и identity root. `resume_trusted` исключительно для ранее сохранённого локального доверенного checkpoint. Не принимать его из RPC. Само ядро не хранит checkpoint, не предотвращает удаление/откат локального хранилища и не доказывает свежесть tip. `require_recent` проверяет политику хоста относительно локальных часов и min_height. Скрытый более новый блок/отзыв остаётся возможен. Нет автоматического выбора форка.
- `verify_device` проверяет наличие и статус устройства, роль и принадлежность ID в аутентифицированном реестре на данной высоте; не является доказательством владения ключом. Для мессенджера потребуется отдельная проверка подписи challenge и привязки prekeys/communication keys, протокол Block 04.
- `BalanceSnapshot` использует ТОЧНЫЙ существующий `SPIDER/STATE/V1` (полный упорядоченный набор assets/accounts/fee_pool), а не выдуманное Merkle-доказательство. Максимум 1 MiB, только nonzero finalized height. Суммы в atomic units. `VerifiedBalances` не десериализуется; результат не является разрешением финансовой операции. `state_root` стал `pub(crate)` без изменения формулы.
- Новый экспорт только на standalone read-only `spider-certified-daemon`: `GET /v1/light/evidence/{height}` и `GET /v1/light/balances/snapshot` (snapshot — JSON-строка, сохранять её байты). Не добавляется в BFT reactor poll loop. Identity proof API остаётся `/v1/identity/evidence/{height}` и `/v1/identity/snapshot` (только identity chain). Existing gateway allowlists не изменены. Нельзя открывать validator ports наружу. Для физических устройств отдельно развернуть независимые read-only replicas/proxy с TLS, авторизацией, лимитами и без логирования контактов. Standalone daemon должен получить подлинные evidence через поддерживаемый импорт/синхронизацию и отдельный journal; не открывать рабочий journal валидатора одновременно.
- Rust tests: signed register/enroll/recovery, tampering, replay, insufficient and duplicate quorum, wrong genesis/set, stale/future state, atomic batch, wrong role, revocation, authenticated SPD and absent account, independent fixture.
- `tools/messenger_light_fixture.py` / `test-vectors/messenger-light-v1.json`: независимый Python SHA-256/Ed25519 test vector. Фиксированные ключи публичные, только для тестов.

## Не изменено
Consensus, validator membership, block hash rules, chain IDs, balances, gas, emission, identity operations, production config, CI workflows, existing routes. Активная сеть НЕ мигрирована. Не использовать этот patch как обновление существующих validator databases или как mainnet-ready release. Не копировать wallet ZIP в blockchain repo.

## Проверка перед принятием
На машине с актуальным stable Rust (поддержка std File::try_lock, как в исходном проекте):
```
cargo fmt --all
cargo test --locked --test messenger_light_node
cargo test --locked --all-targets
cargo clippy --locked --all-targets
python3 tools/messenger_light_fixture.py test-vectors/messenger-light-v1.json --check
```
Python fixture требует cryptography. На данной машине Rust/rustfmt/cargo отсутствуют и сеть недоступна для установки. Rust tests не выполнены, форматирование не сертифицировано. Сгенерированный fixture проверен Python; это не выполнение Rust. До мержа проверить исходный lockfile/зависимости на CI. Нельзя заявлять готовность production до тестов, внешнего аудита и интеграции.

## Блокирующие зависимости, перенесены в acceptance
- У действующего chain v0.5.2 нет переходов validator sets / epoch proof. Пока смена набора валидаторов отклоняется; coordinated migration — отдельный protocol upgrade. Без независимых операторов отсутствует гарантия децентрализации.
- Нет compact inclusion/non-membership proofs для identity/financial state. Full snapshots ограничены размером, не масштабируются на массовое использование; нужен versioned consensus upgrade с новым state commitment, миграцией и negative tests. Не маскировать это как готовую Merkle-проверку.
- Identity только в отдельной zero-SPD lab network. Не переносить identity/devnet funds автоматически и не связывать seed с messenger secrets. Новый SNS потребует согласованного consensus schema, zero-fee semantics и anti-spam. `.spyder` пока не реализован.
- Host sync: независимые read-only peers, bounded downloads, peer fallback, cancellation/backoff, protected checkpoint store с anti-rollback/high-water, policy trusted clock, background/energy and secure activation remain pending. FFI does not create any storage or network connections. No UI integration yet.
- Production acceptance: real four-validator process tests, corrupted/old/future snapshots, independent peer withholding/rollback, iOS physical-device compile/link and trust storage, low-memory and performance, supply chain/license review. Old messenger remains active until full replacement is ready; no hidden fallback in the new engine.
