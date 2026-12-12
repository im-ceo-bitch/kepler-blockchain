# Spyder Chain — подготовка постоянной эмиссии SPD (11.12.2026)

## Статус

**OFFLINE CANDIDATE / NO-GO для реальных средств.** Это не выпуск монет, не
запуск mainnet и не доказательство безопасности. Действующий `spider-devnet-1`
остаётся исследовательской сетью; старые балансы не мигрируют автоматически.
Не используйте настоящие приватные ключи в тестовом launcher, CI или чате.

Исходный архив: `kepler-blockchain-main 7.zip`, commit
`f6061420106952c6a08f7363d0957f65c14d709f`, Cargo v0.5.2.

## Аудит исходника

- `src/ledger.rs`: genesis проверяет соответствие распределения declared supply,
  nonce, адреса, суммы; переводы проверяют Ed25519, баланс, nonce, expiry и gas.
  Комиссия идёт в `fee_pool_spd`; политики выплаты этого пула нет.
- `src/tx.rs`: transfer V1 подписывает chain ID, но не genesis hash напрямую.
  Повторное использование chain ID с новым genesis создаёт риск replay.
- `testnet/local_testnet.py`: 1 000 000 SPD выдаются автоматически созданному
  faucet; используется `spider-devnet-1`; tUSD зарегистрирован с нулевым supply.
- `src/main.rs`: публичные детерминированные demo-ключи. Не использовать.
- `src/bft_runtime.rs`, `src/finality_gate.rs`: локальный BFT reactor и
  подтверждённый журнал; наличие кода не доказывает безопасность WAN/Byzantine.
- `gateway/spider_wallet_gateway.py`: подписанный transfer принимает только
  `spider-devnet-1`. Swift bridge / RPC помечают SPD/USDT как не реальные.
- Identity Protocol включается только на экспериментальных chain IDs, не на
  новом кандидате. Потребуется отдельная согласованная миграция/активация.
- `docs/TESTNET_RELEASE_GATES_20261124.md` и `docs/RELEASE_GATE_20261104.md`
  запрещают real-money release до независимых проверок. Нельзя просто поменять
  `real_spd` на `true`.

## Что меняется

1. Новый префикс chain ID `spider-private-spd-v1-` + SHA-256 от домена,
   timestamp и genesis state root. Rust проверяет его при `Ledger::from_genesis`.
   Подписанный transfer V1 таким образом связан с конкретным genesis через
   chain ID, без изменения существующих transfer vectors. Это не защищает от
   fork с идентичным genesis и альтернативным набором валидаторов: отдельно
   закреплять validator-set hash и genesis во всех клиентах, не переиспользовать
   funded keys в репетиционных сетях.
2. Только SPD, 9 decimals, positive fixed supply, точное распределение, нет
   faucet / tUSD / mint RPC. Rust проверяет сохранение supply = balances + fees
   в `apply_transfer`, `make_block_with_identity`, `apply_block` для нового
   префикса. Старые chain IDs не меняются. Никакая политика staking, mint,
   burn, slashing или распределения fee pool не добавлена.
3. Owner и treasury — разные ключи; ровно 4 разных validator public keys с
   равным голосом, отделённых от custody keys. Это проектное решение для
   текущей архитектуры, не утверждение о децентрализации. Treasury должен
   присутствовать среди allocation keys. Owner не получает доступ к treasury
   автоматически; owner здесь только подписант манифеста, не governance роль.
4. Все funded keys, owner и validators подписывают один доменно-разделённый
   binary message (chain ID, genesis hash, validator set hash, owner/treasury).
   Подпись означает владение ключом на момент проверки; не подтверждает
   безопасное хранение, мультиподпись или независимость операторов. Блокируются
   известные repeated-byte demo seeds; это не полный список утечек.
5. `FinalityJournal::open` отклоняет reserved chain ID до независимого release
   review. Нет скрипта обхода, нет включения gateway/mainnet. Старый devnet
   работает по прежней схеме. Offline ledger и verifier не являются живой сетью.

## Подготовка genesis — только на доверенном компьютере

Все суммы целочисленные в атомарных единицах: 1 SPD = 1 000 000 000 atomic.
`u64` ограничивает supply 18 446 744 073.709551615 SPD. Если утверждённый supply
больше, нужен отдельный пересмотр числового протокола до выпуска.
Не округлять суммы через float/JS Number. Не утверждать цену/рыночную стоимость.

```bash
python3 -m pip install -r gateway/requirements-ci.txt
mkdir -p node-data/issuance
chmod 700 node-data/issuance
cp testnet/private-spd-spec.example.json node-data/issuance/spec.json
# Вручную заполнить spec.json: timestamp_ms, total_supply_atomic, полный
# owner/treasury/validator public key hex, точные allocations.
python3 testnet/private_spd.py prepare \
  --spec node-data/issuance/spec.json --out node-data/issuance/candidate.json
```

Шаблон специально невалиден, нет произвольного объёма эмиссии и случайных
funded keys. `prepare` не перезаписывает существующий файл. Сохранить
`candidate.json` в нескольких проверенных копиях. Каждый участник на своём
защищённом signer подписывает **байты** декодированного `proof_message_hex`
(не текст hex, не JSON, не transfer). Не передавать приватные ключи. Собрать
`proofs.json` как JSON object: key = полный Ed25519 public key lowercase hex,
value = подпись 64 bytes lowercase hex. Встроенной кнопки в Root/Wallet для
этого нового signing domain ещё нет; нужен отдельный UI/SDK или проверенный
внешний signer. Не импортировать реальные seed в пример/CLI ради подписи.

```bash
python3 testnet/private_spd.py verify \
  --candidate node-data/issuance/candidate.json --proofs node-data/issuance/proofs.json
cargo run --locked --bin spider-issuance-check -- \
  node-data/issuance/candidate.json node-data/issuance/proofs.json
```

Обе проверки обязательны. Даже `candidate_verified=true` означает лишь
валидность офлайн-кандидата; `live_issuance_authorized=false` неизменно.

## Запуск сегодня: только закрытая репетиция без реальной стоимости

```bash
bash testnet/verify.sh
```

Эта команда проверяет baseline, Python, модели, Rust и запускает четырёхузловую
репетицию со случайными тестовыми ключами, переводами и рестартом. Также
запускает новый Python/Rust cross-language gate с одноразовыми ключами.
Не использовать эту репетицию как постоянный genesis и не переносить faucet.

## До реальной эмиссии — обязательные условия

- Rust compile/test/Clippy, cross-language gate, four-node acceptance, fault
  injection, остановка/рестарт, partition 2+2, восстановление WAL и сверка roots.
- Проверка собственного BFT на конкурирующие предложения, Byzantine schedules,
  catch-up, corruption recovery; независимый аудит, воспроизводимые сборки.
- Независимые защищённые операторы, authenticated transport, key custody,
  backup/restore и мониторинг. Нельзя представлять четыре процесса на одном
  хосте как четыре независимых оператора.
- Root/Wallet: pinned chain/genesis/set, корректный режим подписи, независимые
  сертификаты, отдельные сети/ключи, работа с целыми суммами. Gateway: отдельный
  новый контракт, authentication, rate limiting, storage; не менять флаг real.
- Политика treasury (желательно multisig), fee pool, распределение и governance;
  утверждённые параметры tokenomics, правовая оценка до обращения монет.
- Подтверждённый freeze genesis и только затем отдельный release review для
  снятия блокировки сертификации. Никаких reset/rollback без публичной и
  заранее утверждённой процедуры; сейчас такой механизм не готов.

## Проверки этой поставки

Python 25 testnet tests, включая 7 новых private SPD tests: PASS.
Baseline SHA-256: PASS (52 файла, манифесты не изменены).
Rust toolchain отсутствует в среде подготовки: cargo fmt/check/test/clippy и
cross-language binary gate, нативная сеть не выполнялись. ZIP installer
проверяет staged Rust tree; он не запускает весь `testnet/verify.sh` автоматически.
Проверку verify.sh надо запустить отдельно на доверенном Linux-хосте.

ZIP `spider-update.zip` содержит только исходники, документацию и шаблон,
без `.github`, без секретов, без внешней папки, без генерированных genesis.

## Native prepare CLI (Stage 04)

After verified installation and Cargo resolution, use `cargo build --locked --release --bin spider-issuance-check` then `target/release/spider-issuance-check prepare --spec SPEC --out NEW_CANDIDATE [--mainnet]`. The output format is identical to the Python reference; sign the exact possession proof message with separate externally controlled custody/validator keys, then run the existing `spider-issuance-check CANDIDATE PROOFS`. The command is offline and refuses overwrite. The candidate is never a live issuance authorization. Existing Python examples are retained as independent reference workflows.
