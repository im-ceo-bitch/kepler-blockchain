# Internal Mainnet — M-01 / этап 1 (11.12.2026)

Статус: утверждённая денежная политика, **не активированная сеть**. Это накопительное обновление подготовки; не release, не выпуск и не разрешение на обращение средств. Существующий devnet сохраняется со своими ключами, chain ID и данными. Нельзя переименовывать devnet или переносить его тестовые балансы.

- `docs/MONETARY_POLICY_1.0.json`: единая точная спецификация, суммы в атомарных единицах строками.
- `testnet/monetary_policy.py` и `src/monetary_policy.rs`: точная целочисленная арифметика лимита, 6 аллокаций, 15 годовых бюджетов и округления комиссий. Формулы не являются исполнительным механизмом.
- `testnet/private_spd.py prepare --mainnet`: отдельный offline candidate, ID `spider-mainnet-v1-<hash>`, подписи домена M-01 связывают публичные ключи с порядком аллокаций.
- `src/bin/spider-issuance-check.rs`: независимая проверка кандидата и подписей. `Ledger` проверяет сумму и набор аллокаций; роль казны и порядок подписей проверяет checker.
- На этапе 1 кандидат не может использоваться для транзакций, создания/применения блоков, локального durable storage или certified journal. Это намеренно: счета в candidate ещё НЕ имеют on-chain vesting. Не обходить блокировку.

## Подготовка (на защищённой машине)

Скопировать `testnet/mainnet-spec.example.json` в защищённое место вне репозитория. Указать timestamp_ms только для кандидата; публичные ключи Root, шести фондов и четырёх валидаторов. Никаких seed-фраз или приватных ключей в JSON, Git или чате. Шесть ключей фондов здесь — только кандидаты на будущую custody-архитектуру, не утверждённые адреса или право распоряжения; окончательная казна должна быть multisig, а фонды протокольно заблокированы. Суммы и порядок фондов менять нельзя.

```bash
python3 testnet/private_spd.py prepare --mainnet --spec /secure/spec.json --out /secure/candidate.json
python3 testnet/private_spd.py verify --candidate /secure/candidate.json --proofs /secure/proofs.json
cargo run --locked --bin spider-issuance-check -- /secure/candidate.json /secure/proofs.json
bash testnet/verify.sh
```

`proofs.json` — словарь публичный ключ -> Ed25519 signature hex, подпись именно байтов `proof_message_hex`. Подписывать локально проверенным инструментом и только после проверки всей аллокации. Не запускать candidate даже после успешных подписей. Существующий `verify.sh` проверяет только исследовательскую инфраструктуру и офлайн-кандидатов. Отдельный запуск mainnet ещё не разрешён.

## Следующие обязательные блоки

1. Исполняемый consensus state для cliff/vesting и фондов с multisig; закрепить beneficiaries и правила циркуляции.
2. Эпохи, расчёт годового времени на уровне консенсуса, награды, staking/slashing, fee settlement, cap invariant и replay.
3. Единое версионированное ядро в Root/Node, настройка изолированного окружения, отдельный ключевой контур, immutable genesis, wallet/gateway trust pinning.
4. 4 узла, отказ одного, crash/replay, защита от equivocation, восстановление из подтверждённой истории, независимый аудит и юридическая проверка до продажи.

Округление reference-модели: cumulative budget = floor(reserve * cumulative weights / sum(weights)); годовой бюджет — разница соседних cumulative, итог ровно равен резерву. Для комиссии treasury=floor(fee/10), остаток валидаторам, burn=0. Правила эпох, распределения между валидаторами и выдачи заблокированных фондов не утверждались отдельно; этот документ не выдаёт их за готовые.
