# Spider Messenger Network Integration 1.0 — пилот

## Область

Патч для **kepler-blockchain**, не для репозитория Messenger. Основа — переданный архив `kepler-blockchain-main 2.zip`. Не изменяет консенсус, экономику SPD, Cargo, действующий genesis, старый identity lab или GitHub workflows. Создаёт отдельный инструмент names lab (`spider-names-devnet-1`) с нулевым тестовым предложением SPD и четырьмя независимыми процессами на одном сервере. Это **не децентрализованная production-сеть**: текущий `src/bft_runtime.rs` запрещает нелокальные адреса валидаторов. Нельзя просто убрать это ограничение. Миграция действующих ID/имён или переключение Mainnet не выполняется.

## 1. Сборка и запуск пилота

На доверенном Linux-сервере из корня обновлённого репозитория, под отдельным непривилегированным пользователем:

```sh
python3 -m pip install -r gateway/requirements-ci.txt
cargo build --locked --release --bin spider-validator --bin spider-identity-gateway
python3 testnet/messenger_names_lab.py init /absolute/private/spider-names --base-port 29400
python3 testnet/messenger_names_lab.py check /absolute/private/spider-names
python3 testnet/messenger_names_lab.py run /absolute/private/spider-names
```

Укажите реально существующий путь с доступным родительским каталогом. `init` только один раз для новой папки. Повторное создание поверх существующей папки отклоняется. `run` — foreground supervisor, для постоянной работы нужен управляемый сервис/супервизор. На одном хосте порты 29400–29403 (BFT), 29410–29413 (submit), 29420–29423 (read) и 29430 (gateway) остаются loopback. Проверьте отсутствие конфликтов. `network.json` содержит публичные pins; `private/` содержит ключи валидаторов и токен — **никогда не публиковать** и не добавлять в ZIP/репозиторий. Резервирование этих секретов — отдельная операторская задача. До использования зафиксируйте и независимо сверьте публичный genesis и validator set hash. Не перегенерируйте их после регистрации тестовых ID.

В другой сессии на сервере локально проверьте авторизованный `/v1/status` и состояние `/v1/identity/snapshot` через штатный gateway. Не выводите токен в лог/чат. Убедитесь, что высота растёт и chain ID совпадает, затем отдельно проверьте сертификаты через Light Node. HTTP 202 означает принятие в локальную очередь, не финальность.

## 2. HTTPS для клиента iOS

Нужны собственный DNS hostname, действительный TLS-сертификат и nginx. Установите сертификат и ключ в защищённых операторских файлах; генератор запрещает символические ссылки (для Let's Encrypt используйте защищённые копии с управляемым обновлением). Создайте отдельную папку только для публичных записей Directory, доступную nginx на чтение; nginx не должен иметь разрешения на запись. Не размещайте здесь `private/` или данные валидаторов.

```sh
python3 deploy/messenger/render-ingress.py \
  --host "$MESSENGER_HOST" --gateway-port 29430 \
  --certificate "$TLS_CERT" --key "$TLS_KEY" \
  --directory-root "$DIRECTORY_ROOT" \
  --token-file /absolute/private/spider-names/private/gateway.token \
  --output "$PRIVATE_NGINX_INCLUDE"
```

Все переменные назначает оператор, используя действительные адреса и пути. Выходной файл создаётся с правами 0600; он содержит служебный Bearer-токен. Хранить только вне Git, включить в контекст `http` nginx через защищённый include, проверить `nginx -t`, затем активировать конфигурацию. Не использовать `nginx -T` в общедоступных логах. Не размещать nginx за доверенным прокси без отдельной настройки корректного IP/rate limits; сейчас лимит действует на адрес непосредственного клиента. Не делать gateway/RPC/консенсусные порты публичными. Не открывать шлюз для неограниченного публичного использования: существующие лимиты — базовая защита, не полноценная anti-Sybil система.

Пропускаются только GET `/v1/status`, `/v1/identity/snapshot`, `/v1/identity/evidence/{height}`, `/v1/identity/records/{id}` и POST `/v1/identity/operations`. Авторизация от клиента и cookies не проксируются; nginx сам добавляет внутренний токен. Содержимое подписанной операции передаётся без модификации; подписи, sequence, высоты и финальность проверяются существующим валидатором. Лимит тела 4 КиБ. Финансовые RPC закрыты. Сохраняются глобальные лимиты Rust gateway (24 read/s, 2 write/s), добавлены лимиты на IP nginx. Ограничение внутреннего ответа Rust gateway 24 МиБ не изменено. Пример предназначен для контролируемого пилота, не для публичной нагрузки.

## 3. Операторский Directory

`GET /v1/messenger/devices/{identity_id}` возвращает JSON из отдельной публичной папки. Формат строго соответствует `SpyderPeerDirectory.swift`: `version`, `signed` (`binding`, `signature`), `addresses`. Используйте только реальный документ, подписанный ключом устройства, из доверенного процесса экспорта. Секретные ключи, prekeys и mailbox tokens здесь недопустимы.

```sh
python3 deploy/messenger/publish-directory.py \
  --root "$DIRECTORY_ROOT" --record "$SIGNED_RECORD" \
  --genesis "$REVIEWED_GENESIS_HASH" --identity "$REVIEWED_ID" \
  --enrollment-reviewed
```

`--enrollment-reviewed` означает ручную независимую проверку актуального членства устройства в сертифицированном реестре оператором; утилита **не делает эту проверку сама**. Она проверяет формат, контекст сети, Ed25519-подпись, TTL (до 24 часов) и подмену записи; адресные подсказки не подписаны binding-подписью, их необходимо проверить отдельно. Rust Light Node клиента повторно проверяет строгую подпись, ключ, финальность, членство и свежесть. Один оператор-писатель на каталог, одна запись на ID, нет публичной регистрации/автоматической публикации, обновления/отзыва записи или автоматического экспорта binding из iPhone. При отзыве/истечении оператор должен удалить/заменить старую запись. Не использовать это как доказательство готовой multi-device инфраструктуры.

## 4. GitHub Secret Messenger

После реального развёртывания и проверки HTTPS, независимых зеркал и Relay (бинарники `spyder-relay`, `spyder-mailbox`, `spyder-push` находятся в репозитории **Messenger**, см. `deploy/messenger/build-nodes.sh` там), создать конфигурацию:

```sh
python3 deploy/messenger/build-network-config.py \
  --manifest /absolute/private/spider-names/network.json \
  --expected-set-hash "$REVIEWED_VALIDATOR_SET_HASH" \
  --proof "$PROOF_ORIGIN_1" --proof "$PROOF_ORIGIN_2" \
  --directory "$DIRECTORY_ORIGIN_1" --directory "$DIRECTORY_ORIGIN_2" \
  --submit "$SUBMIT_ORIGIN" --relay "$REAL_RELAY_MULTIADDR" \
  --listen /ip4/0.0.0.0/tcp/0 \
  --max-age-ms 300000 --max-future-ms 10000 \
  --app-repo /absolute/kepler-spider-main --output /absolute/messenger-network.json
```

Здесь требуется Swift 6 для штатного preflight приложения. Повторяйте `--relay` по числу действительных узлов, не используйте примерные адреса. Два хоста, указывающие на один валидатор/один сервер, не являются независимой инфраструктурой. Результат содержит только публичную конфигурацию, но pins должны быть независимо проверены. В репозитории **Messenger**: Settings → Secrets and variables → Actions → New repository secret → `SPYDER_MESSENGER_NETWORK_JSON`; значение — содержимое сгенерированного JSON. `SPYDER_SIGNAL_DISTRIBUTION_APPROVED` требует отдельной реальной проверки лицензии; патч её не заменяет. Сначала Candidate validation, затем TestFlight только при выполнении всех обязательных условий.

## 5. Проверки и оставшиеся блокеры

```sh
python3 testnet/tests/test_messenger_integration.py
python3 -m unittest discover -s testnet/tests -p 'test_*.py'
cargo test --locked --test messenger_names --test messenger_light_node
```

В текущей среде прошли 147 Python-тестов (6 новых), реальный локальный nginx с тестовым TLS и mock upstream, Swift 6 preflight и сверка commitment на синтетическом локальном genesis. Никакой тестовый genesis, токен, TLS-ключ или фальшивый config не включён в патч. Rust/Cargo, live BFT, публичный TLS/DNS, фактический APNs, Relay/Mailbox, автоматический Directory и Xcode не проверены. Не утверждать готовность публичного релиза. Следующий обязательный шаг: поднять контролируемый пилот на реальном сервере, проверить финальность и signed operations, предоставить действительные endpoints и подтвердить сеть с двух физических устройств.
