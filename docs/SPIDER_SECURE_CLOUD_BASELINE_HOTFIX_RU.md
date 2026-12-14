# Spider Secure Cloud 01–05 — baseline hotfix

Причина: GitHub ZIP Installer, logs_133190804575.zip, успешно прошёл cargo check --all-targets, но cargo test --all-targets остановился на block1_baseline: пять новых Python-инструментов отсутствовали в защищённом наборе исходников. Clippy и установка не выполнялись.

Исправление: отдельный точный набор CLOUD_FROZEN в tools/block1_release_gate.py с SHA-256 пяти инструментов. Исторические манифесты не изменены; неизвестные, отсутствующие, подменённые файлы и симлинки по-прежнему отклоняются. Добавлены четыре регрессионных теста в testnet/tests/test_mainnet_baseline.py. Все 21 исходных файла обновления 01–05 сохранены побайтно. Rust-код, протоколы и workflows не изменены.

Проверки локально: python3 tools/block1_core_gate.py — PASS; python3 -m unittest discover -s testnet/tests -p 'test_*.py' — 151/151; python3 -m unittest discover -s tests -p 'test_spider_cloud_*.py' — 31/31. Cargo в текущей среде отсутствует; полный Rust CI после исправления требует повторного запуска.

Загрузить этот накопительный spider-update.zip в корень kepler-blockchain вместо предыдущего архива. Дождаться успешного Spider Chain — ZIP Installer и удаления ZIP установщиком. Затем запустить существующий Spider Secure Cloud — unsigned Linux candidate. Не требуется менять YAML или kepler-spider. VPS пока не развёрнут.
