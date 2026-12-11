# QXV Core

Substrate-нода для сети QXV — Quantum X Vault.

## Что внутри

- **Консенсус:** BABE (block authoring) + GRANDPA (finality)
- **Паллеты:**
  - `pqc-verify` — проверка PQC-подписей (ML-DSA / Falcon / Hybrid)
  - `qrng-consensus` — NTRU-VRF + commit-reveal
  - `policy` — двухслойная политика ИИ-агентов
  - `name-registry` — реестр @name + Merkle-дерево
  - `commitments` — `used_commitments` + `reveal_epoch`
  - `uptime-challenge` — Proof-of-Uptime (PoT)
  - `consensus-hardening` — чекпоинты + мониторинг концентрации
  - `fiat-bridge` — on-chain запись фиатных транзакций

## Статус

🟡 **Этап 0: Фундамент.** Документация, спецификация, формальные модели.

## Документация

См. [qxv-docs](https://github.com/QXVault/qxv-docs).

## Лицензия

Будет добавлена на этапе testnet (MIT или Apache 2.0).
