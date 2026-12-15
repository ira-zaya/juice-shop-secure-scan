# Захищений CI/CD-конвеєр для OWASP Juice Shop

Конвеєр GitHub Actions, який перед випуском Docker-образу перевіряє код, залежності, SBOM, підпис і provenance та ухвалює рішення **Pass / Quarantine / Fail** за політикою OPA (Rego).

## Склад

| Файл | Призначення |
|---|---|
| `.github/workflows/devsecops-gate.yml` | Конвеєр: 5 рубежів, рушій політик, просування, звіт |
| `policy/gate.rego` | Політика безпеки (Policy-as-Code) |
| `policy/gate_test.rego` | 24 модульні тести політики (`opa test policy/ -v`) |
| `policy/data.json` | Порогові значення заданого рівня безпеки |
| `policy/waivers.json` | Реєстр прийнятих ризиків (власник + термін дії) |
| `policy/supply-chain.json` | Дозволені реєстри, внутрішні простори імен |
| `policy/popular-packages.txt` | Еталонні назви для виявлення Typosquatting |
| `policy/cosign/sbom-attestation.rego` | Політика для `cosign verify-attestation` |
| `scripts/*.py` | Нормалізація звітів, перевірка залежностей, інвентаризація образу, метрики |
| `scripts/scenarios/inject_supply_chain_attack.py` | Симуляція атак S4/S5 без встановлення пакетів |
| `dashboard/index.html` | Дошка проблем (issues board): рішення, порушення за рубежами, сирі знахідки, історія запусків |
| `scripts/build_dashboard_data.py` | Збирає дані останніх 30 запусків для дошки проблем (артефакт `issues-board`) |
| `docs/ISO27001-mapping.md` | Матриця «правило → контроль ISO 27001 / NIST SSDF / SLSA → доказ» |

## Рубежі (Security Gates)

```
Gate 1 SAST (Semgrep) ──────────┐
Gate 2 IaC + секрети (Trivy) ───┤
Gate 3 Залежності (lockfile) ───┤
Build ─► Gate 4 SBOM + SCA ─────┼─► Gate 5 Підпис + перевірка ─► OPA ─► Promote (лише Pass)
                                                                  └──► Report (завжди)
```

| Рубіж | Інструмент | Результат |
|---|---|---|
| 1. SAST | Semgrep 1.97 (`p/javascript`, `p/typescript`, `p/nodejsscan`) | `semgrep.json` |
| 2. IaC і секрети | Trivy 0.58 (`config`, `fs --scanners secret`) | `trivy-iac.json`, `trivy-secrets.json` |
| 3. Цілісність залежностей | `check_dependencies.py` | `deps-report.json` |
| 4. SBOM і вразливості | Trivy (SBOM CycloneDX + SPDX), Syft 1.18 (контрольний SBOM), Grype 0.86, Trivy, EPSS (FIRST.org) | `sbom.*.json`, `grype.json`, `trivy-image.json`, `image-inventory.json` |
| 5. Підпис і provenance | Cosign 2.4 keyless (Fulcio + Rekor), `actions/attest-build-provenance` (SLSA v1) | `signing.json` |
| Рішення | OPA 0.70 | `decision.json` |

## Модель рішення

Нехай $V$ — множина вразливостей образу, $W$ — множина чинних винятків. Вразливість $v$ високого ризику, якщо

$$\text{CVSS}(v) \ge 7.0 \;\lor\; \text{EPSS}(v) \ge 0.1.$$

Покриття SBOM обчислюється відносно незалежної інвентаризації образу $I$ (обхід `node_modules`), а не відносно самого SBOM $S$:

$$C = \frac{|I \cap S|}{|I|}, \qquad C_{\min} = 1.0.$$

Рішення:

$$D = \begin{cases} \text{Fail}, & |\text{deny}| > 0 \\ \text{Quarantine}, & |\text{deny}| = 0 \land |\text{review}| > 0 \\ \text{Pass}, & \text{інакше} \end{cases}$$

Fail блокує конвеєр. Quarantine позначає образ тегом `quarantine-<sha>` і не просуває його. Pass додає тег `release` до того самого digest після повторної перевірки підпису. Відсутній звіт будь-якого сканера дає Fail (принцип fail-closed).

Винятки (`waivers.json`) можуть покривати лише вразливості, SAST, IaC, секрети та підозри на Typosquatting. Кожен виняток прив'язано до конкретної знахідки: вразливість — до CVE, пакета й версії (`scope.package`, `scope.version`), SAST — до правила й файла (`scope.path`), IaC — до перевірки й файла (`scope.target`). Виняток без потрібних полів `scope` не діє і дає попередження `WAIVER-SCOPE`. Підпис, provenance, SBOM і Dependency Confusion винятками не знімаються.

## Запуск

1. Зробіть fork https://github.com/juice-shop/juice-shop і скопіюйте в нього вміст цієї теки (`.github/`, `policy/`, `scripts/`, `docs/`).
2. У fork: **Settings → Actions → General** увімкніть Actions і встановіть «Read and write permissions». Вимкніть власні workflow Juice Shop, щоб вони не впливали на заміри часу.
3. **Actions → DevSecOps supply-chain gate → Run workflow**, сценарій `baseline`. Очікуваний результат: **Fail**, бо Juice Shop навмисно вразливий.
4. Завантажте артефакт `audit-evidence` і сформуйте реєстр прийнятих ризиків:
   `python3 scripts/generate_waivers.py policy-input.json --owner secops --days 90 --reason "Juice Shop: навмисні вразливості (базовий рівень)" > policy/waivers.json`
5. Закомітьте `policy/waivers.json` і знову запустіть `baseline`. Очікуваний результат: **Pass**.
6. Запустіть по черзі сценарії експерименту (таблиця нижче).

Тривалість одного запуску: приблизно 12–18 хвилин, з них збірка образу Juice Shop займає 6–10 хвилин.

## Сценарії експерименту (Розділ 4)

| Сценарій | Що змінюється | Очікуване рішення | Правила |
|---|---|---|---|
| `baseline` (з винятками) | нічого | Pass | — |
| `vulnerable-lib` (S1) | у образ додано `log4j-core-2.14.1.jar` | Fail | SCA-001 (CVE-2021-44228, $\text{CVSS} = 10.0$) |
| `no-sbom` (S2) | SBOM не генерується | Fail | SBOM-001, SBOM-002, SIGN-002 |
| `unsigned` (S3) | підпис і provenance не створюються | Fail | SIGN-001, SIGN-002, SIGN-003 |
| `dep-confusion` (S4) | у lockfile пакет з реєстру зловмисника, `@internal/*` з npmjs, запис без хешу | Fail | DEP-001, DEP-002, DEP-003 |
| `typosquat` (S5) | залежності `crossenv`, `loadash` | Quarantine | DEP-004 |

S4 і S5 змінюють лише маніфест і lockfile на рубежі 3. Нічого не встановлюється й не виконується.

## Метрики (Розділ 4.2)

Завдання `Report` зчитує час виконання завдань через GitHub API і зберігає `metrics.json`:

$$\Delta t = T_{\text{gate}} - T_{\text{build}},$$

де $T_{\text{gate}}$ — час від старту першого завдання до рішення OPA, $T_{\text{build}}$ — тривалість збірки. Рубежі 1–3 виконуються паралельно зі збіркою, тому в $\Delta t$ входять лише рубежі 4, 5 і OPA. Цільове значення: $\Delta t \le 60$ с.

## Що перевірено перед передачею

- Політику `gate.rego` перевірено на 23 вхідних наборах (усі сценарії S1–S5, межі порогів $6.9 / 7.0$, чинні й прострочені винятки, fail-closed): 23 з 23 рішень правильні.
- `check_dependencies.py` на реальних lockfile Juice Shop (`master`): 0 хибних спрацьовувань. На тих самих файлах після `inject_supply_chain_attack.py`: виявлено всі 5 введених атак.
- Сам конвеєр на GitHub ще не запускався. Перший запуск може вимагати дрібних виправлень (версії дій, шляхи).

## Посилення для промислового використання

Закріпіть кожну дію `uses:` за повним SHA коміту замість тегу. Компрометація `tj-actions/changed-files` у 2025 році показала, що теги дій GitHub є вектором атаки на ланцюг постачання самого конвеєра.

## Дошка проблем (артефакт)

Завдання `dashboard` після кожного запуску на гілці за замовчуванням завантажує артефакти `audit-evidence` і `metrics-*` останніх 30 запусків (`gh run download`), формує `runs/index.json` і `runs/<id>.json` разом з `dashboard/index.html` і зберігає їх як артефакт `issues-board`.

Дошку не публікують на GitHub Pages: на ній видно знахідки, розташування секретів і digest образу, а сайт Pages публічний. Артефакт доступний лише учасникам репозиторію, а завдання має лише дозволи `contents: read` і `actions: read`, без `id-token` і `pages`. Щоб переглянути дошку, завантажте артефакт `issues-board` і відкрийте `index.html` або перетягніть на `dashboard/index.html` завантажений `audit-evidence.zip`.

Якщо Pages раніше вмикали, вимкніть сайт: **Settings → Pages → Unpublish site**.
