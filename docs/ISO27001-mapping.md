# Матриця відповідності: правила конвеєра → контролі → докази для аудиту

Кожен запуск зберігає артефакт `audit-evidence` (вхід політики, рішення, усі звіти сканерів) і `metrics-<scenario>` (час виконання). Нижче показано, який файл є доказом виконання якого контролю.

| Правило | Що перевіряє | ISO/IEC 27001:2022 | NIST SSDF (SP 800-218) | SLSA | Рішення | Доказ (файл артефакту) |
|---|---|---|---|---|---|---|
| SCA-001 | Вразливість з $\text{CVSS} \ge 7.0$ або $\text{EPSS} \ge 0.1$, для якої є виправлення | A.8.8, A.8.28 | RV.1.1, PW.4.4 | — | Fail | `reports/grype.json`, `reports/trivy-image.json`, `decision.json` |
| SCA-002 | Те саме, але виправлення ще немає | A.8.8 | RV.2.2 | — | Quarantine | те саме |
| SCA-003 | Кількість середніх вразливостей $> 50$ | A.8.8 | RV.1.2 | — | Quarantine | те саме |
| SBOM-001 | SBOM у форматах CycloneDX і SPDX існує й не порожній | A.5.21, A.8.30 | PS.3.2 | Build L1 | Fail | `reports/sbom.cdx.json`, `reports/sbom.spdx.json` |
| SBOM-002 | Покриття SBOM $C = 1.0$ відносно фактичного вмісту образу | A.5.21 | PS.3.2 | — | Fail | `reports/image-inventory.json`, `policy-input.json` (`sbom.missing`) |
| SIGN-001 | Безключовий підпис Cosign (сертифікат Fulcio, запис Rekor) | A.8.24, A.8.32 | PS.2.1 | Build L2 | Fail | `reports/cosign-verify.json`, `reports/signing.json` |
| SIGN-002 | Підписана атестація SBOM (in-toto) | A.5.21, A.8.32 | PS.3.2 | Build L2 | Fail | `reports/signing.json` |
| SIGN-003 | Підписане SLSA provenance | A.8.32, A.5.21 | PS.3.1 | Build L2/L3 | Fail | `reports/provenance-verify.json` |
| DEP-001 | Пакет із реєстру поза списком дозволених (Dependency Confusion) | A.5.19, A.5.21 | PW.4.1 | — | Fail | `reports/deps-report.json`, `reports/package-lock.json` |
| DEP-002 | Пакет внутрішнього простору імен узято з публічного реєстру | A.5.19, A.5.20 | PW.4.1 | — | Fail | те саме |
| DEP-003 | Запис у lockfile без хешу цілісності sha512 | A.5.21, A.8.32 | PS.2.1 | — | Fail | те саме |
| DEP-004 | Назва залежності на відстані 1 від популярного пакета (Typosquatting) | A.5.19, A.5.21 | PW.4.1 | — | Quarantine | те саме |
| SAST-001 | Знахідки SAST рівня ERROR | A.8.28, A.8.29 | PW.7.2 | — | Quarantine | `reports/semgrep.json` |
| IAC-001 | Помилки конфігурації рівня HIGH/CRITICAL у Dockerfile/IaC | A.8.9, A.8.27 | PW.9.1 | — | Fail | `reports/trivy-iac.json` |
| SEC-001 | Секрети, записані у вихідний код | A.5.17, A.8.24 | PW.5.1 | — | Fail | `reports/trivy-secrets.json` |
| RPT-001 | Звіт будь-якого сканера відсутній (fail-closed) | A.8.25 | PO.4.1 | — | Fail | `policy-input.json` (`reports`) |
| WAIVER | Прийняття ризику з власником і терміном дії | A.8.8, п. 6.1.3 (план обробки ризиків) | RV.2.2 | — | — | `policy/waivers.json` (історія в git) |
| Promote | Повторна перевірка підпису й атестації перед просуванням | A.8.32, A.8.31 | PS.2.1 | — | — | журнал завдання `Promote` |

Контроль A.8.25 «Secure development life cycle» виконується конвеєром загалом: кожна зміна проходить усі рубежі, а рішення та докази зберігаються в артефактах запуску.
