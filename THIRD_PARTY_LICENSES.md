# Third-Party Licenses

В релизных сборках **SplitRoute** (собственный код распространяется под лицензией **GNU GPL v3.0**, см. `LICENSE`) используются следующие сторонние компоненты:

| Компонент | Роль в пакете | Лицензия | Источник |
| :--- | :--- | :--- | :--- |
| `awgm-box` | Ядро маршрутизации и `desync2` (с локальными патчами `tlsspoof` / `tlsspoof2`) | GPL-3.0 (уточните актуальный тег/ветку репозитория) | https://github.com/hoaxisr/awgm-box/releases |
| `static-curl` | Статическая утилита `curl` для сетевых проверок | MIT / curl (уточните в репозитории апстрима) | https://github.com/moparisthebest/static-curl |
| `cacert.pem` | Бандл корневых сертификатов (`SSL_CERT_FILE`) | MPL-2.0 (уточните источник бандла) | https://curl.se/docs/caextract.html |

## Примечания
* Для готовых бинарников соблюдаются условия исходных лицензий; локальные изменения в `common/tlsspoof/namespace_linux.go` и `common/tlsspoof2/namespace_linux.go` при необходимости фиксируются патчем/коммитом в исходниках ядра.
