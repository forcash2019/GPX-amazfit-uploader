# zepp-win — клиент Zepp OS (Amazfit) для Windows на Python

Порт логики Gadgetbridge (ZeppOsAuthenticationService, Huami2021Chunked*, ZeppOsFileTransfer*,
ZeppOsGpxRouteFile). Лицензия Gadgetbridge — AGPLv3, производный код наследует её.

    python -m pip install -r requirements.txt

    # без часов
    python test_ecdh.py        # кривая B-163
    python test_session.py     # рукопожатие + шифрование на эмуляторе
    python test_gpx.py         # конвертер GPX -> формат маршрута часов
    python test_filetransfer.py
    python test_e2e_upload.py  # весь ble.py на эмуляторе часов
    python demo.py gpx-info мой.gpx

    # с часами (отключите их от телефона / закройте Zepp)
    python demo.py scan
    python demo.py battery <адрес> 0x<auth_key>
    python demo.py ftinfo <адрес> 0x<auth_key>
    python demo.py upload-gpx <адрес> 0x<auth_key> мой.gpx ["имя маршрута"]

`-v` перед командой включает подробный лог.

Статус: рукопожатие и `battery` проверены на реальных часах (T-Rex 3).
Загрузка файлов проверена только на часах Amazfit T-Rex 3; для file transfer v3 нужно заполнить
`CHAR_FT_V3_SEND` / `CHAR_FT_V3_RECV` в `zepp/ble.py` (см. `ftinfo`).
