# Примеры ручных правил

Скопируйте нужную запись в `config/manual-vpn.json` или `config/direct-exceptions.json` своего форка. Укажите `reason`, а для Direct-исключения также `review_after`.

`domain` совпадает с одним именем, `domain_suffix` включает его поддомены. `ip_cidr` применяется к точному публичному `/32` или `/128` в Direct-исключении.

Проверьте запись командой `python scripts/validate_config.py`.
