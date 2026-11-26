import os
import time
from datetime import datetime
from pathlib import Path

import paramiko
from dotenv import load_dotenv

ENV_PATH = Path(__file__).resolve().parent / ".env"


def _load_settings():
    """Читает параметры подключения и проверки из .env рядом со скриптом."""
    if not ENV_PATH.is_file():
        raise SystemExit(f"Не найден файл настроек: {ENV_PATH}")

    load_dotenv(ENV_PATH)

    def optional(name):
        value = os.getenv(name, "").strip().strip('"').strip("'")
        return value or None

    def required(name):
        value = optional(name)
        if not value:
            raise SystemExit(f"В .env не задана переменная {name}")
        return value

    key_path = optional("SSH_KEY_PATH")
    password = optional("SSH_PASSWORD")
    if not key_path and not password:
        raise SystemExit("В .env укажите SSH_KEY_PATH или SSH_PASSWORD")

    return {
        "host": required("SSH_HOST"),
        "port": int(required("SSH_PORT")),
        "user": required("SSH_USER"),
        "key_path": key_path,
        "password": password,
        "interface": optional("AWG_INTERFACE") or "awg0",
        "handshake_stale_seconds": int(optional("HANDSHAKE_STALE_SECONDS") or "300"),
    }

def get_awg_dump(ssh_client, interface):
    """Выполняет 'sudo awg show <interface> dump' на сервере и возвращает сырой вывод."""
    command = f"sudo awg show {interface} dump"
    stdin, stdout, stderr = ssh_client.exec_command(command, timeout=15)
    output = stdout.read().decode('utf-8', errors='ignore')
    error = stderr.read().decode('utf-8', errors='ignore')
    if error and "operation not permitted" not in error.lower(): # Игнорируем ошибки sudo, если они не критичны
        print(f"[!] Ошибка при выполнении команды: {error}")
    return output

def parse_awg_dump(raw_output):
    """
    Парсит вывод 'awg show dump'.
    Формат строк для пиров: public-key  preshared-key  endpoint  allowed-ips  latest-handshake  transfer-rx  transfer-tx  persistent-keepalive
    """
    peers = []
    lines = raw_output.strip().split('\n')
    if not lines:
        return peers

    # Первая строка содержит информацию об интерфейсе, пропускаем её
    for line in lines[1:]:
        parts = line.strip().split('\t')
        if len(parts) >= 7:
            peer_info = {
                'public_key': parts[0],
                'endpoint': parts[2] if parts[2] != '(none)' else None,
                'allowed_ips': parts[3],
                'latest_handshake': int(parts[4]) if parts[4].isdigit() else 0,
                'rx_bytes': int(parts[5]) if parts[5].isdigit() else 0,
                'tx_bytes': int(parts[6]) if parts[6].isdigit() else 0,
            }
            peers.append(peer_info)
    return peers

def analyze_peer(peer, now_timestamp, handshake_stale_seconds):
    """Анализирует состояние одного пира и возвращает статус и сообщение."""
    handshake_ts = peer['latest_handshake']
    rx = peer['rx_bytes']
    tx = peer['tx_bytes']

    if handshake_ts == 0:
        return "❌ НЕТ HANDSHAKE", "Рукопожатие никогда не выполнялось."

    handshake_age = now_timestamp - handshake_ts
    if handshake_age > handshake_stale_seconds:
        last_seen = datetime.fromtimestamp(handshake_ts).strftime('%Y-%m-%d %H:%M:%S')
        return "⚠️ УСТАРЕЛ", f"Последний handshake: {last_seen} (более {handshake_stale_seconds // 60} мин назад)."

    # Если handshake свежий, проверяем трафик
    if rx == 0 and tx > 0:
        return "⚠️ ТРАФИК НЕ ИДЁТ", "Передача растёт, приём = 0. Пакеты не доходят до сервера или ответ фильтруется."
    if rx == 0 and tx == 0:
        return "⚠️ НЕТ ТРАФИКА", "Handshake есть, но счётчики трафика нулевые."

    return "✅ АКТИВЕН", f"Трафик: RX {rx} байт, TX {tx} байт."

def main():
    settings = _load_settings()

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        connect_kwargs = {
            "hostname": settings["host"],
            "port": settings["port"],
            "username": settings["user"],
            "timeout": 10,
        }
        if settings["key_path"]:
            connect_kwargs["key_filename"] = settings["key_path"]
        else:
            connect_kwargs["password"] = settings["password"]
        ssh.connect(**connect_kwargs)
    except Exception as e:
        print(f"❌ Не удалось подключиться к серверу: {e}")
        return

    print(
        f"🔍 Проверка туннелей AmneziaWG на сервере {settings['host']} "
        f"(интерфейс: {settings['interface']})\n"
    )

    raw_dump = get_awg_dump(ssh, settings["interface"])
    ssh.close()

    peers = parse_awg_dump(raw_dump)
    if not peers:
        print("Пиры не найдены. Возможно, интерфейс неактивен или вывод команды пуст.")
        return

    now_ts = int(time.time())
    active_count = 0

    # Заголовок таблицы
    print(f"{'#':<3} {'Публичный ключ (префикс)':<25} {'Статус':<20} {'Детали'}")
    print("-" * 100)

    for i, peer in enumerate(peers, 1):
        status, details = analyze_peer(peer, now_ts, settings["handshake_stale_seconds"])
        if "АКТИВЕН" in status:
            active_count += 1
        pub_key_short = peer['public_key'][:20] + "..."
        print(f"{i:<3} {pub_key_short:<25} {status:<20} {details}")

    print("-" * 100)
    print(f"Всего пиров: {len(peers)} | Активных: {active_count} | Неактивных/Проблемных: {len(peers) - active_count}")

    # Краткие рекомендации при обнаружении проблем
    if active_count < len(peers):
        print("\n💡 Рекомендации по устранению неполадок (особенно для Windows-клиента):")
        print("1.  **Актуальность конфига**: Убедитесь, что на компьютере используется самый свежий конфиг. Если вы перевыпускали ключи на сервере, старый пир мог быть удалён[reference:0].")
        print("2.  **Параметры обфускации**: В секции [Interface] клиентского и серверного конфига параметры I1-I5, S3, S4 должны **полностью совпадать** (регистрозависимо). Несовпадение — частая причина отсутствия handshake[reference:1].")
        print("3.  **Версия клиента**: Используйте актуальный `amneziawg-windows-client` (>= 2.0.0) или Amnezia VPN (>= 4.8.12.7)[reference:2].")
        print("4.  **MTU**: Попробуйте добавить `MTU = 1280` в секцию [Interface] клиентского конфига[reference:3].")
        print("5.  **Антивирус/Файрвол**: Встроенный защитник Windows или сторонний антивирус может блокировать новый сетевой адаптер. Добавьте клиент в исключения[reference:4].")
        print("6.  **Конфликт туннелей**: Убедитесь, что на компьютере не активен одновременно другой VPN-туннель (WireGuard, корпоративный VPN)[reference:5].")
        print("7.  **Синхронизация времени**: Проверьте, чтобы системное время на компьютере не отличалось от реального более чем на 2 минуты[reference:6].")

if __name__ == "__main__":
    main()