import os
import re
from collections import Counter

LOG_FILE = "sample_auth.log"
THRESHOLD = 3


def create_sample_log(filename: str) -> None:
    """Создает тестовый лог-файл, если реальный еще не подключен."""
    sample_data = (
        "Dec 12 10:15:01 server sshd[1021]: Accepted publickey for admin from 192.168.1.10 port 51234 ssh2\n"
        "Dec 12 10:16:12 server sshd[1025]: Failed password for root from 185.220.101.45 port 44120 ssh2\n"
        "Dec 12 10:16:15 server sshd[1025]: Failed password for root from 185.220.101.45 port 44122 ssh2\n"
        "Dec 12 10:16:19 server sshd[1025]: Failed password for invalid user test from 185.220.101.45 port 44125 ssh2\n"
        "Dec 12 10:16:22 server sshd[1025]: Failed password for root from 185.220.101.45 port 44130 ssh2\n"
        "Dec 12 10:18:05 server sshd[1030]: Failed password for user from 91.200.14.8 port 33210 ssh2\n"
    )
    with open(filename, "w", encoding="utf-8") as f:
        f.write(sample_data)
    print(f"[*] Создан тестовый файл логов: {filename}\n")


def analyze_logs(filename: str) -> None:
    if not os.path.exists(filename):
        create_sample_log(filename)

    ip_pattern = re.compile(r"Failed password.*from (\d+\.\d+\.\d+\.\d+)")
    failed_ips = []

    with open(filename, "r", encoding="utf-8") as f:
        for line in f:
            match = ip_pattern.search(line)
            if match:
                failed_ips.append(match.group(1))

    ip_counts = Counter(failed_ips)

    print("=== Отчет по безопасности SSH ===")
    if not ip_counts:
        print("Подозрительной активности не обнаружено.")
        return

    for ip, count in ip_counts.most_common():
        status = "ALERT! Возможный брутфорс" if count >= THRESHOLD else "Одиночные ошибки"
        print(f"IP: {ip:<16} | Попыток входа: {count:<3} | Статус: {status}")


if __name__ == "__main__":
    analyze_logs(LOG_FILE)
