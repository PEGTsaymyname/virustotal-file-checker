"""CLI-утилита для проверки локальных файлов через API VirusTotal v3."""

import hashlib
import json
import os
import sys
from typing import Optional

import requests

# Стандартный безопасный тестовый хэш EICAR для запуска без аргументов
DEFAULT_EICAR_HASH = "44d88612fea8a8f36de82e1278abb02f"
API_BASE_URL = "https://virustotal.com/api/v3"


def calculate_sha256(file_path: str) -> str:
    """Вычисляет SHA-256 хэш локального файла поблочно."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as file:
        for byte_block in iter(lambda: file.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def fetch_report(file_hash: str, api_key: str) -> Optional[dict]:
    """Запрашивает отчёт по хэшу файла из VirusTotal API v3."""
    url = f"{API_BASE_URL}/{file_hash}"
    headers = {
        "accept": "application/json",
        "x-apikey": api_key,
    }

    try:
        response = requests.get(url, headers=headers, timeout=10, verify=True)

        if response.status_code == 404:
            print("Файл с таким хэшем не найден в базе VirusTotal (код 404).")
            return None

        response.raise_for_status()
        return response.json()

    except requests.exceptions.HTTPError as http_err:
        status = getattr(http_err.response, "status_code", "неизвестно")
        print(f"Ошибка HTTP ({status}): {http_err}", file=sys.stderr)
    except requests.exceptions.SSLError:
        print("Ошибка безопасности: не удалось проверить SSL-сертификат.", file=sys.stderr)
    except requests.exceptions.RequestException as err:
        print(f"Ошибка сетевого соединения: {err}", file=sys.stderr)
    except json.JSONDecodeError:
        print("Ошибка: сервер вернул некорректный JSON.", file=sys.stderr)

    return None


def print_report(data: dict) -> None:
    """Форматирует и выводит JSON-отчёт и сводку детектов в консоль."""
    print("Запрос выполнен успешно.\n")
    print(json.dumps(data, indent=4, ensure_ascii=False))

    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})

    print("\nСтатистика сканирования файла:")
    print(f"Вредоносных детектов: {stats.get('malicious', 0)}")
    print(f"Подозрительных: {stats.get('suspicious', 0)}")
    print(f"Безопасных: {stats.get('harmless', 0)}")
    print(f"Неопределенных: {stats.get('undetected', 0)}")


def main() -> None:
    """Точка входа в приложение."""
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        print(
            "Ошибка: переменная окружения VT_API_KEY не задана.",
            file=sys.stderr,
        )
        sys.exit(1)

    if len(sys.argv) > 1:
        target_file = sys.argv[1]
        if not os.path.isfile(target_file):
            print(f"Ошибка: файл '{target_file}' не найден.", file=sys.stderr)
            sys.exit(1)

        print(f"Вычисляем SHA-256 для файла: {target_file}...")
        file_hash = calculate_sha256(target_file)
        print(f"SHA-256: {file_hash}\n")
    else:
        file_hash = DEFAULT_EICAR_HASH
        print(f"Файл не указан. Проверяем тестовый хэш EICAR: {file_hash}\n")

    report = fetch_report(file_hash, api_key)
    if report:
        print_report(report)


if __name__ == "__main__":
    main()
