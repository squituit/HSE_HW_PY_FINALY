import json
import os
import time
from pathlib import Path

import requests

VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_REPORT_FILE = "virustotal_report.json"


def get_api_key():
    """Получаем API ключ из переменной окружения или от пользователя"""
    api_key = os.getenv("VT_API_KEY")

    if api_key:
        return api_key.strip()

    return input("Введите API-ключ VirusTotal: ").strip()


# Засовываем API ключ в заголовок, потому что VirusTotal
# использует его для проверки доступа к своему API
# (подсмотрено из библиотеки vt) https://github.com/VirusTotal/vt-py/blob/master/vt/client.py
def build_headers(api_key):
    return {"x-apikey": api_key}



def upload_file_to_virustotal(file_path, api_key):
    """Отправляем файл в VirusTotal и возвращаем идентификатор анализа"""
    path = Path(file_path)

    if not path.is_file():
        print("Файл не найден. Проверьте путь и попробуйте ещё раз.")
        return None

    upload_url = f"{VT_BASE_URL}/files"

    try:
        with open(path, "rb") as file_object:
            files = {"file": (path.name, file_object)}
            response = requests.post(
                upload_url,
                headers=build_headers(api_key),
                files=files,
                timeout=120,
            )
    except requests.RequestException as error:
        print(f"Ошибка при отправке файла: {error}")
        return None

    if response.status_code not in (200, 201):
        print("Не удалось отправить файл на анализ.")
        print(f"Код ответа: {response.status_code}")
        print(response.text)
        return None

    data = response.json().get("data", {})
    analysis_id = data.get("id")

    if not analysis_id:
        print("VirusTotal не вернул идентификатор анализа.")
        return None

    return analysis_id



def wait_for_analysis(api_key, analysis_id, max_checks=6, delay=20):
    """Раз в 20 секунд проверяется статус анализа, пока он не завершится"""
    url = f"{VT_BASE_URL}/analyses/{analysis_id}"

    for check_number in range(1, max_checks + 1):
        try:
            response = requests.get(
                url,
                headers=build_headers(api_key),
                timeout=60,
            )
        except requests.RequestException as error:
            print(f"Ошибка при получении результата анализа: {error}")
            return None

        if response.status_code == 429:
            print("Превышен лимит запросов VirusTotal. Попробуйте позже.")
            return None

        if response.status_code != 200:
            print("Не удалось получить результат анализа.")
            print(f"Код ответа: {response.status_code}")
            print(response.text)
            return None

        analysis_data = response.json().get("data", {})
        attributes = analysis_data.get("attributes", {})
        status = attributes.get("status")

        if status == "completed":
            return analysis_data

        print(
            f"Проверка {check_number} из {max_checks}: "
            f"анализ ещё не завершён. Жду {delay} секунд."
        )
        time.sleep(delay)

    print("Анализ не завершился за отведённое время.")
    return None



def save_virustotal_report(file_path, analysis_data):
    """результат анализа в JSON"""
    attributes = analysis_data.get("attributes", {})
    stats = attributes.get("stats", {})

    malicious_count = stats.get("malicious", 0)
    suspicious_count = stats.get("suspicious", 0)
    threat_found = malicious_count > 0 or suspicious_count > 0

    if threat_found:
        reaction = "Обнаружена угроза в файле! Имитация удаления или помещения в карантин."
    else:
        reaction = "Угрозы нет! Блокировка не требуется."

    report_data = {
        "file_path": str(file_path),
        "analysis_id": analysis_data.get("id"),
        "status": attributes.get("status"),
        "stats": stats,
        "threat_found": threat_found,
        "reaction": reaction,
    }

    with open(VT_REPORT_FILE, "w", encoding="utf-8") as report_file:
        json.dump(report_data, report_file, ensure_ascii=False, indent=4)

    print("Результат анализа VirusTotal:")
    print(json.dumps(report_data, ensure_ascii=False, indent=4))
    print(f"JSON-отчёт сохранён в файл: {VT_REPORT_FILE}")



def run_virustotal_mode():
    api_key = get_api_key()

    if not api_key:
        print("API-ключ не указан. Проверка отменена.")
        return

    file_path = input("Введите путь к файлу для проверки: ").strip()
    analysis_id = upload_file_to_virustotal(file_path, api_key)

    if not analysis_id:
        return

    print("Файл отправлен. Ожидаю завершения анализа.")
    analysis_data = wait_for_analysis(api_key, analysis_id)

    if not analysis_data:
        return

    save_virustotal_report(file_path, analysis_data)
