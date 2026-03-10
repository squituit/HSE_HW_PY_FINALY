import ipaddress
import json
import sys
from pathlib import Path

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt

SURICATA_REPORT_FILE = "suricata_report.csv"
SURICATA_GRAPH_FILE = "suricata_top_ips.png"
DNS_THRESHOLD = 20
DEFAULT_ALERT_THRESHOLD = 3
TOP_IP_COUNT = 5

RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def parse_suricata_log(log_path):
    """Читаем eve.json и собираем события в список"""
    path = Path(log_path)

    if not path.is_file():
        print(f"[ERROR] Файл не найден: {log_path}", file=sys.stderr)
        return []

    events = []

    with open(path, "r", encoding="utf-8") as log_file:
        for line in log_file:
            line = line.strip()

            if not line:
                continue

            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    return events



def get_available_alert_categories(events):
    """Собираем категории alert которые реально есть в логе"""
    categories = set()

    for event in events:
        if event.get("event_type") != "alert":
            continue

        category = event.get("alert", {}).get("category", "без категории")
        categories.add(category)

    return sorted(categories)



def ask_alert_threshold():
    """порог по количеству alert"""
    user_value = input(
        f"Порог alert (по умолчанию {DEFAULT_ALERT_THRESHOLD}): "
    ).strip()

    if not user_value:
        return DEFAULT_ALERT_THRESHOLD

    try:
        threshold = int(user_value)
        if threshold < 1:
            raise ValueError
        return threshold
    except ValueError:
        print("Некорректное число. Используется значение по умолчанию.")
        return DEFAULT_ALERT_THRESHOLD



def ask_include_rfc1918():
    """нужно ли учитывать адреса RFC1918 """
    user_value = input(
        "Учитывать RFC1918 (10/8, 172.16/12, 192.168/16)? [y/N]: "
    ).strip().lower()
    return user_value in {"y", "yes"}



def ask_allowed_categories(available_categories):
    """Выбор категории alert по их номерам"""
    if not available_categories:
        print("Событий типа alert в логе нет.")
        return None

    print("\nДоступные категории:")
    for index, category in enumerate(available_categories, start=1):
        print(f"{index}. {category}")

    user_value = input(
        "Номера категорий через пробел (Enter - все): "
    ).strip()

    if not user_value:
        return None

    selected_numbers = []

    for item in user_value.split():
        try:
            selected_numbers.append(int(item))
        except ValueError:
            continue

    if not selected_numbers:
        print("Нет корректных номеров. Будут учтены все категории.")
        return None

    valid_numbers = []
    for number in selected_numbers:
        if 1 <= number <= len(available_categories):
            valid_numbers.append(number)

    valid_numbers = sorted(set(valid_numbers))

    if not valid_numbers:
        print("Нет корректных номеров. Будут учтены все категории.")
        return None

    selected_categories = []
    for number in valid_numbers:
        selected_categories.append(available_categories[number - 1])

    print(f"Выбрано категорий: {len(selected_categories)}")
    return selected_categories



def parse_ip_address(ip_text):
    """Првращение строки в IP"""
    if not ip_text:
        return None

    try:
        return ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return None



def is_rfc1918_ip(ip_text):
    """Прверка на принадлежн ость к RFC1918"""
    ip_obj = parse_ip_address(ip_text)

    if not ip_obj or ip_obj.version != 4:
        return False

    for network in RFC1918_NETWORKS:
        if ip_obj in network:
            return True

    return False



def should_skip_ip(ip_text, include_rfc1918):
    """Отсекаем адреса которые не надо учитывать в анализе"""
    ip_obj = parse_ip_address(ip_text)

    if not ip_obj:
        return True

    if ip_obj.is_unspecified:
        return True

    if ip_obj.is_loopback:
        return True

    if ip_obj.is_multicast:
        return True

    if ip_obj.is_link_local:
        return True

    if ip_obj.is_reserved:
        return True

    if str(ip_obj) == "255.255.255.255":
        return True

    if not include_rfc1918 and is_rfc1918_ip(ip_text):
        return True

    return False



def build_status(alert_count, dns_count, alert_threshold):
    """Итоговый статус по порогам"""
    if alert_count >= alert_threshold or dns_count > DNS_THRESHOLD:
        return "подозрительный"

    return "норма"



def build_reason_and_reaction(
    ip_address,
    alert_count,
    dns_count,
    alert_threshold,
    matched_categories,
):
    """объяснение и рекомендации"""
    reasons = []
    reactions = []

    if alert_count >= alert_threshold:
        reasons.append(
            f"Количество alert для {ip_address} равно {alert_count}, "
            f"а порог равен {alert_threshold}."
        )

        if matched_categories:
            reasons.append(
                "Учтённые категории alert: "
                + ", ".join(matched_categories)
                + "."
            )

        reactions.append(
            "Рекомендуется проверить трафик и убедиться, что источник не ведёт "
            "подозрительную активность."
        )

    if dns_count > DNS_THRESHOLD:
        reasons.append(
            f"Количество DNS-запросов равно {dns_count}, "
            f"а порог равен {DNS_THRESHOLD}."
        )
        reactions.append(
            "Рекомендуется отдельно проверить DNS-активность этого адреса."
        )

    if not reasons:
        return "Пороговые условия не выполнены.", "Реакция не требуется."

    return " ".join(reasons), " ".join(reactions)



def build_category_column_name(category_name):
    """имя колонки для количества alert по категории"""
    return f"category_count: {category_name}"



def get_category_count_columns(dataframe):
    """Ищем колонки, которые относятся к категориям alert"""
    columns = []

    for column_name in dataframe.columns:
        if column_name.startswith("category_count: "):
            columns.append(column_name)

    return columns



def build_suricata_report(
    events,
    alert_threshold=DEFAULT_ALERT_THRESHOLD,
    include_rfc1918=False,
    allowed_categories=None,
):
    """Анализируем события Suricata и строю итоговую таблицу"""
    selected_categories = allowed_categories

    if selected_categories is None:
        selected_categories = get_available_alert_categories(events)

    alert_counts = {}
    all_alert_counts = {}
    dns_counts = {}
    category_counts = {}

    for event in events:
        src_ip = event.get("src_ip")

        if should_skip_ip(src_ip, include_rfc1918):
            continue

        src_ip = str(src_ip).strip()
        event_type = event.get("event_type")

        if event_type == "dns":
            dns_counts[src_ip] = dns_counts.get(src_ip, 0) + 1
            continue

        if event_type != "alert":
            continue

        all_alert_counts[src_ip] = all_alert_counts.get(src_ip, 0) + 1
        category = event.get("alert", {}).get("category", "без категории")

        if selected_categories and category not in selected_categories:
            continue

        alert_counts[src_ip] = alert_counts.get(src_ip, 0) + 1

        if src_ip not in category_counts:
            category_counts[src_ip] = {}

        category_counts[src_ip][category] = (
            category_counts[src_ip].get(category, 0) + 1
        )

    all_ips = set(alert_counts) | set(all_alert_counts) | set(dns_counts)
    report_rows = []

    for ip_address in sorted(all_ips):
        alert_count = alert_counts.get(ip_address, 0)
        all_alert_count = all_alert_counts.get(ip_address, 0)
        dns_count = dns_counts.get(ip_address, 0)
        matched_category_counts = category_counts.get(ip_address, {})
        matched_categories = sorted(matched_category_counts)

        status = build_status(alert_count, dns_count, alert_threshold)
        reason, reaction = build_reason_and_reaction(
            ip_address,
            alert_count,
            dns_count,
            alert_threshold,
            matched_categories,
        )

        row = {
            "src_ip": ip_address,
            "alert_count": alert_count,
            "all_alert_count": all_alert_count,
            "dns_query_count": dns_count,
            "total_events": alert_count + dns_count,
            "alert_categories": "; ".join(matched_categories),
            "status": status,
            "reason": reason,
            "reaction": reaction,
        }

        for category in selected_categories:
            column_name = build_category_column_name(category)
            row[column_name] = matched_category_counts.get(category, 0)

        report_rows.append(row)

    if not report_rows:
        empty_row = {
            "src_ip": "нет данных",
            "alert_count": 0,
            "all_alert_count": 0,
            "dns_query_count": 0,
            "total_events": 0,
            "alert_categories": "",
            "status": "нет данных",
            "reason": "В логе не найдено подходящих событий.",
            "reaction": "Реакция не требуется.",
        }

        for category in selected_categories:
            column_name = build_category_column_name(category)
            empty_row[column_name] = 0

        report_rows.append(empty_row)

    dataframe = pd.DataFrame(report_rows)
    dataframe["status_order"] = dataframe["status"].map(
        {
            "подозрительный": 0,
            "норма": 1,
            "нет данных": 2,
        }
    )
    dataframe = dataframe.sort_values(
        by=["status_order", "alert_count", "dns_query_count", "src_ip"],
        ascending=[True, False, False, True],
    )
    dataframe = dataframe.drop(columns=["status_order"])

    return dataframe.reset_index(drop=True)



def save_suricata_report(dataframe):
    """таблицу анализа в CSV-файл"""
    dataframe.to_csv(SURICATA_REPORT_FILE, index=False, encoding="utf-8-sig")
    print(f"CSV-отчёт сохранён в файл: {SURICATA_REPORT_FILE}")



def save_suricata_graph(dataframe):
    """PNG график по выбранным категориям для 5 IP"""
    work_df = dataframe[dataframe["src_ip"] != "нет данных"].copy()

    if work_df.empty:
        print("График не построен, потому что подходящих данных нет.")
        return

    suspicious_df = work_df[work_df["status"] == "подозрительный"].copy()

    if not suspicious_df.empty:
        plot_df = suspicious_df
        title = "Топ-5 подозрительных IP по категориям alert"
    else:
        plot_df = work_df
        title = "Топ-5 IP по категориям alert"

    plot_df = plot_df.sort_values(
        by=["alert_count", "dns_query_count", "total_events"],
        ascending=False,
    ).head(TOP_IP_COUNT)

    category_columns = get_category_count_columns(plot_df)
    non_zero_columns = []

    for column_name in category_columns:
        if plot_df[column_name].sum() > 0:
            non_zero_columns.append(column_name)

    plt.figure(figsize=(12, 6))

    if not non_zero_columns:
        plt.bar(plot_df["src_ip"], plot_df["total_events"])
        plt.title("Топ-5 IP по учтённым событиям Suricata")
        plt.xlabel("IP-адрес")
        plt.ylabel("Количество событий")
        plt.xticks(rotation=45)
        plt.tight_layout()
        plt.savefig(SURICATA_GRAPH_FILE)
        plt.close()
        print(f"График сохранён в файл: {SURICATA_GRAPH_FILE}")
        return

    colors = list(plt.cm.tab10.colors)
    ip_positions = list(range(len(plot_df)))
    bar_count = len(non_zero_columns)
    bar_width = 0.8 / bar_count
    base_shift = (bar_count - 1) / 2

    for index, column_name in enumerate(non_zero_columns):
        category_name = column_name.replace("category_count: ", "")
        positions = []

        for position in ip_positions:
            positions.append(position + (index - base_shift) * bar_width)

        plt.bar(
            positions,
            plot_df[column_name],
            width=bar_width,
            label=category_name,
            color=colors[index % len(colors)],
        )

    plt.title(title)
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество alert")
    plt.xticks(ip_positions, plot_df["src_ip"], rotation=45)
    plt.legend(title="Категории alert")
    plt.tight_layout()
    plt.savefig(SURICATA_GRAPH_FILE)
    plt.close()

    print(f"График сохранён в файл: {SURICATA_GRAPH_FILE}")



def print_reactions(dataframe):
    """Показываем в консоли только подозрительные адреса"""
    suspicious_df = dataframe[dataframe["status"] == "подозрительный"]

    if suspicious_df.empty:
        print("Подозрительных IP-адресов не найдено.")
        return

    print("Найдены потенциально подозрительные адреса:")

    for _, row in suspicious_df.iterrows():
        print(
            f"IP: {row['src_ip']}, alert: {row['alert_count']}, "
            f"dns: {row['dns_query_count']}"
        )

        if row["alert_categories"]:
            print(f"Категории alert: {row['alert_categories']}")

        print(row["reason"])
        print(row["reaction"])



def run_suricata_mode():
    """Запускаем анализ логов Suricata в интерактивном режиме"""
    log_path = input("Введите путь к файлу eve.json: ").strip()
    events = parse_suricata_log(log_path)

    if not events:
        print("Не удалось получить события для анализа.")
        return

    available_categories = get_available_alert_categories(events)
    alert_threshold = ask_alert_threshold()
    include_rfc1918 = ask_include_rfc1918()
    allowed_categories = ask_allowed_categories(available_categories)

    report_df = build_suricata_report(
        events,
        alert_threshold=alert_threshold,
        include_rfc1918=include_rfc1918,
        allowed_categories=allowed_categories,
    )

    print_reactions(report_df)
    save_suricata_report(report_df)
    save_suricata_graph(report_df)

