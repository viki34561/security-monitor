import json
import os
from datetime import datetime, timezone

import pandas as pd
import requests
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

try:
    import seaborn as sns
    sns.set_theme(style="whitegrid")
except Exception:
    pass


# ------------------------------------------------------------------
# Настройки
# ------------------------------------------------------------------

LOG_DIR = "logs"
DATA_DIR = "data"

SURICATA_LOG_FILE = os.path.join(LOG_DIR, "suricata_eve.json")
VULNERS_SAMPLE_FILE = os.path.join(DATA_DIR, "vulners_sample.json")

REPORT_JSON_FILE = "report.json"
REPORT_CSV_FILE = "threats.csv"
GRAPH_PNG_FILE = "threat_graph.png"

CVSS_THRESHOLD = 7.0
DNS_THRESHOLD = 5

EMAIL_TO = "v8648088@gmail.com"
TELEGRAM_TO = "@v8648088"

# --- Загрузка ключа из файла .env ---
if os.path.exists(".env"):
    with open(".env", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VULNERS_API_KEY="):
                os.environ["VULNERS_API_KEY"] = line.strip().split("=", 1)[1]

VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")


def now_iso():
    """Возвращает текущее время UTC в формате ISO."""
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------------
# Создание примеров данных
# ------------------------------------------------------------------

def ensure_sample_files():
    """
    Создаёт примеры логов Suricata и данные об уязвимостях,
    если их ещё не существует.
    """
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)

    if not os.path.exists(SURICATA_LOG_FILE):
        events = [
            {
                "timestamp": "2026-12-21T09:00:01.000000+0000",
                "event_type": "alert",
                "src_ip": "192.168.10.15",
                "dest_ip": "10.0.0.8",
                "proto": "TCP",
                "dest_port": 445,
                "alert": {
                    "signature": "ET EXPLOIT SMB Brute Force",
                    "severity": 1,
                    "category": "Attempted Administrator Privilege Gain"
                }
            },
            {
                "timestamp": "2026-12-21T09:01:10.000000+0000",
                "event_type": "alert",
                "src_ip": "203.0.113.77",
                "dest_ip": "10.0.0.8",
                "proto": "TCP",
                "dest_port": 22,
                "alert": {
                    "signature": "ET SCAN SSH Brute Force",
                    "severity": 2,
                    "category": "Attempted Information Leak"
                }
            },
            {
                "timestamp": "2026-12-21T09:02:35.000000+0000",
                "event_type": "alert",
                "src_ip": "198.51.100.23",
                "dest_ip": "10.0.0.9",
                "proto": "TCP",
                "dest_port": 80,
                "alert": {
                    "signature": "ET WEB_SERVER SQL Injection Attempt",
                    "severity": 1,
                    "category": "Web Application Attack"
                }
            },
            {
                "timestamp": "2026-12-21T09:03:12.000000+0000",
                "event_type": "alert",
                "src_ip": "192.0.2.99",
                "dest_ip": "10.0.0.10",
                "proto": "ICMP",
                "dest_port": 0,
                "alert": {
                    "signature": "ET POLICY ICMP Ping Detected",
                    "severity": 3,
                    "category": "Potential Corporate Privacy Violation"
                }
            }
        ]

        # Подозрительный хост с большим количеством DNS-запросов
        for i in range(1, 7):
            events.append(
                {
                    "timestamp": f"2026-12-21T09:10:{i:02d}.000000+0000",
                    "event_type": "dns",
                    "src_ip": "192.168.10.88",
                    "dest_ip": "8.8.8.8",
                    "proto": "UDP",
                    "dest_port": 53,
                    "dns": {
                        "rrname": f"dga-domain-{i}.example.net",
                        "type": "query"
                    }
                }
            )

        # Обычная безопасная DNS-активность
        for i in range(1, 3):
            events.append(
                {
                    "timestamp": f"2026-12-21T09:20:{i:02d}.000000+0000",
                    "event_type": "dns",
                    "src_ip": "192.168.10.20",
                    "dest_ip": "8.8.8.8",
                    "proto": "UDP",
                    "dest_port": 53,
                    "dns": {
                        "rrname": f"safe-site-{i}.example.com",
                        "type": "query"
                    }
                }
            )

        with open(SURICATA_LOG_FILE, "w", encoding="utf-8") as f:
            for event in events:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")

        print(f"Создан пример логов Suricata: {SURICATA_LOG_FILE}")

    if not os.path.exists(VULNERS_SAMPLE_FILE):
        vulns = [
            {
                "id": "CVE-2024-1001",
                "title": "Remote Code Execution in DemoCMS",
                "cvss": 9.8,
                "exploit_available": True
            },
            {
                "id": "CVE-2024-1002",
                "title": "SQL Injection in DemoShop",
                "cvss": 8.6,
                "exploit_available": True
            },
            {
                "id": "CVE-2024-1003",
                "title": "Privilege Escalation in DemoKernel",
                "cvss": 7.8,
                "exploit_available": False
            },
            {
                "id": "CVE-2024-1004",
                "title": "Cross-Site Scripting in DemoForum",
                "cvss": 6.1,
                "exploit_available": False
            }
        ]

        with open(VULNERS_SAMPLE_FILE, "w", encoding="utf-8") as f:
            json.dump(vulns, f, ensure_ascii=False, indent=2)

        print(f"Создан пример данных об уязвимостях: {VULNERS_SAMPLE_FILE}")


# ------------------------------------------------------------------
# Загрузка данных
# ------------------------------------------------------------------

def load_jsonl(path):
    """
    Загружает файл JSON Lines.
    Каждая строка в файле представляет собой отдельный JSON-объект.
    """
    events = []

    if not os.path.exists(path):
        print(f"Файл не найден: {path}")
        return events

    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"Пропущена повреждённая строка в {path}")

    return events


def load_vulners_sample():
    """Загружает подготовленные данные об уязвимостях."""
    if not os.path.exists(VULNERS_SAMPLE_FILE):
        print(f"Файл не найден: {VULNERS_SAMPLE_FILE}")
        return pd.DataFrame()

    try:
        with open(VULNERS_SAMPLE_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return pd.DataFrame(data)
    except Exception as exc:
        print(f"Не удалось загрузить данные об уязвимостях: {exc}")
        return pd.DataFrame()


def fetch_vulners_dataframe():
    """
    Получает данные об уязвимостях.

    Если задан VULNERS_API_KEY, скрипт пытается использовать API Vulners.
    Если ключа нет или API недоступен, используются локальные примеры данных.
    """
    if VULNERS_API_KEY:
        url = "https://vulners.com/api/v3/search/lucene/"
        params = {
            "query": f"cvss.score:[{CVSS_THRESHOLD} TO 10]",
            "skip": 0,
            "take": 10,
            "apiKey": VULNERS_API_KEY
        }
        headers = {
            "User-Agent": "python-security-homework"
        }

        try:
            response = requests.get(url, params=params, headers=headers, timeout=5)

            if response.status_code == 429:
                print("Превышен лимит запросов к Vulners API. Используются учебные данные.")
                return load_vulners_sample()

            response.raise_for_status()
            payload = response.json()

            data = payload.get("data") or {}
            docs = data.get("search") or []

            rows = []

            for doc in docs:
                source = doc.get("_source") or {}

                cvss_obj = source.get("cvss")
                if isinstance(cvss_obj, dict):
                    cvss_raw = cvss_obj.get("score")
                else:
                    cvss_raw = cvss_obj

                try:
                    cvss = float(cvss_raw)
                except Exception:
                    cvss = 0.0

                rows.append(
                    {
                        "id": doc.get("id", ""),
                        "title": source.get("title", ""),
                        "cvss": cvss,
                        "exploit_available": bool(source.get("exploit_available", False))
                    }
                )

            if rows:
                print("Загружены данные об уязвимостях из Vulners API")
                return pd.DataFrame(rows)

        except Exception as exc:
            print(f"Ошибка Vulners API: {exc}. Используются учебные данные.")

    else:
        print("VULNERS_API_KEY не задан. Используются учебные данные об уязвимостях.")

    return load_vulners_sample()


def suricata_to_dataframe(events):
    """Преобразует события Suricata в pandas DataFrame."""
    rows = []

    for event in events:
        event_type = event.get("event_type")

        if event_type == "alert":
            alert = event.get("alert", {})
            rows.append(
                {
                    "record_type": "alert",
                    "timestamp": event.get("timestamp", ""),
                    "src_ip": event.get("src_ip", ""),
                    "dest_ip": event.get("dest_ip", ""),
                    "proto": event.get("proto", ""),
                    "dest_port": event.get("dest_port", ""),
                    "signature": alert.get("signature", ""),
                    "category": alert.get("category", ""),
                    "severity": alert.get("severity", 3)
                }
            )

        elif event_type == "dns":
            dns = event.get("dns", {})
            rows.append(
                {
                    "record_type": "dns",
                    "timestamp": event.get("timestamp", ""),
                    "src_ip": event.get("src_ip", ""),
                    "dest_ip": event.get("dest_ip", ""),
                    "proto": event.get("proto", ""),
                    "dest_port": event.get("dest_port", 53),
                    "dns_query": dns.get("rrname", ""),
                    "dns_type": dns.get("type", "")
                }
            )

    return pd.DataFrame(rows)


# ------------------------------------------------------------------
# Анализ данных
# ------------------------------------------------------------------

def analyze_suricata(df):
    """
    Анализирует данные Suricata:
    - алерты с высоким уровнем опасности;
    - хосты со слишком большим количеством DNS-запросов.
    """
    threats = []

    if df.empty:
        return threats

    alerts = df[df["record_type"] == "alert"]

    for _, row in alerts.iterrows():
        try:
            severity = int(row.get("severity", 3))
        except Exception:
            severity = 3

        # В Suricata уровень 1 обычно высокий, 2 — средний, 3 — низкий
        if severity <= 2:
            score = 9.0 if severity == 1 else 7.0

            threats.append(
                {
                    "timestamp": row.get("timestamp", now_iso()),
                    "source": "suricata_logs",
                    "type": "network_alert",
                    "indicator": row.get("src_ip", "unknown"),
                    "description": f"{row.get('signature', '')}; destination={row.get('dest_ip', '')}:{row.get('dest_port', '')}",
                    "severity_score": score
                }
            )

    dns = df[df["record_type"] == "dns"]

    if not dns.empty:
        counts = dns.groupby("src_ip").size().reset_index(name="dns_count")
        suspicious = counts[counts["dns_count"] >= DNS_THRESHOLD]

        for _, row in suspicious.iterrows():
            threats.append(
                {
                    "timestamp": now_iso(),
                    "source": "suricata_logs",
                    "type": "suspicious_dns",
                    "indicator": row["src_ip"],
                    "description": f"Слишком много DNS-запросов: {int(row['dns_count'])}",
                    "severity_score": 7.5
                }
            )

    return threats


def analyze_vulners(df):
    """
    Анализирует данные об уязвимостях.
    Ищет уязвимости с высоким показателем CVSS.
    """
    threats = []

    if df.empty or "cvss" not in df.columns:
        return threats

    high_risk = df[df["cvss"] >= CVSS_THRESHOLD]

    for _, row in high_risk.iterrows():
        threats.append(
            {
                "timestamp": now_iso(),
                "source": "vulners",
                "type": "vulnerability",
                "indicator": row.get("id", "unknown"),
                "description": row.get("title", ""),
                "severity_score": float(row.get("cvss", 0.0))
            }
        )

    return threats


# ------------------------------------------------------------------
# Реагирование на угрозы
# ------------------------------------------------------------------

def respond_to_threats(threats):
    """
    Простое имитируемое реагирование:
    - блокировка подозрительного IP из Suricata;
    - уведомление об уязвимости.
    """
    actions = []
    seen = set()

    for threat in threats:
        key = (
            threat.get("source"),
            threat.get("type"),
            threat.get("indicator")
        )

        if key in seen:
            continue

        seen.add(key)

        if threat.get("source") == "suricata_logs":
            action = "block_ip"
            message = (
                f"Имитация блокировки IP {threat.get('indicator')}. "
                      )
        else:
            action = "notify"
            message = (
                f"Уведомление об уязвимости {threat.get('indicator')} "
                      )

        print(f"[РЕАГИРОВАНИЕ] {message}")

        actions.append(
            {
                "timestamp": now_iso(),
                "source": threat.get("source", ""),
                "type": threat.get("type", ""),
                "indicator": threat.get("indicator", ""),
                "action": action,
                "message": message
            }
        )

    return actions


# ------------------------------------------------------------------
# Формирование отчётов и визуализация
# ------------------------------------------------------------------

def save_reports(threats, actions):
    """Сохраняет отчёт в JSON и таблицу угроз в CSV."""
    threats_df = pd.DataFrame(
        threats,
        columns=[
            "timestamp",
            "source",
            "type",
            "indicator",
            "description",
            "severity_score"
        ]
    )

    actions_df = pd.DataFrame(
        actions,
        columns=[
            "timestamp",
            "source",
            "type",
            "indicator",
            "action",
            "message"
        ]
    )

    if not threats_df.empty:
        threats_by_source = {
            str(key): int(value)
            for key, value in threats_df["source"].value_counts().items()
        }
        threats_by_type = {
            str(key): int(value)
            for key, value in threats_df["type"].value_counts().items()
        }
    else:
        threats_by_source = {}
        threats_by_type = {}

    report = {
        "generated_at": now_iso(),
        "sources": [
            "suricata_logs",
            "vulners_data"
        ],
        "summary": {
            "total_threats": int(len(threats_df)),
            "threats_by_source": threats_by_source,
            "threats_by_type": threats_by_type
        },
        "threats": threats,
        "actions": actions
    }

    with open(REPORT_JSON_FILE, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    threats_df.to_csv(REPORT_CSV_FILE, index=False, encoding="utf-8")

    print(f"Сохранён JSON-отчёт: {REPORT_JSON_FILE}")
    print(f"Сохранён CSV-отчёт: {REPORT_CSV_FILE}")

    return threats_df


def make_graph(threats_df):
    """Строит топ-5 угроз по уровню опасности."""
    if threats_df.empty:
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.text(0.5, 0.5, "Угрозы не найдены", ha="center", va="center", fontsize=16)
        ax.axis("off")
        fig.savefig(GRAPH_PNG_FILE, dpi=200, bbox_inches="tight")
        plt.close(fig)
        print(f"Сохранён график: {GRAPH_PNG_FILE}")
        return

    graph_df = threats_df.groupby("indicator", as_index=False)["severity_score"].max()
    graph_df = graph_df.sort_values("severity_score", ascending=False).head(5)

    fig, ax = plt.subplots(figsize=(10, 6))

    bars = ax.bar(
        graph_df["indicator"],
        graph_df["severity_score"],
        color="tomato"
    )

    ax.set_title("Топ-5 угроз по уровню опасности")
    ax.set_xlabel("Индикатор")
    ax.set_ylabel("Уровень опасности")
    ax.set_ylim(0, 10)

    for bar in bars:
        height = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            height + 0.1,
            f"{height:.1f}",
            ha="center",
            va="bottom",
            fontsize=9
        )

    plt.xticks(rotation=25, ha="right")
    plt.tight_layout()
    plt.savefig(GRAPH_PNG_FILE, dpi=200)
    plt.close(fig)

    print(f"Сохранён график: {GRAPH_PNG_FILE}")


# ------------------------------------------------------------------
# Главная функция
# ------------------------------------------------------------------

def main():
    print("=== Инструмент мониторинга угроз ===")

    # Этап 1. Подготовка и сбор данных
    ensure_sample_files()

    events = load_jsonl(SURICATA_LOG_FILE)
    suricata_df = suricata_to_dataframe(events)
    vulners_df = fetch_vulners_dataframe()

    # Этап 2. Анализ данных
    threats = []
    threats.extend(analyze_suricata(suricata_df))
    threats.extend(analyze_vulners(vulners_df))

    threats.sort(key=lambda item: item["severity_score"], reverse=True)

    # Этап 3. Реагирование на угрозы
    actions = respond_to_threats(threats)

    # Этап 4. Сохранение отчётов и графика
    threats_df = save_reports(threats, actions)
    make_graph(threats_df)

    print("Готово.")
    print("Проверьте следующие файлы:")
    print("  - report.json")
    print("  - threats.csv")
    print("  - threat_graph.png")
    print("  - logs/suricata_eve.json")
    print("  - data/vulners_sample.json")


if __name__ == "__main__":
    main()
