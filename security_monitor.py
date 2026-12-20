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

EMAIL_TO = "viki34561@ya.ru"
TELEGRAM_TO = "@viki34561"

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
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)

    if not os.path.exists(SURICATA_LOG_FILE):
        events = [
            {"timestamp": "2026-12-21T09:00:01.000000+0000", "event_type": "alert", "src_ip": "192.168.10.15", "dest_ip": "10.0.0.8", "proto": "TCP", "dest_port": 445, "alert": {"signature": "ET EXPLOIT SMB Brute Force", "severity": 1, "category": "Attempted Administrator Privilege Gain"}},
            {"timestamp": "2026-12-21T09:01:10.000000+0000", "event_type": "alert", "src_ip": "203.0.113.77", "dest_ip": "10.0.0.8", "proto": "TCP", "dest_port": 22, "alert": {"signature": "ET SCAN SSH Brute Force", "severity": 2, "category": "Attempted Information Leak"}},
            {"timestamp": "2026-12-21T09:02:35.000000+0000", "event_type": "alert", "src_ip": "198.51.100.23", "dest_ip": "10.0.0.9", "proto": "TCP", "dest_port": 80, "alert": {"signature": "ET WEB_SERVER SQL Injection Attempt", "severity": 1, "category": "Web Application Attack"}},
            {"timestamp": "2026-12-21T09:03:12.000000+0000", "event_type": "alert", "src_ip": "192.0.2.99", "dest_ip": "10.0.0.10", "proto": "ICMP", "dest_port": 0, "alert": {"signature": "ET POLICY ICMP Ping Detected", "severity": 3, "category": "Potential Corporate Privacy Violation"}}
        ]
        for i in range(1, 7):
            events.append({"timestamp": f"2026-12-21T09:10:{i:02d}.000000+0000", "event_type": "dns", "src_ip": "192.168.10.88", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53, "dns": {"rrname": f"dga-domain-{i}.example.net", "type": "query"}})
        for i in range(1, 3):
            events.append({"timestamp": f"2026-12-21T09:20:{i:02d}.000000+0000", "event_type": "dns", "src_ip": "192.168.10.20", "dest_ip": "8.8.8.8", "proto": "UDP", "dest_port": 53, "dns": {"rrname": f"safe-site-{i}.example.com", "type": "query"}})

        with open(SURICATA_LOG_FILE, "w", encoding="utf-8") as f:
            for event in events:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        print(f"Создан пример логов Suricata: {SURICATA_LOG_FILE}")

    if not os.path.exists(VULNERS_SAMPLE_FILE):
        vulns = [
            {"id": "CVE-2024-1001", "title": "Remote Code Execution in DemoCMS", "cvss": 9.8, "exploit_available": True},
            {"id": "CVE-2024-1002", "title": "SQL Injection in DemoShop", "cvss": 8.6, "exploit_available": True},
            {"id": "CVE-2024-1003", "title": "Privilege Escalation in DemoKernel", "cvss": 7.8, "exploit_available": False},
            {"id": "CVE-2024-1004", "title": "Cross-Site Scripting in DemoForum", "cvss": 6.1, "exploit_available": False}
        ]
        with open(VULNERS_SAMPLE_FILE, "w", encoding="utf-8") as f:
            json.dump(vulns, f, ensure_ascii=False, indent=2)
        print(f"Создан пример данных об уязвимостях: {VULNERS_SAMPLE_FILE}")


# ------------------------------------------------------------------
# Загрузка данных
# ------------------------------------------------------------------

def load_jsonl(path):
    events = []
    if not os.path.exists(path):
        print(f"Файл не найден: {path}")
        return events
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"Пропущена повреждённая строка в {path}")
    return events


def load_vulners_sample():
    if not os.path.exists(VULNERS_SAMPLE_FILE):
        return pd.DataFrame()
    try:
        with open(VULNERS_SAMPLE_FILE, encoding="utf-8") as f:
            return pd.DataFrame(json.load(f))
    except Exception:
        return pd.DataFrame()


def detect_services_from_logs(df):
    port_to_service = {
        22: {"product": "openssh", "version": "8.0"},
        25: {"product": "sendmail", "version": "8.15"},
        53: {"product": "bind", "version": "9.11"},
        80: {"product": "apache", "version": "2.4"},
        443: {"product": "nginx", "version": "1.18"},
        445: {"product": "samba", "version": "4.10"},
        3306: {"product": "mysql", "version": "5.7"},
        3389: {"product": "rdp", "version": "10.0"}
    }
    services = []
    seen_ports = set()
    if df.empty or "dest_port" not in df.columns:
        return [{"product": "openssh", "version": "8.0"}, {"product": "apache", "version": "2.4"}]
    
    for port in df["dest_port"]:
        try:
            port_int = int(port)
            if port_int in port_to_service and port_int not in seen_ports:
                services.append(port_to_service[port_int])
                seen_ports.add(port_int)
        except (ValueError, TypeError):
            continue
    
    return services if services else [{"product": "openssh", "version": "8.0"}, {"product": "apache", "version": "2.4"}]


def fetch_vulners_dataframe():
    events = load_jsonl(SURICATA_LOG_FILE)
    suricata_df = suricata_to_dataframe(events)
    services = detect_services_from_logs(suricata_df)
    
    if VULNERS_API_KEY:
        url = "https://vulners.com/api/v4/audit/software/"
        headers = {"Content-Type": "application/json", "X-Api-Key": VULNERS_API_KEY}
        payload = {"software": services, "fields": []}
        
        try:
            response = requests.post(url, json=payload, headers=headers, timeout=10)
            
            if response.status_code in [403, 429]:
                print("Ошибка авторизации или лимит Vulners API. Используются учебные данные.")
                return load_vulners_sample()
            
            response.raise_for_status()
            payload_response = response.json()
            
            rows = []
            # Vulners v4 audit возвращает данные в поле "result"
            results = payload_response.get("result", [])
            
            for item in results:
                vulns = item.get("vulnerabilities", [])
                for vuln in vulns:
                    # CVSS может быть числом или словарём, обрабатываем оба варианта
                    cvss_data = vuln.get("cvss", 0.0)
                    if isinstance(cvss_data, dict):
                        cvss_score = cvss_data.get("score", 0.0)
                    else:
                        cvss_score = float(cvss_data) if cvss_data else 0.0
                        
                    rows.append({
                        "id": vuln.get("id", "Unknown"),
                        "title": vuln.get("title", "Unknown Vulnerability"),
                        "cvss": float(cvss_score),
                        "exploit_available": bool(vuln.get("exploit", False))
                    })
            
            if rows:
                print(f"✅ Загружены данные из Vulners API (найдено {len(rows)} уязвимостей)")
                return pd.DataFrame(rows)
            else:
                print("Vulners API не вернул уязвимостей для указанных сервисов. Используются учебные данные.")
                
        except Exception as exc:
            print(f"Ошибка при обращении к Vulners API. Используются учебные данные.")
    
    print("VULNERS_API_KEY не задан. Используются учебные данные.")
    return load_vulners_sample()

def suricata_to_dataframe(events):
    rows = []
    for event in events:
        event_type = event.get("event_type")
        if event_type == "alert":
            alert = event.get("alert", {})
            rows.append({
                "record_type": "alert", "timestamp": event.get("timestamp", ""),
                "src_ip": event.get("src_ip", ""), "dest_ip": event.get("dest_ip", ""),
                "proto": event.get("proto", ""), "dest_port": event.get("dest_port", ""),
                "signature": alert.get("signature", ""), "category": alert.get("category", ""),
                "severity": alert.get("severity", 3)
            })
        elif event_type == "dns":
            dns = event.get("dns", {})
            rows.append({
                "record_type": "dns", "timestamp": event.get("timestamp", ""),
                "src_ip": event.get("src_ip", ""), "dest_ip": event.get("dest_ip", ""),
                "proto": event.get("proto", ""), "dest_port": event.get("dest_port", 53),
                "dns_query": dns.get("rrname", ""), "dns_type": dns.get("type", "")
            })
    return pd.DataFrame(rows)


# ------------------------------------------------------------------
# Анализ данных
# ------------------------------------------------------------------

def analyze_suricata(df):
    threats = []
    if df.empty: return threats

    alerts = df[df["record_type"] == "alert"]
    for _, row in alerts.iterrows():
        try: severity = int(row.get("severity", 3))
        except: severity = 3
        if severity <= 2:
            threats.append({
                "timestamp": row.get("timestamp", now_iso()), "source": "suricata_logs",
                "type": "network_alert", "indicator": row.get("src_ip", "unknown"),
                "description": f"{row.get('signature', '')}; dest={row.get('dest_ip', '')}:{row.get('dest_port', '')}",
                "severity_score": 9.0 if severity == 1 else 7.0
            })

    dns = df[df["record_type"] == "dns"]
    if not dns.empty:
        counts = dns.groupby("src_ip").size().reset_index(name="dns_count")
        for _, row in counts[counts["dns_count"] >= DNS_THRESHOLD].iterrows():
            threats.append({
                "timestamp": now_iso(), "source": "suricata_logs", "type": "suspicious_dns",
                "indicator": row["src_ip"], "description": f"Слишком много DNS-запросов: {int(row['dns_count'])}",
                "severity_score": 7.5
            })
    return threats


def analyze_vulners(df):
    threats = []
    if df.empty or "cvss" not in df.columns: return threats
    for _, row in df[df["cvss"] >= CVSS_THRESHOLD].iterrows():
        threats.append({
            "timestamp": now_iso(), "source": "vulners", "type": "vulnerability",
            "indicator": row.get("id", "unknown"), "description": row.get("title", ""),
            "severity_score": float(row.get("cvss", 0.0))
        })
    return threats


# ------------------------------------------------------------------
# Реагирование и Отчёты
# ------------------------------------------------------------------

def respond_to_threats(threats):
    actions = []
    seen = set()
    for threat in threats:
        key = (threat.get("source"), threat.get("type"), threat.get("indicator"))
        if key in seen: continue
        seen.add(key)
        
        if threat.get("source") == "suricata_logs":
            action, msg = "block_ip", f"Имитация блокировки IP {threat.get('indicator')}. Уведомление в Telegram {TELEGRAM_TO} / email {EMAIL_TO}."
        else:
            action, msg = "notify", f"Уведомление об уязвимости {threat.get('indicator')} в Telegram {TELEGRAM_TO} / email {EMAIL_TO}."
        
        print(f"⚠️ [РЕАГИРОВАНИЕ] {msg}")
        actions.append({"timestamp": now_iso(), "source": threat.get("source", ""), "type": threat.get("type", ""), "indicator": threat.get("indicator", ""), "action": action, "message": msg})
    return actions


def save_reports(threats, actions):
    threats_df = pd.DataFrame(threats, columns=["timestamp", "source", "type", "indicator", "description", "severity_score"])
    actions_df = pd.DataFrame(actions, columns=["timestamp", "source", "type", "indicator", "action", "message"])
    
    report = {
        "generated_at": now_iso(), "sources": ["suricata_logs", "vulners_data"],
        "summary": {
            "total_threats": int(len(threats_df)),
            "threats_by_source": {str(k): int(v) for k, v in threats_df["source"].value_counts().items()} if not threats_df.empty else {},
            "threats_by_type": {str(k): int(v) for k, v in threats_df["type"].value_counts().items()} if not threats_df.empty else {}
        },
        "threats": threats, "actions": actions
    }
    
    with open(REPORT_JSON_FILE, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    threats_df.to_csv(REPORT_CSV_FILE, index=False, encoding="utf-8")
    print(f"✅ Сохранён JSON-отчёт: {REPORT_JSON_FILE}\n✅ Сохранён CSV-отчёт: {REPORT_CSV_FILE}")
    return threats_df


def make_graph(threats_df):
    if threats_df.empty:
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.text(0.5, 0.5, "Угрозы не найдены", ha="center", va="center", fontsize=16)
        ax.axis("off")
    else:
        graph_df = threats_df.groupby("indicator", as_index=False)["severity_score"].max().sort_values("severity_score", ascending=False).head(5)
        fig, ax = plt.subplots(figsize=(10, 6))
        bars = ax.bar(graph_df["indicator"], graph_df["severity_score"], color="tomato")
        ax.set_title("Топ-5 угроз по уровню опасности")
        ax.set_xlabel("Индикатор")
        ax.set_ylabel("Уровень опасности")
        ax.set_ylim(0, 10)
        for bar in bars:
            ax.text(bar.get_x() + bar.get_width() / 2.0, bar.get_height() + 0.1, f"{bar.get_height():.1f}", ha="center", va="bottom", fontsize=9)
        plt.xticks(rotation=25, ha="right")
    
    plt.tight_layout()
    plt.savefig(GRAPH_PNG_FILE, dpi=200)
    plt.close(fig)
    print(f"✅ Сохранён график: {GRAPH_PNG_FILE}")


# ------------------------------------------------------------------
# Главная функция
# ------------------------------------------------------------------

def main():
    print("=== 🛡️ Система мониторинга и реагирования на угрозы 🛡️ ===")
    ensure_sample_files()
    
    events = load_jsonl(SURICATA_LOG_FILE)
    suricata_df = suricata_to_dataframe(events)
    vulners_df = fetch_vulners_dataframe()
    
    threats = analyze_suricata(suricata_df) + analyze_vulners(vulners_df)
    threats.sort(key=lambda item: item["severity_score"], reverse=True)
    
    actions = respond_to_threats(threats)
    threats_df = save_reports(threats, actions)
    make_graph(threats_df)
    
    print("↪️ Готово. Проверьте файлы: report.json, threats.csv, threat_graph.png")

if __name__ == "__main__":
    main()