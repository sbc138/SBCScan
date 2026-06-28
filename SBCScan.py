#!/usr/bin/python3

# -*- coding: utf-8 -*-
#SBCScan Version 1.0

#Este script en Python analiza logs de autenticación tanto de sistemas Linux como de Windows para detectar comportamientos sospechosos relacionados con seguridad.

import re
import os
import json
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime
from colorama import Fore, Style, init

SUSPICIOUS_EVENT_IDS = {
    "4625": "Inicio de sesión fallido",
    "4720": "Cuenta de usuario creada",
    "4726": "Cuenta de usuario eliminada",
    "4728": "Usuario añadido a grupo",
    "4729": "Usuario eliminado de grupo",
    "4768": "Solicitud de ticket TGT (Kerberos)",
    "4771": "Error de autenticación Kerberos",
    "4776": "Error de autenticación NTLM",
    "4672": "Inicio de sesión con privilegios",
    "7045": "Nuevo servicio instalado"
}

def parse_datetime_input(prompt):
    while True:
        date_str = input(prompt + " (YYYY-MM-DD HH:MM:SS o Enter para omitir): ").strip()
        if not date_str:
            return None
        try:
            return datetime.strptime(date_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            print("❌ Formato inválido. Intenta de nuevo.")

def extract_timestamp(line):
    try:
        match = re.search(r'\w{3} +\d+ \d{2}:\d{2}:\d{2}', line)
        if match:
            current_year = datetime.now().year
            return datetime.strptime(f"{current_year} {match.group()}", "%Y %b %d %H:%M:%S")
    except:
        pass
    return None

def parse_linux_log(file_path, start_time=None, end_time=None):
    patterns = [
        re.compile(r'Failed password for (?:invalid user )?(?P<user>\w+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'),
        re.compile(r'authentication failure.*rhost=(?P<ip>\d+\.\d+\.\d+\.\d+).*user=(?P<user>\w+)'),
        re.compile(r'authentication refused for (?P<user>\w+) from (?P<ip>\d+\.\d+\.\d+\.\d+)')
    ]
    user_failures = defaultdict(list)
    ip_failures = defaultdict(int)

    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            timestamp = extract_timestamp(line)
            if start_time and end_time and timestamp:
                if not (start_time <= timestamp <= end_time):
                    continue
            for pattern in patterns:
                match = pattern.search(line)
                if match:
                    user = match.group('user')
                    ip = match.group('ip')
                    user_failures[user].append(ip)
                    ip_failures[ip] += 1
                    break
    return user_failures, ip_failures

def parse_windows_event_log(xml_file_path, start_time=None, end_time=None):
    user_failures = defaultdict(list)
    ip_failures = defaultdict(int)
    event_summary = defaultdict(list)

    tree = ET.parse(xml_file_path)
    root = tree.getroot()

    for event in root.findall(".//Event"):
        timestamp = None
        time_elem = event.find("./System/TimeCreated")
        if time_elem is not None:
            ts = time_elem.attrib.get("SystemTime", "")
            if ts:
                try:
                    timestamp = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
                    if start_time and end_time and not (start_time <= timestamp <= end_time):
                        continue
                except:
                    pass

        event_id_elem = event.find("./System/EventID")
        if event_id_elem is None:
            continue
        event_id = event_id_elem.text.strip()

        if event_id in SUSPICIOUS_EVENT_IDS:
            entry = {"event_id": event_id, "timestamp": str(timestamp) if timestamp else "desconocido"}
            for data in event.findall(".//Data"):
                name = data.attrib.get("Name", "")
                if name == "TargetUserName":
                    entry["user"] = data.text
                elif name == "IpAddress":
                    if data.text and data.text != "-":
                        entry["ip"] = data.text
                elif name == "ServiceName":
                    entry["service"] = data.text

            event_summary[event_id].append(entry)

            if event_id == "4625" and "user" in entry and "ip" in entry:
                user_failures[entry["user"]].append(entry["ip"])
                ip_failures[entry["ip"]] += 1

    return user_failures, ip_failures, event_summary

def detect_anomalies(user_failures, ip_failures, user_threshold=3, ip_threshold=3):
    sus_users = {u: ips for u, ips in user_failures.items() if len(ips) >= user_threshold}
    sus_ips = {ip: c for ip, c in ip_failures.items() if c >= ip_threshold}
    return sus_users, sus_ips

def detect_brute_force(user_failures, ip_failures, user_threshold=5, ip_threshold=10):
    bf_users = {u: ips for u, ips in user_failures.items() if len(ips) >= user_threshold}
    bf_ips = {ip: c for ip, c in ip_failures.items() if c >= ip_threshold}
    return bf_users, bf_ips

def print_summary(user_failures, ip_failures, sus_users, sus_ips, brute_users, brute_ips, event_summary=None):
    print("\n--- Resumen de intentos fallidos ---")
    for user, ips in user_failures.items():
        print(f"Usuario: {user} - {len(ips)} fallos")

    print("\n--- Usuarios sospechosos ---")
    for user in sus_users:
        print(f"{user} ({len(sus_users[user])} fallos)")

    print("\n--- IPs sospechosas ---")
    for ip in sus_ips:
        print(f"{ip} ({sus_ips[ip]} fallos)")

    if brute_users or brute_ips:
        print("\n--- Posibles ataques de fuerza bruta ---")
        for user in brute_users:
            print(f"⚠️ Usuario atacado: {user} ({len(brute_users[user])} IPs)")
        for ip in brute_ips:
            print(f"⚠️ IP sospechosa: {ip} ({brute_ips[ip]} intentos)")
    else:
        print("\n✅ No se detectaron ataques de fuerza bruta.")

    if event_summary:
        print("\n--- Eventos sospechosos (Windows) ---")
        for eid, eventos in event_summary.items():
            print(f"\n[{eid}] {SUSPICIOUS_EVENT_IDS[eid]} ({len(eventos)} eventos)")
            for e in eventos:
                info = ", ".join(f"{k}: {v}" for k, v in e.items() if k != "event_id")
                print(f"  - {info}")

def export_to_json(data, file_name):
    with open(file_name, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=4)
    print(f"\n✅ Exportado a JSON: {file_name}")

def export_to_xml(data, file_name):
    root = ET.Element("reporte")
    for k, v in data.items():
        sec = ET.SubElement(root, k)
        if isinstance(v, dict):
            for sk, sv in v.items():
                entry = ET.SubElement(sec, "item", name=str(sk))
                if isinstance(sv, list):
                    for i in sv:
                        ET.SubElement(entry, "ip").text = str(i)
                else:
                    entry.text = str(sv)
    tree = ET.ElementTree(root)
    tree.write(file_name, encoding="utf-8", xml_declaration=True)
    print(f"✅ Exportado a XML: {file_name}")

def main():
    print("=== ANALIZADOR DE LOGS ===")
    tipo = input("Tipo de log (linux/windows): ").strip().lower()
    ruta = input("Ruta del archivo de log: ").strip()
    if not os.path.isfile(ruta):
        print("❌ Archivo no encontrado.")
        return

    start = parse_datetime_input("Fecha inicio")
    end = parse_datetime_input("Fecha fin")

    if tipo == "linux":
        u, i = parse_linux_log(ruta, start, end)
        su, si = detect_anomalies(u, i)
        bu, bi = detect_brute_force(u, i)
        print_summary(u, i, su, si, bu, bi)
        exp = input("¿Exportar reporte? (s/n): ").strip().lower()
        if exp == "s":
            export_to_json({"user_failures": u, "ip_failures": i, "sus_users": su, "sus_ips": si}, "linux.json")
            export_to_xml({"user_failures": u, "ip_failures": i, "sus_users": su, "sus_ips": si}, "linux.xml")
    elif tipo == "windows":
        u, i, ev = parse_windows_event_log(ruta, start, end)
        su, si = detect_anomalies(u, i)
        bu, bi = detect_brute_force(u, i)
        print_summary(u, i, su, si, bu, bi, ev)
        exp = input("¿Exportar reporte? (s/n): ").strip().lower()
        if exp == "s":
            export_to_json({"user_failures": u, "ip_failures": i, "sus_users": su, "sus_ips": si, "events": ev}, "windows.json")
            export_to_xml({"user_failures": u, "ip_failures": i, "sus_users": su, "sus_ips": si}, "windows.xml")
    else:
        print("❌ Tipo de log no válido. Usa linux o windows.")

if __name__ == "__main__":
    main()
