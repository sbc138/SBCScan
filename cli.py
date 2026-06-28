#!/usr/bin/python3
# -*- coding: utf-8 -*-

import cmd
import os
from datetime import datetime
from SBCScan import (
    parse_linux_log,
    parse_windows_event_log,
    detect_anomalies,
    detect_brute_force,
    print_summary,
    export_to_json,
    export_to_xml,
)

class SBCScanCLI(cmd.Cmd):
    intro = "Bienvenido al intérprete de comandos de SBCScan. Escribe 'help' para ver los comandos disponibles."
    prompt = "(SBCScan) "
    file_path = None
    log_type = None
    start_time = None
    end_time = None

    def do_load(self, arg):
        'Cargar archivo de log: load linux/windows ruta/al/archivo.log'
        args = arg.split()
        if len(args) != 2:
            print("Uso: load <linux/windows> <ruta>")
            return
        tipo, ruta = args
        if not os.path.isfile(ruta):
            print("❌ Archivo no encontrado.")
            return
        self.log_type = tipo.lower()
        self.file_path = ruta
        print(f"✅ Log {self.log_type} cargado desde: {ruta}")

    def do_set_range(self, arg):
        'Establecer rango de fechas: set_range "YYYY-MM-DD HH:MM:SS" "YYYY-MM-DD HH:MM:SS"'
        args = arg.split('"')
        try:
            self.start_time = datetime.strptime(args[1], "%Y-%m-%d %H:%M:%S")
            self.end_time = datetime.strptime(args[3], "%Y-%m-%d %H:%M:%S")
            print(f"✅ Rango definido: {self.start_time} a {self.end_time}")
        except:
            print("❌ Formato incorrecto. Usa comillas: \"YYYY-MM-DD HH:MM:SS\"")

    def do_analyze(self, arg):
        'Analizar log cargado'
        if not self.file_path or not self.log_type:
            print("❌ Primero usa 'load' para cargar el archivo.")
            return

        if self.log_type == "linux":
            u, i = parse_linux_log(self.file_path, self.start_time, self.end_time)
            su, si = detect_anomalies(u, i)
            bu, bi = detect_brute_force(u, i)
            print_summary(u, i, su, si, bu, bi)
            self._store_result(u, i, su, si, bu, bi, None)
        elif self.log_type == "windows":
            u, i, ev = parse_windows_event_log(self.file_path, self.start_time, self.end_time)
            su, si = detect_anomalies(u, i)
            bu, bi = detect_brute_force(u, i)
            print_summary(u, i, su, si, bu, bi, ev)
            self._store_result(u, i, su, si, bu, bi, ev)
        else:
            print("❌ Tipo de log no válido.")

    def do_export(self, arg):
        'Exportar resultados: export'
        if not hasattr(self, 'last_result'):
            print("❌ Ejecuta 'analyze' antes de exportar.")
            return
        json_file = f"{self.log_type}_export.json"
        xml_file = f"{self.log_type}_export.xml"
        export_to_json(self.last_result, json_file)
        export_to_xml(self.last_result, xml_file)

    def do_exit(self, arg):
        'Salir del intérprete'
        print("Saliendo del intérprete.")
        return True

    def _store_result(self, u, i, su, si, bu, bi, ev=None):
        self.last_result = {
            "user_failures": u,
            "ip_failures": i,
            "sus_users": su,
            "sus_ips": si,
            "brute_users": bu,
            "brute_ips": bi
        }
        if ev:
            self.last_result["events"] = ev

if __name__ == '__main__':
    SBCScanCLI().cmdloop()