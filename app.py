"""
SentinelShield - Defensive cybersecurity audit & hardening toolkit (Windows)
Run: python app.py
For firewall changes, run as Administrator.
"""
from __future__ import annotations

import os
import json
import threading
import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext, simpledialog

from scanner import (
    run_full_scan,
    password_strength,
    get_local_ip,
    PORT_PROFILES,
    generate_html_report,
    compare_reports,
)
from firewall import (
    is_admin,
    get_status_summary,
    enable_firewall,
    set_default_policy,
    harden_basic,
    harden_enterprise,
    block_port,
    allow_port,
    block_ip,
    rule_app,
    list_sentinel_rules,
    remove_rule,
    export_firewall_policy,
    import_firewall_policy,
    FIREWALL_ON_STATES,
    enable_firewall_logging,
    disable_smbv1,
    disable_rdp,
    enable_rdp,
    disable_guest_account,
    auto_backup,
    restore_latest_backup,
)

APP_TITLE = "SentinelShield v2.0 - Auditoría defensiva y endurecimiento (Windows)"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
BACKUPS_DIR = os.path.join(BASE_DIR, "backups")


def ensure_dirs():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(BACKUPS_DIR, exist_ok=True)


class SentinelApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1280x820")
        self.minsize(1100, 720)
        self.configure(bg="#0f172a")
        self.last_report = None
        self.scan_running = False
        self._setup_style()
        self._build_ui()
        self._refresh_admin_status()
        self._log("Aplicación iniciada. Listo para escanear.")
        if not is_admin():
            self._log("Aviso: no eres Administrador. El escaneo funciona, pero aplicar cambios de firewall/endurecimiento puede fallar.")

    def _setup_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        bg = "#0f172a"; panel = "#111827"; fg = "#e5e7eb"; accent = "#2563eb"
        style.configure(".", background=bg, foreground=fg, fieldbackground="#1f2937", font=("Segoe UI", 10))
        style.configure("TFrame", background=bg)
        style.configure("Panel.TFrame", background=panel)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("Header.TLabel", font=("Segoe UI", 18, "bold"), foreground="#f8fafc", background=bg)
        style.configure("Sub.TLabel", font=("Segoe UI", 10), foreground="#94a3b8", background=bg)
        style.configure("TButton", padding=7, font=("Segoe UI", 10, "bold"))
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(12, 7), font=("Segoe UI", 10, "bold"))
        style.configure("Treeview", background="#0b1220", fieldbackground="#0b1220", foreground="#e5e7eb", rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background="#1f2937", foreground="#f3f4f6", font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", "#1d4ed8")])
        style.configure("TEntry", padding=5)
        style.configure("TCombobox", padding=4)

    def _build_ui(self):
        top = ttk.Frame(self)
        top.pack(fill="x", padx=20, pady=(14, 6))
        ttk.Label(top, text="🛡️ SentinelShield v2.0", style="Header.TLabel").pack(side="left")
        ttk.Label(top, text="  Auditoría defensiva + cortafuegos + endurecimiento (Windows)", style="Sub.TLabel").pack(side="left", padx=(8, 0), pady=(10, 0))
        self.admin_var = tk.StringVar(value="Comprobando permisos...")
        ttk.Label(top, textvariable=self.admin_var, style="Sub.TLabel").pack(side="right", pady=(10, 0))

        cards = ttk.Frame(self)
        cards.pack(fill="x", padx=20, pady=(0, 8))
        self.score_var = tk.StringVar(value="Puntuación: --/100")
        self.status_var = tk.StringVar(value="Estado: Sin escaneo")
        self.ip_var = tk.StringVar(value=f"IP local: {get_local_ip()}")
        self.last_scan_var = tk.StringVar(value="Último escaneo: nunca")
        for i, (label, var) in enumerate([("Seguridad", self.score_var), ("Estado", self.status_var), ("Equipo", self.ip_var), ("Actividad", self.last_scan_var)]):
            card = tk.Frame(cards, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
            card.grid(row=0, column=i, sticky="nsew", padx=5, ipadx=8, ipady=8)
            cards.columnconfigure(i, weight=1)
            tk.Label(card, text=label, bg="#111827", fg="#94a3b8", font=("Segoe UI", 9)).pack(anchor="w", padx=12, pady=(6, 0))
            tk.Label(card, textvariable=var, bg="#111827", fg="#f8fafc", font=("Segoe UI", 12, "bold"), wraplength=250, justify="left").pack(anchor="w", padx=12, pady=(2, 8))

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=20, pady=8)
        self.dashboard_tab = ttk.Frame(self.nb)
        self.scan_tab = ttk.Frame(self.nb)
        self.conn_tab = ttk.Frame(self.nb)
        self.firewall_tab = ttk.Frame(self.nb)
        self.password_tab = ttk.Frame(self.nb)
        self.reports_tab = ttk.Frame(self.nb)
        for tab, name in [(self.dashboard_tab, "Panel"), (self.scan_tab, "Escáner"), (self.conn_tab, "Conexiones/Procesos"), (self.firewall_tab, "Cortafuegos / Endurecimiento"), (self.password_tab, "Contraseñas"), (self.reports_tab, "Informes / Historial")]:
            self.nb.add(tab, text=name)
        self._build_dashboard(); self._build_scan_tab(); self._build_conn_tab(); self._build_firewall_tab(); self._build_password_tab(); self._build_reports_tab()

        log_frame = ttk.Frame(self)
        log_frame.pack(fill="both", expand=False, padx=20, pady=(0, 12))
        ttk.Label(log_frame, text="Registro de actividad", style="Sub.TLabel").pack(anchor="w", pady=(0, 3))
        self.log_text = scrolledtext.ScrolledText(log_frame, height=6, bg="#0b1220", fg="#d1d5db", insertbackground="white", relief="flat", font=("Consolas", 9))
        self.log_text.pack(fill="both", expand=True)
        self.log_text.configure(state="disabled")

    def _build_dashboard(self):
        f = self.dashboard_tab
        container = tk.Frame(f, bg="#0f172a")
        container.pack(fill="both", expand=True, padx=10, pady=10)
        left = tk.Frame(container, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        right = tk.Frame(container, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        right.pack(side="right", fill="both", expand=True, padx=(8, 0))
        tk.Label(left, text="Acciones rápidas", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 6))
        tk.Label(left, text="Audita tu sistema y aplica endurecimiento defensivo.", bg="#111827", fg="#94a3b8", font=("Segoe UI", 10)).pack(anchor="w", padx=16, pady=(0, 10))
        btns = tk.Frame(left, bg="#111827")
        btns.pack(anchor="w", padx=16, pady=6)
        def b(txt, cmd, color, r, c):
            tk.Button(btns, text=txt, command=cmd, bg=color, fg="white", activebackground="#1f2937", activeforeground="white",
                      relief="flat", font=("Segoe UI", 10, "bold"), padx=12, pady=9).grid(row=r, column=c, padx=5, pady=5, sticky="w")
        b("▶ Escaneo completo", self.start_scan, "#2563eb", 0, 0)
        b("🛡️ Endurecimiento básico", self.apply_hardening, "#059669", 0, 1)
        b("🏢 Plantilla empresa", self.apply_enterprise, "#0f766e", 1, 0)
        b("💾 Guardar informe", self.save_report, "#374151", 1, 1)
        b("📄 Exportar HTML", self.save_report_html, "#374151", 2, 0)
        b("🔄 Estado firewall", self.refresh_firewall_status, "#374151", 2, 1)
        tk.Label(left, text="Qué analiza (v2.0 completo):", bg="#111827", fg="#e5e7eb", font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=16, pady=(14, 6))
        for c in ["• Puertos abiertos (perfil rápido/estándar/completo o personalizado)", "• Firewall, Defender, RDP, SMBv1, UAC, Secure Boot, BitLocker", "• Cuenta Invitado, política de contraseñas, admins locales", "• Recursos compartidos, perfiles de red, Windows Update", "• Conexiones establecidas y puertos en escucha con proceso/PID", "• Recomendaciones + puntuación + comparación con informe anterior", "• Endurecimiento: firewall, bloqueo puertos/IP, logging, backup/restore"]:
            tk.Label(left, text=c, bg="#111827", fg="#cbd5e1", font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=1)
        tk.Label(left, text="Defensivo: solo para sistemas propios o con autorización.", bg="#111827", fg="#fbbf24", font=("Segoe UI", 9, "italic")).pack(anchor="w", padx=16, pady=(14, 14))
        tk.Label(right, text="Resumen de seguridad", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 6))
        self.summary_text = scrolledtext.ScrolledText(right, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 10), wrap="word")
        self.summary_text.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self._set_text(self.summary_text, "Aún no hay resultados.\n\nPulsa 'Escaneo completo' para generar un diagnóstico.")

    def _build_scan_tab(self):
        f = self.scan_tab
        top = tk.Frame(f, bg="#0f172a")
        top.pack(fill="x", padx=10, pady=10)
        tk.Label(top, text="Objetivo:", bg="#0f172a", fg="#e5e7eb").pack(side="left")
        self.target_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(top, textvariable=self.target_var, width=20).pack(side="left", padx=6)
        tk.Label(top, text="Perfil:", bg="#0f172a", fg="#e5e7eb").pack(side="left", padx=(8, 0))
        self.profile_var = tk.StringVar(value="estandar")
        ttk.Combobox(top, textvariable=self.profile_var, values=["rapido", "estandar", "completo"], width=10, state="readonly").pack(side="left", padx=6)
        tk.Label(top, text="Puertos custom (ej: 22,80,443 o 1-1024):", bg="#0f172a", fg="#e5e7eb").pack(side="left", padx=(8, 0))
        self.custom_ports_var = tk.StringVar(value="")
        ttk.Entry(top, textvariable=self.custom_ports_var, width=22).pack(side="left", padx=6)
        tk.Button(top, text="Escanear", command=self.start_scan, bg="#2563eb", fg="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=10, pady=5).pack(side="left", padx=4)
        tk.Button(top, text="Mi IP", command=lambda: self.target_var.set(get_local_ip()), bg="#374151", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)
        self.scan_progress = tk.StringVar(value="Listo.")
        tk.Label(top, textvariable=self.scan_progress, bg="#0f172a", fg="#93c5fd", font=("Segoe UI", 9)).pack(side="right")

        mid = tk.Frame(f, bg="#0f172a")
        mid.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        left = tk.Frame(mid, bg="#0f172a"); left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(left, text="Hallazgos de seguridad", bg="#0f172a", fg="#e5e7eb", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.findings_tree = ttk.Treeview(left, columns=("area", "riesgo", "detalle"), show="headings", height=16)
        for col, txt, w, a in [("area","Área",220,"w"),("riesgo","Riesgo",90,"center"),("detalle","Detalle",560,"w")]:
            self.findings_tree.heading(col, text=txt); self.findings_tree.column(col, width=w, anchor=a)
        self.findings_tree.pack(fill="both", expand=True, pady=(6, 0))
        for tag, color in [("Crítica","#fca5a5"),("Alta","#fdba74"),("Media","#fde68a"),("Baja","#86efac"),("Info","#cbd5e1")]:
            self.findings_tree.tag_configure(tag, foreground=color)

        right = tk.Frame(mid, bg="#0f172a"); right.pack(side="right", fill="both", expand=True, padx=(6, 0))
        tk.Label(right, text="Puertos abiertos detectados", bg="#0f172a", fg="#e5e7eb", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.ports_tree = ttk.Treeview(right, columns=("puerto","servicio","riesgo","descripcion"), show="headings", height=16)
        for col, txt, w, a in [("puerto","Puerto",70,"center"),("servicio","Servicio",110,"w"),("riesgo","Riesgo",90,"center"),("descripcion","Descripción",420,"w")]:
            self.ports_tree.heading(col, text=txt); self.ports_tree.column(col, width=w, anchor=a)
        self.ports_tree.pack(fill="both", expand=True, pady=(6, 0))
        for tag, color in [("Crítica","#fca5a5"),("Alta","#fdba74"),("Media","#fde68a"),("Baja","#86efac"),("Info","#cbd5e1")]:
            self.ports_tree.tag_configure(tag, foreground=color)

    def _build_conn_tab(self):
        f = self.conn_tab
        top = tk.Frame(f, bg="#0f172a")
        top.pack(fill="x", padx=10, pady=10)
        tk.Label(top, text="Puertos en escucha y conexiones (del último escaneo)", bg="#0f172a", fg="#e5e7eb", font=("Segoe UI", 11, "bold")).pack(side="left")
        tk.Button(top, text="Refrescar desde último informe", command=self._populate_connections, bg="#374151", fg="white", relief="flat", padx=8, pady=5).pack(side="right")
        paned = tk.Frame(f, bg="#0f172a")
        paned.pack(fill="both", expand=True, padx=10, pady=(0,10))
        up = tk.Frame(paned, bg="#0f172a"); up.pack(fill="both", expand=True)
        tk.Label(up, text="Puertos en escucha (proceso/PID)", bg="#0f172a", fg="#93c5fd", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.listen_tree = ttk.Treeview(up, columns=("proto","local","pid","proceso"), show="headings", height=10)
        for col, txt, w in [("proto","Proto",60),("local","Dirección local",260),("pid","PID",80),("proceso","Proceso",260)]:
            self.listen_tree.heading(col, text=txt); self.listen_tree.column(col, width=w, anchor="w")
        self.listen_tree.pack(fill="both", expand=True, pady=(4,8))
        low = tk.Frame(paned, bg="#0f172a"); low.pack(fill="both", expand=True)
        tk.Label(low, text="Conexiones establecidas (remotas)", bg="#0f172a", fg="#93c5fd", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.est_tree = ttk.Treeview(low, columns=("proto","local","remoto","pid","proceso"), show="headings", height=10)
        for col, txt, w in [("proto","Proto",60),("local","Local",220),("remoto","Remoto",220),("pid","PID",80),("proceso","Proceso",260)]:
            self.est_tree.heading(col, text=txt); self.est_tree.column(col, width=w, anchor="w")
        self.est_tree.pack(fill="both", expand=True, pady=(4,0))

    def _build_firewall_tab(self):
        f = self.firewall_tab
        outer = tk.Frame(f, bg="#0f172a")
        outer.pack(fill="both", expand=True, padx=10, pady=10)
        actions = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        actions.pack(fill="x", pady=(0, 8))
        tk.Label(actions, text="Acciones de cortafuegos (Windows)", bg="#111827", fg="#f8fafc", font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=(10, 2))
        tk.Label(actions, text="Requiere Administrador. Se crea un respaldo automático antes de aplicar plantillas.", bg="#111827", fg="#fbbf24", font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(0, 8))
        btnrow = tk.Frame(actions, bg="#111827"); btnrow.pack(fill="x", padx=12, pady=(0,10))
        def b(txt, cmd, color="#2563eb"):
            return tk.Button(btnrow, text=txt, command=cmd, bg=color, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=9, pady=7)
        for txt, cmd, col in [("Activar firewall", self.do_enable_firewall, "#2563eb"), ("Bloquear entrante / permitir saliente", self.do_default_policy, "#2563eb"),
                              ("Endurecimiento básico", self.apply_hardening, "#059669"), ("Plantilla empresa", self.apply_enterprise, "#0f766e"),
                              ("Habilitar logging firewall", self.do_enable_logging, "#374151"), ("Desactivar SMBv1", self.do_disable_smbv1, "#b45309"),
                              ("Desactivar RDP", self.do_disable_rdp, "#b45309"), ("Desactivar Invitado", self.do_disable_guest, "#b45309")]:
            b(txt, cmd, col).pack(side="left", padx=3, pady=2)
        btnrow2 = tk.Frame(actions, bg="#111827"); btnrow2.pack(fill="x", padx=12, pady=(0,10))
        for txt, cmd, col in [("Activar RDP", self.do_enable_rdp, "#374151"), ("Ver estado", self.refresh_firewall_status, "#374151"),
                              ("Ver reglas SS", self.do_list_rules, "#374151"), ("Eliminar regla...", self.do_remove_rule, "#7c2d12"),
                              ("Backup firewall ahora", self.do_backup_now, "#374151"), ("Restaurar último backup", self.do_restore_backup, "#7c2d12")]:
            b(txt, cmd, col).pack(side="left", padx=3, pady=2)

        manual = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        manual.pack(fill="x", pady=(0, 8))
        tk.Label(manual, text="Reglas manuales (puerto / IP / aplicación)", bg="#111827", fg="#f8fafc", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(8, 6))
        row = tk.Frame(manual, bg="#111827"); row.pack(fill="x", padx=14, pady=(0,6))
        tk.Label(row, text="Puerto:", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.port_var = tk.StringVar(value="3389"); ttk.Entry(row, textvariable=self.port_var, width=8).pack(side="left", padx=6)
        tk.Label(row, text="Proto:", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.proto_var = tk.StringVar(value="TCP"); ttk.Combobox(row, textvariable=self.proto_var, values=["TCP","UDP"], width=6, state="readonly").pack(side="left", padx=6)
        tk.Button(row, text="Bloquear puerto", command=self.do_block_port, bg="#dc2626", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)
        tk.Button(row, text="Permitir puerto", command=self.do_allow_port, bg="#059669", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)
        row2 = tk.Frame(manual, bg="#111827"); row2.pack(fill="x", padx=14, pady=(0,10))
        tk.Label(row2, text="IP/rango remoto:", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.ip_block_var = tk.StringVar(value=""); ttk.Entry(row2, textvariable=self.ip_block_var, width=24).pack(side="left", padx=6)
        tk.Button(row2, text="Bloquear IP/rango", command=self.do_block_ip, bg="#dc2626", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)
        tk.Button(row2, text="Exportar política...", command=self.do_export_policy, bg="#374151", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=8)
        tk.Button(row2, text="Importar política...", command=self.do_import_policy, bg="#6b7280", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)
        row3 = tk.Frame(manual, bg="#111827"); row3.pack(fill="x", padx=14, pady=(0,10))
        tk.Label(row3, text="Aplicación (.exe):", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.app_path_var = tk.StringVar(value=""); ttk.Entry(row3, textvariable=self.app_path_var, width=48).pack(side="left", padx=6)
        tk.Button(row3, text="Bloquear app", command=lambda: self.do_rule_app("block"), bg="#dc2626", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)
        tk.Button(row3, text="Permitir app", command=lambda: self.do_rule_app("allow"), bg="#059669", fg="white", relief="flat", padx=8, pady=5).pack(side="left", padx=4)

        status_frame = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        status_frame.pack(fill="both", expand=True)
        tk.Label(status_frame, text="Estado / resultado de acciones", bg="#111827", fg="#f8fafc", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(8, 6))
        self.fw_status_text = scrolledtext.ScrolledText(status_frame, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 9), wrap="word")
        self.fw_status_text.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self._set_text(self.fw_status_text, "Pulsa 'Ver estado' para cargar la información del firewall.")

    def _build_password_tab(self):
        f = self.password_tab
        box = tk.Frame(f, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        tk.Label(box, text="Evaluador de fortaleza de contraseñas", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 4))
        tk.Label(box, text="Se evalúa localmente. No se envía ni se guarda.", bg="#111827", fg="#94a3b8", font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=(0, 12))
        row = tk.Frame(box, bg="#111827"); row.pack(fill="x", padx=16)
        tk.Label(row, text="Contraseña:", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.pw_var = tk.StringVar(); self.pw_entry = ttk.Entry(row, textvariable=self.pw_var, width=40, show="*"); self.pw_entry.pack(side="left", padx=8)
        self.show_pw_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="Mostrar", variable=self.show_pw_var, command=self._toggle_pw).pack(side="left", padx=6)
        tk.Button(row, text="Evaluar", command=self.check_password, bg="#2563eb", fg="white", relief="flat", padx=10, pady=6).pack(side="left", padx=8)
        self.pw_result = scrolledtext.ScrolledText(box, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 10), height=18, wrap="word")
        self.pw_result.pack(fill="both", expand=True, padx=16, pady=16)
        self._set_text(self.pw_result, "Introduce una contraseña y pulsa 'Evaluar'.")

    def _build_reports_tab(self):
        f = self.reports_tab
        box = tk.Frame(f, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        tk.Label(box, text="Informes e historial", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 4))
        row = tk.Frame(box, bg="#111827"); row.pack(fill="x", padx=16, pady=(0, 10))
        for txt, cmd, col in [("Guardar JSON", self.save_report, "#2563eb"), ("Guardar TXT", self.save_report_txt, "#374151"), ("Guardar HTML", self.save_report_html, "#059669"), ("Comparar con informe...", self.compare_with_file, "#7c3aed"), ("Abrir carpeta informes", self.open_reports_dir, "#374151")]:
            tk.Button(row, text=txt, command=cmd, bg=col, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=4)
        self.report_preview = scrolledtext.ScrolledText(box, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 9), wrap="word")
        self.report_preview.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self._set_text(self.report_preview, "No hay informe cargado. Ejecuta un escaneo primero.")

    # Helpers
    def _log(self, msg: str):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{ts}] {msg}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _refresh_admin_status(self):
        admin = is_admin()
        self.admin_var.set("Permisos: ADMINISTRADOR" if admin else "Permisos: Usuario estándar (algunas acciones requieren Admin)")
        self._log(f"Permisos: {'Administrador' if admin else 'Usuario estándar'}")

    def _set_text(self, widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    # Scan
    def _parse_custom_ports(self) -> list[int] | None:
        raw = self.custom_ports_var.get().strip()
        if not raw:
            return None
        ports = set()
        for part in raw.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                start, end = int(a.strip()), int(b.strip())
                if start > end: start, end = end, start
                for p in range(start, min(end, start + 5000) + 1):
                    if 1 <= p <= 65535: ports.add(p)
            else:
                p = int(part)
                if 1 <= p <= 65535: ports.add(p)
        return sorted(ports) or None

    def start_scan(self):
        if self.scan_running:
            messagebox.showinfo("Escaneo en curso", "Ya hay un escaneo en ejecución.")
            return
        target = self.target_var.get().strip() or "127.0.0.1"
        profile = self.profile_var.get().strip() or "estandar"
        try:
            custom = self._parse_custom_ports()
        except Exception:
            messagebox.showerror("Puertos inválidos", "Usa formato: 22,80,443 o 1-1024")
            return
        self.scan_running = True
        self.scan_progress.set("Escaneando...")
        self.status_var.set("Estado: Escaneando...")
        self._log(f"Iniciando escaneo sobre {target} (perfil={profile}, custom_ports={'sí' if custom else 'no'})...")

        def worker():
            try:
                report = run_full_scan(target=target, profile=profile, ports=custom, progress_cb=lambda m: self.after(0, lambda msg=m: self._on_scan_progress(msg)))
                self.after(0, lambda: self._on_scan_done(report))
            except Exception as e:
                self.after(0, lambda: self._on_scan_error(e))
        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_progress(self, msg):
        self.scan_progress.set(msg)
        self._log(msg)

    def _on_scan_error(self, err):
        self.scan_running = False
        self.scan_progress.set("Error durante el escaneo.")
        self.status_var.set("Estado: Error")
        self._log(f"Error en escaneo: {err}")
        messagebox.showerror("Error", f"Ocurrió un error durante el escaneo:\n{err}")

    def _on_scan_done(self, report):
        self.scan_running = False
        self.last_report = report
        self.scan_progress.set("Escaneo completado.")
        score = report.get("summary", {}).get("score", 0)
        label = report.get("summary", {}).get("label", "")
        self.score_var.set(f"Puntuación: {score}/100 ({label})")
        self.status_var.set(f"Estado: {label}")
        self.last_scan_var.set(f"Último escaneo: {report.get('timestamp', '')}")
        self._log(f"Escaneo completado. Puntuación {score}/100 ({label}).")
        self._populate_findings(report)
        self._populate_ports(report)
        self._populate_connections()
        self._update_summary(report)
        self._set_text(self.report_preview, json.dumps(report, ensure_ascii=False, indent=2)[:120000])
        ensure_dirs()
        # auto-save
        try:
            name = f"scan-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
            with open(os.path.join(REPORTS_DIR, name), "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2)
            self._log(f"Informe auto-guardado: {name}")
        except Exception as e:
            self._log(f"No se pudo auto-guardar informe: {e}")
        self.nb.select(self.scan_tab)

    def _populate_findings(self, report):
        for i in self.findings_tree.get_children(): self.findings_tree.delete(i)
        for f in report.get("findings", []):
            risk = f.get("risk", "Info")
            self.findings_tree.insert("", "end", values=(f.get("name",""), risk, f.get("message","")), tags=(risk,))

    def _populate_ports(self, report):
        for i in self.ports_tree.get_children(): self.ports_tree.delete(i)
        for p in report.get("open_ports", []):
            risk = p.get("risk", "Info")
            self.ports_tree.insert("", "end", values=(p.get("port"), p.get("service"), risk, p.get("description")), tags=(risk,))
        if not report.get("open_ports"):
            self.ports_tree.insert("", "end", values=("-", "Ninguno", "Baja", "No se detectaron puertos abiertos en el perfil escaneado."), tags=("Baja",))

    def _populate_connections(self):
        for t in (self.listen_tree, self.est_tree):
            for i in t.get_children(): t.delete(i)
        if not self.last_report: return
        conn = None
        for f in self.last_report.get("findings", []):
            if f.get("name") == "Conexiones/puertos en escucha":
                conn = f; break
        if not conn: return
        for e in conn.get("listening", [])[:200]:
            self.listen_tree.insert("", "end", values=(e.get("proto",""), e.get("local",""), e.get("pid",""), e.get("process","")))
        for e in conn.get("established", [])[:200]:
            self.est_tree.insert("", "end", values=(e.get("proto",""), e.get("local",""), e.get("remote",""), e.get("pid",""), e.get("process","")))

    def _update_summary(self, report):
        s = report.get("summary", {})
        lines = ["SENTINELSHIELD v2.0 - RESUMEN DE AUDITORÍA", "=" * 52,
                 f"Fecha:      {report.get('timestamp')}", f"Host:       {report.get('hostname')}",
                 f"IP local:   {report.get('local_ip')}", f"Objetivo:   {report.get('target')}",
                 f"Plataforma: {report.get('platform')}", f"Perfil:     {report.get('profile')} ({report.get('scanned_ports_count')} puertos)",
                 "", f"PUNTUACIÓN: {s.get('score',0)}/100  ({s.get('label','')})", "", "HALLAZGOS:"]
        for f in report.get("findings", []):
            lines.append(f"- [{f.get('risk')}] {f.get('name')}: {f.get('message')}")
        lines += ["", "PUERTOS ABIERTOS:"]
        ops = report.get("open_ports", [])
        if ops:
            for p in ops: lines.append(f"- {p['port']}/{p.get('service')} ({p.get('risk')}): {p.get('description')}")
        else:
            lines.append("- Ninguno detectado en el perfil escaneado.")
        lines += ["", "RECOMENDACIONES:"]
        for r in s.get("recommendations", []): lines.append(f"- {r}")
        self._set_text(self.summary_text, "\n".join(lines))

    # Firewall actions
    def _require_admin_confirm(self, action_name: str) -> bool:
        if not is_admin():
            messagebox.showwarning("Se requieren permisos de Administrador", f"'{action_name}' requiere ejecutar como Administrador.\n\nCierra la app y ábrela con 'Ejecutar como administrador'.")
            return False
        return messagebox.askyesno("Confirmar acción", f"¿Ejecutar: {action_name}?\n\nEsto modificará la configuración del sistema/firewall.")

    def _run_action(self, name: str, fn, confirm=True, auto_backup_before=False):
        if confirm and not self._require_admin_confirm(name):
            return
        self._log(f"Ejecutando: {name}...")
        def worker():
            try:
                if auto_backup_before and is_admin():
                    b = auto_backup(BASE_DIR)
                    self.after(0, lambda: self._log(f"Backup automático: {'OK' if b.get('ok') else 'FALLÓ'} ({b.get('path', b.get('output',''))})"))
                res = fn()
                self.after(0, lambda: self._action_done(name, res))
            except Exception as e:
                self.after(0, lambda: self._action_error(name, e))
        threading.Thread(target=worker, daemon=True).start()

    def _action_done(self, name, res):
        ok = res.get("ok", False)
        self._log(f"{name}: {'OK' if ok else 'ERROR'}")
        self._set_text(self.fw_status_text, json.dumps(res, ensure_ascii=False, indent=2, default=str)[:120000])
        if ok: messagebox.showinfo("Acción completada", f"{name} completado correctamente.")
        else: messagebox.showwarning("Acción con errores", f"{name} terminó con errores. Revisa el panel de estado.")

    def _action_error(self, name, err):
        self._log(f"{name}: ERROR - {err}")
        messagebox.showerror("Error", f"{name} falló:\n{err}")

    def do_enable_firewall(self): self._run_action("Activar firewall de Windows", enable_firewall)
    def do_default_policy(self): self._run_action("Política por defecto (bloquear entrante / permitir saliente)", lambda: set_default_policy("blockinbound", "allowoutbound"))
    def apply_hardening(self): self._run_action("Aplicar endurecimiento básico", harden_basic, auto_backup_before=True)
    def apply_enterprise(self): self._run_action("Aplicar plantilla empresa", harden_enterprise, auto_backup_before=True)
    def do_enable_logging(self): self._run_action("Habilitar logging del firewall", enable_firewall_logging)
    def do_disable_smbv1(self): self._run_action("Desactivar SMBv1", disable_smbv1)
    def do_disable_rdp(self): self._run_action("Desactivar RDP", disable_rdp)
    def do_enable_rdp(self): self._run_action("Activar RDP", enable_rdp)
    def do_disable_guest(self): self._run_action("Desactivar cuenta Invitado", disable_guest_account)
    def do_backup_now(self): self._run_action("Crear respaldo de firewall", lambda: auto_backup(BASE_DIR))

    def do_restore_backup(self):
        if not self._require_admin_confirm("Restaurar último respaldo de firewall"): return
        self._run_action("Restaurar último respaldo de firewall", lambda: restore_latest_backup(BASE_DIR), confirm=False)

    def do_block_port(self):
        port = self._get_port();
        if port is None: return
        proto = self.proto_var.get().strip().upper() or "TCP"
        self._run_action(f"Bloquear puerto {proto}/{port}", lambda: block_port(port, proto))

    def do_allow_port(self):
        port = self._get_port();
        if port is None: return
        proto = self.proto_var.get().strip().upper() or "TCP"
        self._run_action(f"Permitir puerto {proto}/{port}", lambda: allow_port(port, proto))

    def do_block_ip(self):
        ip = self.ip_block_var.get().strip()
        if not ip:
            messagebox.showerror("IP inválida", "Introduce una IP o rango (ej: 203.0.113.10 o 203.0.113.0/24).")
            return
        self._run_action(f"Bloquear IP/rango {ip}", lambda: block_ip(ip))

    def do_rule_app(self, action: str):
        path = self.app_path_var.get().strip()
        res = rule_app(path, action=action)
        if not res.get("ok"):
            messagebox.showerror("Ruta de aplicación inválida", res.get("output", "Ruta inválida."))
            self._set_text(self.fw_status_text, json.dumps(res, ensure_ascii=False, indent=2))
            return
        self._run_action(res["action"], lambda: res, confirm=True)

    def do_list_rules(self):
        self._log("Listando reglas de SentinelShield...")
        def worker():
            res = list_sentinel_rules()
            self.after(0, lambda: self._set_text(self.fw_status_text, json.dumps(res, ensure_ascii=False, indent=2, default=str)[:120000]))
        threading.Thread(target=worker, daemon=True).start()

    def do_remove_rule(self):
        name = tk.simpledialog.askstring("Eliminar regla", "Nombre exacto de la regla a eliminar:", parent=self)
        if not name: return
        self._run_action(f"Eliminar regla {name}", lambda: remove_rule(name))

    def _get_port(self):
        try:
            p = int(self.port_var.get().strip())
            if not (1 <= p <= 65535): raise ValueError()
            return p
        except Exception:
            messagebox.showerror("Puerto inválido", "Introduce un número de puerto válido (1-65535).")
            return None

    def refresh_firewall_status(self):
        self._log("Consultando estado del firewall...")
        def worker():
            try:
                res = get_status_summary()
                self.after(0, lambda: self._fw_status_loaded(res))
            except Exception as e:
                self.after(0, lambda: self._action_error("Consultar estado firewall", e))
        threading.Thread(target=worker, daemon=True).start()

    def _fw_status_loaded(self, res):
        self._set_text(self.fw_status_text, json.dumps(res, ensure_ascii=False, indent=2, default=str)[:120000])
        self._log("Estado del firewall actualizado.")
        fw = (res.get("firewall") or {}).get("profiles", {})
        if fw and any(v not in FIREWALL_ON_STATES for v in fw.values()):
            self.status_var.set("Estado: Firewall incompleto")

    def do_export_policy(self):
        ensure_dirs()
        default = os.path.join(BACKUPS_DIR, f"firewall-policy-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.wfw")
        path = filedialog.asksaveasfilename(title="Exportar política de firewall", defaultextension=".wfw", initialfile=os.path.basename(default), initialdir=BACKUPS_DIR, filetypes=[("Windows Firewall Policy","*.wfw"),("Todos","*.*")])
        if not path: return
        self._run_action(f"Exportar política a {path}", lambda: export_firewall_policy(path))

    def do_import_policy(self):
        path = filedialog.askopenfilename(title="Importar política de firewall", filetypes=[("Windows Firewall Policy","*.wfw"),("Todos","*.*")])
        if not path: return
        if not messagebox.askyesno("Confirmar importación", "Importar una política reemplazará la configuración actual del firewall.\n¿Continuar?"): return
        self._run_action(f"Importar política desde {path}", lambda: import_firewall_policy(path))

    # Password
    def _toggle_pw(self):
        self.pw_entry.configure(show="" if self.show_pw_var.get() else "*")

    def check_password(self):
        pw = self.pw_var.get()
        if not pw:
            messagebox.showinfo("Contraseña vacía", "Introduce una contraseña para evaluar."); return
        res = password_strength(pw)
        lines = ["EVALUACIÓN DE CONTRASEÑA", "="*40, f"Puntuación: {res['score']}/100", f"Nivel:      {res['level']}", f"Longitud:   {res['length']}", "", "Problemas detectados:"]
        lines += [f"- {i}" for i in res["issues"]] or ["- Ninguno importante."]
        lines += ["", "Recomendaciones:"]
        lines += [f"- {r}" for r in res["recommendations"]]
        self._set_text(self.pw_result, "\n".join(lines))
        self._log(f"Contraseña evaluada: {res['level']} ({res['score']}/100).")

    # Reports
    def save_report(self):
        if not self.last_report: messagebox.showinfo("Sin informe", "Primero ejecuta un escaneo."); return
        ensure_dirs()
        default = os.path.join(REPORTS_DIR, f"sentinel-report-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.json")
        path = filedialog.asksaveasfilename(title="Guardar informe JSON", defaultextension=".json", initialfile=os.path.basename(default), initialdir=REPORTS_DIR, filetypes=[("JSON","*.json"),("Todos","*.*")])
        if not path: return
        with open(path, "w", encoding="utf-8") as f: json.dump(self.last_report, f, ensure_ascii=False, indent=2)
        self._log(f"Informe JSON guardado: {path}"); messagebox.showinfo("Informe guardado", f"Guardado en:\n{path}")

    def save_report_txt(self):
        if not self.last_report: messagebox.showinfo("Sin informe", "Primero ejecuta un escaneo."); return
        ensure_dirs()
        default = os.path.join(REPORTS_DIR, f"sentinel-report-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.txt")
        path = filedialog.asksaveasfilename(title="Guardar informe TXT", defaultextension=".txt", initialfile=os.path.basename(default), initialdir=REPORTS_DIR, filetypes=[("Texto","*.txt"),("Todos","*.*")])
        if not path: return
        report = self.last_report; s = report.get("summary", {})
        lines = ["SENTINELSHIELD - INFORME DE AUDITORÍA", "="*50, f"Fecha: {report.get('timestamp')}", f"Host: {report.get('hostname')}", f"IP: {report.get('local_ip')}", f"Objetivo: {report.get('target')}", f"Perfil: {report.get('profile')} ({report.get('scanned_ports_count')} puertos)", "", f"PUNTUACIÓN: {s.get('score',0)}/100 ({s.get('label','')})", "", "HALLAZGOS:"]
        for fnd in report.get("findings", []): lines.append(f"- [{fnd.get('risk')}] {fnd.get('name')}: {fnd.get('message')}")
        lines += ["", "PUERTOS ABIERTOS:"]
        ops = report.get("open_ports", [])
        lines += [f"- {p['port']}/{p.get('service')} ({p.get('risk')}): {p.get('description')}" for p in ops] or ["- Ninguno detectado."]
        lines += ["", "RECOMENDACIONES:"] + [f"- {r}" for r in s.get("recommendations", [])]
        with open(path, "w", encoding="utf-8") as f: f.write("\n".join(lines) + "\n")
        self._log(f"Informe TXT guardado: {path}"); messagebox.showinfo("Informe guardado", f"Guardado en:\n{path}")

    def save_report_html(self):
        if not self.last_report: messagebox.showinfo("Sin informe", "Primero ejecuta un escaneo."); return
        ensure_dirs()
        default = os.path.join(REPORTS_DIR, f"sentinel-report-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.html")
        path = filedialog.asksaveasfilename(title="Guardar informe HTML", defaultextension=".html", initialfile=os.path.basename(default), initialdir=REPORTS_DIR, filetypes=[("HTML","*.html"),("Todos","*.*")])
        if not path: return
        html = generate_html_report(self.last_report)
        with open(path, "w", encoding="utf-8") as f: f.write(html)
        self._log(f"Informe HTML guardado: {path}"); messagebox.showinfo("Informe guardado", f"Guardado en:\n{path}")

    def compare_with_file(self):
        if not self.last_report: messagebox.showinfo("Sin informe", "Primero ejecuta un escaneo actual."); return
        path = filedialog.askopenfilename(title="Selecciona informe JSON anterior", initialdir=REPORTS_DIR, filetypes=[("JSON","*.json"),("Todos","*.*")])
        if not path: return
        try:
            with open(path, "r", encoding="utf-8") as f: old = json.load(f)
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo leer el informe:\n{e}"); return
        diff = compare_reports(old, self.last_report)
        lines = ["COMPARACIÓN DE INFORMES", "="*40, f"Informe anterior: {path}", f"Puntuación anterior: {diff['old_score']}", f"Puntuación actual:   {diff['new_score']}", f"Diferencia:          {diff['delta']:+}", "",
                 f"Nuevos puertos abiertos: {diff['new_open_ports'] or 'Ninguno'}", f"Puertos cerrados:        {diff['closed_ports'] or 'Ninguno'}",
                 f"Hallazgos nuevos:        {diff['new_findings'] or 'Ninguno'}", f"Hallazgos resueltos:     {diff['resolved_findings'] or 'Ninguno'}",
                 f"Empeoraron:              {diff['worsened'] or 'Ninguno'}", f"Mejoraron:               {diff['improved'] or 'Ninguno'}"]
        self._set_text(self.report_preview, "\n".join(lines))
        self._log("Comparación de informes completada.")
        self.nb.select(self.reports_tab)

    def open_reports_dir(self):
        ensure_dirs()
        try: os.startfile(REPORTS_DIR)
        except Exception as e: messagebox.showerror("Error", f"No se pudo abrir la carpeta:\n{e}")


def main():
    ensure_dirs()
    app = SentinelApp()
    app.mainloop()

if __name__ == "__main__":
    main()
