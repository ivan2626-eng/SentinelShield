"""
SentinelShield - Simple & effective cybersecurity toolkit (Windows)
- Vulnerability/configuration scanner
- Firewall hardening helper
- Password strength checker
- Report generation

Run: python app.py
For firewall changes, run as Administrator.
"""
from __future__ import annotations

import os
import sys
import json
import threading
import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext

from scanner import (
    run_full_scan,
    password_strength,
    get_local_ip,
    check_windows_firewall,
    check_defender,
)
from firewall import (
    is_admin,
    get_status_summary,
    enable_firewall,
    set_default_policy,
    harden_basic,
    block_port,
    allow_port,
    remove_rule,
    export_firewall_policy,
    import_firewall_policy,
    disable_smbv1,
    disable_rdp,
    enable_rdp,
)

APP_TITLE = "SentinelShield - Protección y Auditoría de Ciberseguridad"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")


def ensure_reports_dir():
    os.makedirs(REPORTS_DIR, exist_ok=True)


class SentinelApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1180x760")
        self.minsize(1000, 680)
        self.configure(bg="#0f172a")

        self.last_report = None
        self.scan_running = False

        self._setup_style()
        self._build_ui()
        self._refresh_admin_status()
        self._log("Aplicación iniciada. Listo para escanear.")
        if not is_admin():
            self._log("Aviso: no estás ejecutando como Administrador. El escaneo funciona, pero aplicar cambios de firewall/endurecimiento puede fallar.")

    def _setup_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        bg = "#0f172a"
        panel = "#111827"
        fg = "#e5e7eb"
        accent = "#2563eb"
        style.configure(".", background=bg, foreground=fg, fieldbackground="#1f2937", font=("Segoe UI", 10))
        style.configure("TFrame", background=bg)
        style.configure("Panel.TFrame", background=panel)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("Panel.TLabel", background=panel, foreground=fg)
        style.configure("Header.TLabel", font=("Segoe UI", 18, "bold"), foreground="#f8fafc", background=bg)
        style.configure("Sub.TLabel", font=("Segoe UI", 10), foreground="#94a3b8", background=bg)
        style.configure("TButton", padding=8, font=("Segoe UI", 10, "bold"))
        style.configure("Accent.TButton", background=accent, foreground="white")
        style.map("Accent.TButton", background=[("active", "#1d4ed8")])
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 8), font=("Segoe UI", 10, "bold"))
        style.configure("Treeview", background="#0b1220", fieldbackground="#0b1220", foreground="#e5e7eb", rowheight=28, borderwidth=0)
        style.configure("Treeview.Heading", background="#1f2937", foreground="#f3f4f6", font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[("selected", "#1d4ed8")])
        style.configure("TEntry", padding=6)

    def _build_ui(self):
        top = ttk.Frame(self)
        top.pack(fill="x", padx=20, pady=(16, 8))

        title = ttk.Label(top, text="🛡️ SentinelShield", style="Header.TLabel")
        title.pack(side="left")
        subtitle = ttk.Label(top, text="  Auditoría de vulnerabilidades + cortafuegos para Windows", style="Sub.TLabel")
        subtitle.pack(side="left", padx=(8, 0), pady=(10, 0))

        self.admin_var = tk.StringVar(value="Comprobando permisos...")
        self.admin_label = ttk.Label(top, textvariable=self.admin_var, style="Sub.TLabel")
        self.admin_label.pack(side="right", pady=(10, 0))

        # Status cards
        cards = ttk.Frame(self)
        cards.pack(fill="x", padx=20, pady=(0, 10))
        self.score_var = tk.StringVar(value="Puntuación: --/100")
        self.status_var = tk.StringVar(value="Estado: Sin escaneo")
        self.ip_var = tk.StringVar(value=f"IP local: {get_local_ip()}")
        self.last_scan_var = tk.StringVar(value="Último escaneo: nunca")

        for i, (label, var) in enumerate([
            ("Seguridad", self.score_var),
            ("Estado", self.status_var),
            ("Equipo", self.ip_var),
            ("Actividad", self.last_scan_var),
        ]):
            card = tk.Frame(cards, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
            card.grid(row=0, column=i, sticky="nsew", padx=6, ipadx=10, ipady=10)
            cards.columnconfigure(i, weight=1)
            tk.Label(card, text=label, bg="#111827", fg="#94a3b8", font=("Segoe UI", 9)).pack(anchor="w", padx=12, pady=(8, 0))
            tk.Label(card, textvariable=var, bg="#111827", fg="#f8fafc", font=("Segoe UI", 12, "bold"), wraplength=240, justify="left").pack(anchor="w", padx=12, pady=(2, 10))

        # Notebook
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=20, pady=10)

        self.dashboard_tab = ttk.Frame(self.nb)
        self.scan_tab = ttk.Frame(self.nb)
        self.firewall_tab = ttk.Frame(self.nb)
        self.password_tab = ttk.Frame(self.nb)
        self.reports_tab = ttk.Frame(self.nb)

        self.nb.add(self.dashboard_tab, text="Panel")
        self.nb.add(self.scan_tab, text="Escáner de vulnerabilidades")
        self.nb.add(self.firewall_tab, text="Cortafuegos / Endurecimiento")
        self.nb.add(self.password_tab, text="Contraseñas")
        self.nb.add(self.reports_tab, text="Informes")

        self._build_dashboard()
        self._build_scan_tab()
        self._build_firewall_tab()
        self._build_password_tab()
        self._build_reports_tab()

        # Log area
        log_frame = ttk.Frame(self)
        log_frame.pack(fill="both", expand=False, padx=20, pady=(0, 16))
        ttk.Label(log_frame, text="Registro de actividad", style="Sub.TLabel").pack(anchor="w", pady=(0, 4))
        self.log_text = scrolledtext.ScrolledText(log_frame, height=7, bg="#0b1220", fg="#d1d5db", insertbackground="white",
                                                  relief="flat", font=("Consolas", 9))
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
        tk.Label(left, text="Ejecuta una auditoría completa o aplica medidas básicas de protección.", bg="#111827", fg="#94a3b8", font=("Segoe UI", 10), wraplength=420, justify="left").pack(anchor="w", padx=16, pady=(0, 12))

        btns = tk.Frame(left, bg="#111827")
        btns.pack(anchor="w", padx=16, pady=6)
        tk.Button(btns, text="▶ Ejecutar escaneo completo", command=self.start_scan, bg="#2563eb", fg="white",
                  activebackground="#1d4ed8", activeforeground="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=14, pady=10).grid(row=0, column=0, padx=(0, 8), pady=6, sticky="w")
        tk.Button(btns, text="🛡️ Aplicar endurecimiento básico", command=self.apply_hardening, bg="#059669", fg="white",
                  activebackground="#047857", activeforeground="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=14, pady=10).grid(row=0, column=1, padx=8, pady=6, sticky="w")
        tk.Button(btns, text="💾 Guardar informe", command=self.save_report, bg="#374151", fg="white",
                  activebackground="#4b5563", activeforeground="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=14, pady=10).grid(row=1, column=0, padx=(0, 8), pady=6, sticky="w")
        tk.Button(btns, text="🔄 Actualizar estado firewall", command=self.refresh_firewall_status, bg="#374151", fg="white",
                  activebackground="#4b5563", activeforeground="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=14, pady=10).grid(row=1, column=1, padx=8, pady=6, sticky="w")

        tk.Label(left, text="Qué revisa el escaneo:", bg="#111827", fg="#e5e7eb", font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=16, pady=(18, 6))
        checks = [
            "• Puertos comunes abiertos (RDP, SMB, bases de datos, etc.)",
            "• Firewall de Windows (perfiles dominio/privado/público)",
            "• Microsoft Defender (protección en tiempo real)",
            "• Configuración RDP y cuenta Invitado",
            "• Política de contraseñas y recursos compartidos",
            "• SMBv1 y puertos sensibles en escucha",
        ]
        for c in checks:
            tk.Label(left, text=c, bg="#111827", fg="#cbd5e1", font=("Segoe UI", 10)).pack(anchor="w", padx=16, pady=2)

        tk.Label(left, text="Nota: herramienta defensiva para auditoría propia. No realiza explotación.", bg="#111827", fg="#fbbf24", font=("Segoe UI", 9, "italic"), wraplength=460, justify="left").pack(anchor="w", padx=16, pady=(18, 16))

        tk.Label(right, text="Resumen de seguridad", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 6))
        self.summary_text = scrolledtext.ScrolledText(right, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 10), wrap="word")
        self.summary_text.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.summary_text.insert("1.0", "Aún no hay resultados.\n\nPulsa 'Ejecutar escaneo completo' para generar un diagnóstico.")
        self.summary_text.configure(state="disabled")

    def _build_scan_tab(self):
        f = self.scan_tab
        top = tk.Frame(f, bg="#0f172a")
        top.pack(fill="x", padx=10, pady=10)

        tk.Label(top, text="Objetivo (IP o host):", bg="#0f172a", fg="#e5e7eb", font=("Segoe UI", 10)).pack(side="left")
        self.target_var = tk.StringVar(value="127.0.0.1")
        self.target_entry = ttk.Entry(top, textvariable=self.target_var, width=28)
        self.target_entry.pack(side="left", padx=8)
        tk.Button(top, text="Escanear", command=self.start_scan, bg="#2563eb", fg="white", relief="flat", font=("Segoe UI", 10, "bold"), padx=12, pady=6).pack(side="left", padx=4)
        tk.Button(top, text="Usar mi IP local", command=lambda: self.target_var.set(get_local_ip()), bg="#374151", fg="white", relief="flat", font=("Segoe UI", 10), padx=10, pady=6).pack(side="left", padx=4)

        self.scan_progress = tk.StringVar(value="Listo.")
        tk.Label(top, textvariable=self.scan_progress, bg="#0f172a", fg="#93c5fd", font=("Segoe UI", 9)).pack(side="right")

        mid = tk.Frame(f, bg="#0f172a")
        mid.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        left = tk.Frame(mid, bg="#0f172a")
        left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(left, text="Hallazgos de seguridad", bg="#0f172a", fg="#e5e7eb", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        cols = ("area", "riesgo", "detalle")
        self.findings_tree = ttk.Treeview(left, columns=cols, show="headings", height=14)
        self.findings_tree.heading("area", text="Área")
        self.findings_tree.heading("riesgo", text="Riesgo")
        self.findings_tree.heading("detalle", text="Detalle")
        self.findings_tree.column("area", width=220, anchor="w")
        self.findings_tree.column("riesgo", width=90, anchor="center")
        self.findings_tree.column("detalle", width=520, anchor="w")
        self.findings_tree.pack(fill="both", expand=True, pady=(6, 0))
        self.findings_tree.tag_configure("Crítica", foreground="#fca5a5")
        self.findings_tree.tag_configure("Alta", foreground="#fdba74")
        self.findings_tree.tag_configure("Media", foreground="#fde68a")
        self.findings_tree.tag_configure("Baja", foreground="#86efac")
        self.findings_tree.tag_configure("Info", foreground="#cbd5e1")

        right = tk.Frame(mid, bg="#0f172a")
        right.pack(side="right", fill="both", expand=True, padx=(6, 0))
        tk.Label(right, text="Puertos abiertos detectados", bg="#0f172a", fg="#e5e7eb", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        pcols = ("puerto", "servicio", "riesgo", "descripcion")
        self.ports_tree = ttk.Treeview(right, columns=pcols, show="headings", height=14)
        self.ports_tree.heading("puerto", text="Puerto")
        self.ports_tree.heading("servicio", text="Servicio")
        self.ports_tree.heading("riesgo", text="Riesgo")
        self.ports_tree.heading("descripcion", text="Descripción")
        self.ports_tree.column("puerto", width=70, anchor="center")
        self.ports_tree.column("servicio", width=110, anchor="w")
        self.ports_tree.column("riesgo", width=90, anchor="center")
        self.ports_tree.column("descripcion", width=420, anchor="w")
        self.ports_tree.pack(fill="both", expand=True, pady=(6, 0))
        for tag, color in [("Crítica", "#fca5a5"), ("Alta", "#fdba74"), ("Media", "#fde68a"), ("Baja", "#86efac"), ("Info", "#cbd5e1")]:
            self.ports_tree.tag_configure(tag, foreground=color)

    def _build_firewall_tab(self):
        f = self.firewall_tab
        outer = tk.Frame(f, bg="#0f172a")
        outer.pack(fill="both", expand=True, padx=10, pady=10)

        actions = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        actions.pack(fill="x", pady=(0, 10))
        tk.Label(actions, text="Acciones de cortafuegos (Windows)", bg="#111827", fg="#f8fafc", font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        tk.Label(actions, text="Requiere ejecutar SentinelShield como Administrador para aplicar cambios.", bg="#111827", fg="#fbbf24", font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(0, 8))

        btnrow = tk.Frame(actions, bg="#111827")
        btnrow.pack(fill="x", padx=12, pady=(0, 12))

        def b(txt, cmd, color="#2563eb"):
            return tk.Button(btnrow, text=txt, command=cmd, bg=color, fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=8)

        b("Activar firewall", self.do_enable_firewall, "#2563eb").pack(side="left", padx=4)
        b("Bloquear entrante / permitir saliente", self.do_default_policy, "#2563eb").pack(side="left", padx=4)
        b("Aplicar endurecimiento básico", self.apply_hardening, "#059669").pack(side="left", padx=4)
        b("Desactivar SMBv1", self.do_disable_smbv1, "#b45309").pack(side="left", padx=4)
        b("Desactivar RDP", self.do_disable_rdp, "#b45309").pack(side="left", padx=4)
        b("Activar RDP", self.do_enable_rdp, "#374151").pack(side="left", padx=4)
        b("Ver estado", self.refresh_firewall_status, "#374151").pack(side="left", padx=4)

        manual = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        manual.pack(fill="x", pady=(0, 10))
        tk.Label(manual, text="Regla manual por puerto", bg="#111827", fg="#f8fafc", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(10, 6))
        row = tk.Frame(manual, bg="#111827")
        row.pack(fill="x", padx=14, pady=(0, 12))
        tk.Label(row, text="Puerto:", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.port_var = tk.StringVar(value="3389")
        ttk.Entry(row, textvariable=self.port_var, width=10).pack(side="left", padx=6)
        tk.Label(row, text="Protocolo:", bg="#111827", fg="#e5e7eb").pack(side="left", padx=(8, 0))
        self.proto_var = tk.StringVar(value="TCP")
        ttk.Combobox(row, textvariable=self.proto_var, values=["TCP", "UDP"], width=8, state="readonly").pack(side="left", padx=6)
        tk.Button(row, text="Bloquear puerto", command=self.do_block_port, bg="#dc2626", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=6)
        tk.Button(row, text="Permitir puerto", command=self.do_allow_port, bg="#059669", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=6)

        backup = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        backup.pack(fill="x", pady=(0, 10))
        tk.Label(backup, text="Copia de seguridad de la política de firewall", bg="#111827", fg="#f8fafc", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(10, 6))
        brow = tk.Frame(backup, bg="#111827")
        brow.pack(fill="x", padx=14, pady=(0, 12))
        tk.Button(brow, text="Exportar política...", command=self.do_export_policy, bg="#374151", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=4)
        tk.Button(brow, text="Importar política...", command=self.do_import_policy, bg="#6b7280", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=4)
        tk.Label(brow, text="(Exporta antes de hacer cambios importantes)", bg="#111827", fg="#94a3b8", font=("Segoe UI", 9)).pack(side="left", padx=10)

        status_frame = tk.Frame(outer, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        status_frame.pack(fill="both", expand=True)
        tk.Label(status_frame, text="Estado actual del firewall / reglas SentinelShield", bg="#111827", fg="#f8fafc", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14, pady=(10, 6))
        self.fw_status_text = scrolledtext.ScrolledText(status_frame, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 9), wrap="word")
        self.fw_status_text.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self._set_fw_status("Pulsa 'Ver estado' para cargar la información del firewall.")

    def _build_password_tab(self):
        f = self.password_tab
        box = tk.Frame(f, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        tk.Label(box, text="Evaluador de fortaleza de contraseñas", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 4))
        tk.Label(box, text="La contraseña se evalúa localmente en tu equipo. No se envía ni se guarda.", bg="#111827", fg="#94a3b8", font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=(0, 12))

        row = tk.Frame(box, bg="#111827")
        row.pack(fill="x", padx=16)
        tk.Label(row, text="Contraseña:", bg="#111827", fg="#e5e7eb").pack(side="left")
        self.pw_var = tk.StringVar()
        self.pw_entry = ttk.Entry(row, textvariable=self.pw_var, width=40, show="*")
        self.pw_entry.pack(side="left", padx=8)
        self.show_pw_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="Mostrar", variable=self.show_pw_var, command=self._toggle_pw).pack(side="left", padx=6)
        tk.Button(row, text="Evaluar", command=self.check_password, bg="#2563eb", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=8)

        self.pw_result = scrolledtext.ScrolledText(box, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 10), height=18, wrap="word")
        self.pw_result.pack(fill="both", expand=True, padx=16, pady=16)
        self._set_pw_result("Introduce una contraseña y pulsa 'Evaluar'.")

    def _build_reports_tab(self):
        f = self.reports_tab
        box = tk.Frame(f, bg="#111827", highlightbackground="#1f2937", highlightthickness=1)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        tk.Label(box, text="Informes de auditoría", bg="#111827", fg="#f8fafc", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 4))
        tk.Label(box, text="Guarda el último escaneo en JSON o texto para documentación y seguimiento.", bg="#111827", fg="#94a3b8", font=("Segoe UI", 9)).pack(anchor="w", padx=16, pady=(0, 12))

        row = tk.Frame(box, bg="#111827")
        row.pack(fill="x", padx=16, pady=(0, 10))
        tk.Button(row, text="Guardar como JSON...", command=self.save_report, bg="#2563eb", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=4)
        tk.Button(row, text="Guardar como TXT...", command=self.save_report_txt, bg="#374151", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=4)
        tk.Button(row, text="Abrir carpeta de informes", command=self.open_reports_dir, bg="#374151", fg="white", relief="flat", font=("Segoe UI", 9, "bold"), padx=10, pady=6).pack(side="left", padx=4)

        self.report_preview = scrolledtext.ScrolledText(box, bg="#0b1220", fg="#d1d5db", relief="flat", font=("Consolas", 9), wrap="word")
        self.report_preview.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self._set_report_preview("No hay informe cargado. Ejecuta un escaneo primero.")

    # Helpers
    def _log(self, msg: str):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}\n"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _refresh_admin_status(self):
        admin = is_admin()
        self.admin_var.set("Permisos: ADMINISTRADOR" if admin else "Permisos: Usuario estándar (algunas acciones requieren Admin)")
        self._log(f"Estado de permisos: {'Administrador' if admin else 'Usuario estándar'}")

    def _set_summary(self, text: str):
        self.summary_text.configure(state="normal")
        self.summary_text.delete("1.0", "end")
        self.summary_text.insert("1.0", text)
        self.summary_text.configure(state="disabled")

    def _set_fw_status(self, text: str):
        self.fw_status_text.configure(state="normal")
        self.fw_status_text.delete("1.0", "end")
        self.fw_status_text.insert("1.0", text)
        self.fw_status_text.configure(state="disabled")

    def _set_pw_result(self, text: str):
        self.pw_result.configure(state="normal")
        self.pw_result.delete("1.0", "end")
        self.pw_result.insert("1.0", text)
        self.pw_result.configure(state="disabled")

    def _set_report_preview(self, text: str):
        self.report_preview.configure(state="normal")
        self.report_preview.delete("1.0", "end")
        self.report_preview.insert("1.0", text)
        self.report_preview.configure(state="disabled")

    # Scan
    def start_scan(self):
        if self.scan_running:
            messagebox.showinfo("Escaneo en curso", "Ya hay un escaneo en ejecución.")
            return
        target = self.target_var.get().strip() or "127.0.0.1"
        self.scan_running = True
        self.scan_progress.set("Escaneando...")
        self._log(f"Iniciando escaneo sobre {target}...")
        self.status_var.set("Estado: Escaneando...")

        def worker():
            try:
                report = run_full_scan(target=target, progress_cb=lambda m: self.after(0, lambda: self._on_scan_progress(m)))
                self.after(0, lambda: self._on_scan_done(report))
            except Exception as e:
                self.after(0, lambda: self._on_scan_error(e))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_progress(self, msg: str):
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
        self._update_summary(report)
        self._set_report_preview(json.dumps(report, ensure_ascii=False, indent=2))
        self.nb.select(self.scan_tab)

    def _populate_findings(self, report):
        for i in self.findings_tree.get_children():
            self.findings_tree.delete(i)
        for f in report.get("findings", []):
            name = f.get("name", "Hallazgo")
            risk = f.get("risk", "Info")
            msg = f.get("message", "")
            self.findings_tree.insert("", "end", values=(name, risk, msg), tags=(risk,))

    def _populate_ports(self, report):
        for i in self.ports_tree.get_children():
            self.ports_tree.delete(i)
        for p in report.get("open_ports", []):
            self.ports_tree.insert("", "end", values=(p.get("port"), p.get("service"), p.get("risk"), p.get("description")), tags=(p.get("risk", "Info"),))
        if not report.get("open_ports"):
            self.ports_tree.insert("", "end", values=("-", "Ninguno", "Baja", "No se detectaron puertos abiertos en el conjunto escaneado."), tags=("Baja",))

    def _update_summary(self, report):
        s = report.get("summary", {})
        lines = []
        lines.append("SENTINELSHIELD - RESUMEN DE AUDITORÍA")
        lines.append("=" * 48)
        lines.append(f"Fecha:     {report.get('timestamp')}")
        lines.append(f"Host:      {report.get('hostname')}")
        lines.append(f"IP local:  {report.get('local_ip')}")
        lines.append(f"Objetivo:  {report.get('target')}")
        lines.append(f"Plataforma:{report.get('platform')}")
        lines.append("")
        lines.append(f"PUNTUACIÓN: {s.get('score', 0)}/100  ({s.get('label', '')})")
        lines.append("")
        lines.append("HALLAZGOS:")
        for f in report.get("findings", []):
            lines.append(f"- [{f.get('risk')}] {f.get('name')}: {f.get('message')}")
        lines.append("")
        lines.append("PUERTOS ABIERTOS:")
        if report.get("open_ports"):
            for p in report.get("open_ports"):
                lines.append(f"- {p['port']}/{p.get('service')} ({p.get('risk')}): {p.get('description')}")
        else:
            lines.append("- Ninguno detectado en los puertos comunes escaneados.")
        lines.append("")
        lines.append("RECOMENDACIONES:")
        for r in s.get("recommendations", []):
            lines.append(f"- {r}")
        self._set_summary("\n".join(lines))

    # Firewall actions
    def _require_admin_confirm(self, action_name: str) -> bool:
        if not is_admin():
            messagebox.showwarning("Se requieren permisos de Administrador",
                                   f"'{action_name}' requiere ejecutar SentinelShield como Administrador.\n\n"
                                   "Cierra la app y ábrela con 'Ejecutar como administrador'.")
            return False
        return messagebox.askyesno("Confirmar acción", f"¿Deseas ejecutar: {action_name}?\n\nEsto modificará la configuración del sistema/firewall.")

    def _run_action(self, name: str, fn, confirm=True):
        if confirm and not self._require_admin_confirm(name):
            return
        self._log(f"Ejecutando: {name}...")

        def worker():
            try:
                res = fn()
                self.after(0, lambda: self._action_done(name, res))
            except Exception as e:
                self.after(0, lambda: self._action_error(name, e))
        threading.Thread(target=worker, daemon=True).start()

    def _action_done(self, name, res):
        ok = res.get("ok", False)
        self._log(f"{name}: {'OK' if ok else 'ERROR'}")
        detail = json.dumps(res, ensure_ascii=False, indent=2, default=str)
        self._set_fw_status(detail)
        if ok:
            messagebox.showinfo("Acción completada", f"{name} se completó correctamente.")
        else:
            messagebox.showwarning("Acción con errores", f"{name} terminó con errores.\n\nRevisa el panel de estado/registro.")

    def _action_error(self, name, err):
        self._log(f"{name}: ERROR - {err}")
        messagebox.showerror("Error", f"{name} falló:\n{err}")

    def do_enable_firewall(self):
        self._run_action("Activar firewall de Windows", enable_firewall)

    def do_default_policy(self):
        self._run_action("Establecer política por defecto (bloquear entrante / permitir saliente)", lambda: set_default_policy("blockinbound", "allowoutbound"))

    def apply_hardening(self):
        self._run_action("Aplicar endurecimiento básico", harden_basic)

    def do_disable_smbv1(self):
        self._run_action("Desactivar SMBv1", disable_smbv1)

    def do_disable_rdp(self):
        self._run_action("Desactivar RDP", disable_rdp)

    def do_enable_rdp(self):
        self._run_action("Activar RDP", enable_rdp)

    def do_block_port(self):
        port = self._get_port()
        if port is None:
            return
        proto = self.proto_var.get().strip().upper() or "TCP"
        self._run_action(f"Bloquear puerto {proto}/{port}", lambda: block_port(port, proto))

    def do_allow_port(self):
        port = self._get_port()
        if port is None:
            return
        proto = self.proto_var.get().strip().upper() or "TCP"
        self._run_action(f"Permitir puerto {proto}/{port}", lambda: allow_port(port, proto))

    def _get_port(self):
        try:
            p = int(self.port_var.get().strip())
            if not (1 <= p <= 65535):
                raise ValueError()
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
        self._set_fw_status(json.dumps(res, ensure_ascii=False, indent=2, default=str))
        self._log("Estado del firewall actualizado.")
        fw = (res.get("firewall") or {}).get("profiles", {})
        if fw:
            any_off = any(v not in ("ON", "ACTIVADO") for v in fw.values())
            if any_off:
                self.status_var.set("Estado: Firewall incompleto")

    def do_export_policy(self):
        ensure_reports_dir()
        default = os.path.join(REPORTS_DIR, f"firewall-policy-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.wfw")
        path = filedialog.asksaveasfilename(title="Exportar política de firewall", defaultextension=".wfw",
                                            initialfile=os.path.basename(default), initialdir=REPORTS_DIR,
                                            filetypes=[("Windows Firewall Policy", "*.wfw"), ("Todos", "*.*")])
        if not path:
            return
        self._run_action(f"Exportar política a {path}", lambda: export_firewall_policy(path))

    def do_import_policy(self):
        path = filedialog.askopenfilename(title="Importar política de firewall", filetypes=[("Windows Firewall Policy", "*.wfw"), ("Todos", "*.*")])
        if not path:
            return
        if not messagebox.askyesno("Confirmar importación", "Importar una política reemplazará la configuración actual del firewall.\n¿Continuar?"):
            return
        self._run_action(f"Importar política desde {path}", lambda: import_firewall_policy(path))

    # Password
    def _toggle_pw(self):
        self.pw_entry.configure(show="" if self.show_pw_var.get() else "*")

    def check_password(self):
        pw = self.pw_var.get()
        if not pw:
            messagebox.showinfo("Contraseña vacía", "Introduce una contraseña para evaluar.")
            return
        res = password_strength(pw)
        lines = []
        lines.append("EVALUACIÓN DE CONTRASEÑA")
        lines.append("=" * 40)
        lines.append(f"Puntuación: {res['score']}/100")
        lines.append(f"Nivel:      {res['level']}")
        lines.append(f"Longitud:   {res['length']}")
        lines.append("")
        lines.append("Problemas detectados:")
        if res["issues"]:
            for i in res["issues"]:
                lines.append(f"- {i}")
        else:
            lines.append("- Ninguno importante.")
        lines.append("")
        lines.append("Recomendaciones:")
        for r in res["recommendations"]:
            lines.append(f"- {r}")
        self._set_pw_result("\n".join(lines))
        self._log(f"Contraseña evaluada: {res['level']} ({res['score']}/100).")

    # Reports
    def save_report(self):
        if not self.last_report:
            messagebox.showinfo("Sin informe", "Primero ejecuta un escaneo para generar un informe.")
            return
        ensure_reports_dir()
        default = os.path.join(REPORTS_DIR, f"sentinel-report-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.json")
        path = filedialog.asksaveasfilename(title="Guardar informe JSON", defaultextension=".json",
                                            initialfile=os.path.basename(default), initialdir=REPORTS_DIR,
                                            filetypes=[("JSON", "*.json"), ("Todos", "*.*")])
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.last_report, f, ensure_ascii=False, indent=2)
        self._log(f"Informe JSON guardado en: {path}")
        messagebox.showinfo("Informe guardado", f"Informe guardado en:\n{path}")

    def save_report_txt(self):
        if not self.last_report:
            messagebox.showinfo("Sin informe", "Primero ejecuta un escaneo para generar un informe.")
            return
        ensure_reports_dir()
        default = os.path.join(REPORTS_DIR, f"sentinel-report-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.txt")
        path = filedialog.asksaveasfilename(title="Guardar informe TXT", defaultextension=".txt",
                                            initialfile=os.path.basename(default), initialdir=REPORTS_DIR,
                                            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")])
        if not path:
            return
        report = self.last_report
        s = report.get("summary", {})
        lines = []
        lines.append("SENTINELSHIELD - INFORME DE AUDITORÍA")
        lines.append("=" * 50)
        lines.append(f"Fecha:     {report.get('timestamp')}")
        lines.append(f"Host:      {report.get('hostname')}")
        lines.append(f"IP local:  {report.get('local_ip')}")
        lines.append(f"Objetivo:  {report.get('target')}")
        lines.append(f"Plataforma:{report.get('platform')}")
        lines.append("")
        lines.append(f"PUNTUACIÓN: {s.get('score', 0)}/100  ({s.get('label', '')})")
        lines.append("")
        lines.append("HALLAZGOS:")
        for fnd in report.get("findings", []):
            lines.append(f"- [{fnd.get('risk')}] {fnd.get('name')}: {fnd.get('message')}")
        lines.append("")
        lines.append("PUERTOS ABIERTOS:")
        ops = report.get("open_ports", [])
        if ops:
            for p in ops:
                lines.append(f"- {p['port']}/{p.get('service')} ({p.get('risk')}): {p.get('description')}")
        else:
            lines.append("- Ninguno detectado.")
        lines.append("")
        lines.append("RECOMENDACIONES:")
        for r in s.get("recommendations", []):
            lines.append(f"- {r}")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        self._log(f"Informe TXT guardado en: {path}")
        messagebox.showinfo("Informe guardado", f"Informe guardado en:\n{path}")

    def open_reports_dir(self):
        ensure_reports_dir()
        try:
            os.startfile(REPORTS_DIR)  # Windows
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo abrir la carpeta:\n{e}")


def main():
    ensure_reports_dir()
    app = SentinelApp()
    app.mainloop()


if __name__ == "__main__":
    main()
