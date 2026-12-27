"""
SentinelShield - Vulnerability scanner module (defensive audit)
"""
from __future__ import annotations

import socket
import subprocess
import platform
import re
import json
import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Any, Optional, Tuple

COMMON_PORTS = {
    21: ("FTP", "Alta", "Transferencia de archivos sin cifrado; permite robo de credenciales."),
    22: ("SSH", "Media", "Acceso remoto; seguro si usa claves y configuración fuerte."),
    23: ("Telnet", "Crítica", "Protocolo sin cifrado, muy vulnerable a interceptación."),
    25: ("SMTP", "Media", "Correo saliente; puede usarse para spam si está mal configurado."),
    53: ("DNS", "Media", "Servicio DNS; puede ser abusado para amplificación/reflejo."),
    80: ("HTTP", "Media", "Web sin cifrado; expone datos en tránsito."),
    110: ("POP3", "Alta", "Correo sin cifrado; riesgo de robo de credenciales."),
    135: ("RPC", "Alta", "RPC de Windows; objetivo frecuente de exploits."),
    139: ("NetBIOS", "Alta", "Puede exponer información del sistema y recursos compartidos."),
    143: ("IMAP", "Alta", "Correo sin cifrado; riesgo de robo de credenciales."),
    389: ("LDAP", "Media", "Directorio; puede filtrar información si no está asegurado."),
    443: ("HTTPS", "Baja", "Web cifrada; revisar configuración TLS/certificado."),
    445: ("SMB", "Crítica", "Compartición de archivos Windows; vector común de ransomware."),
    1433: ("MSSQL", "Alta", "Base de datos expuesta; riesgo de robo de datos."),
    1521: ("Oracle DB", "Alta", "Base de datos expuesta; riesgo de robo de datos."),
    2049: ("NFS", "Alta", "Sistema de archivos en red; puede exponer datos."),
    3306: ("MySQL", "Alta", "Base de datos expuesta; riesgo de robo de datos."),
    3389: ("RDP", "Crítica", "Escritorio remoto; objetivo principal de intrusiones."),
    5432: ("PostgreSQL", "Alta", "Base de datos expuesta."),
    5900: ("VNC", "Crítica", "Escritorio remoto frecuentemente mal asegurado."),
    5985: ("WinRM HTTP", "Alta", "Administración remota Windows; debe estar restringido."),
    5986: ("WinRM HTTPS", "Media", "Administración remota Windows cifrada."),
    6379: ("Redis", "Crítica", "Base de datos en memoria; a menudo sin autenticación."),
    8080: ("HTTP-Alt", "Media", "Servicio web alternativo; revisar exposición."),
    8443: ("HTTPS-Alt", "Baja", "Servicio web alternativo cifrado."),
    27017: ("MongoDB", "Crítica", "Base de datos frecuentemente expuesta sin auth."),
}

PORT_PROFILES = {
    "rapido": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017],
    "estandar": sorted(COMMON_PORTS.keys()),
    "completo": sorted(set(list(COMMON_PORTS.keys()) + list(range(1, 1025)))),
}

RISK_WEIGHTS = {"Crítica": 25, "Alta": 15, "Media": 8, "Baja": 2, "Info": 0}
FIREWALL_ON_STATES = {"ON", "ACTIVADO", "ACTIVAR", "ENABLED", "ACTIVE"}
NETWORK_CATEGORIES = {"0": "Público (Public)", "1": "Privado (Private)", "2": "Dominio (Domain)"}


def _run(cmd: List[str], timeout: int = 15) -> Tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
        out = (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
        return r.returncode, out.strip()
    except FileNotFoundError:
        return 127, f"Comando no encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "Tiempo de espera agotado"
    except Exception as e:
        return 1, str(e)


def _run_powershell(script: str, timeout: int = 30) -> Tuple[int, str]:
    return _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=timeout)


def scan_port(host: str, port: int, timeout: float = 0.6) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def scan_ports(host: str, ports: Optional[List[int]] = None, max_workers: int = 120) -> List[Dict[str, Any]]:
    ports = ports or list(COMMON_PORTS.keys())
    results = []
    try:
        target_ip = socket.gethostbyname(host)
    except Exception:
        target_ip = host

    def check(p: int):
        is_open = scan_port(target_ip, p)
        service, risk, desc = COMMON_PORTS.get(p, ("Desconocido", "Media" if p < 1024 else "Baja", "Puerto no catalogado; revisar si el servicio es necesario."))
        return {"port": p, "open": is_open, "service": service, "risk": risk, "description": desc}

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(check, p): p for p in ports}
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as e:
                p = futs[fut]
                results.append({"port": p, "open": False, "service": "Error", "risk": "Info", "description": str(e)})
    results.sort(key=lambda x: x["port"])
    return results


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def resolve_process_names(pids: List[str]) -> Dict[str, str]:
    pids_clean = [str(p) for p in pids if str(p).isdigit()]
    if not pids_clean:
        return {}
    code, out = _run(["tasklist", "/FO", "CSV", "/NH"], timeout=20)
    mapping: Dict[str, str] = {}
    if code == 0:
        for line in out.splitlines():
            m = re.match(r'"([^"]+)","(\d+)"', line.strip())
            if m:
                name, pid = m.group(1), m.group(2)
                if pid in pids_clean:
                    mapping[pid] = name
    missing = [p for p in pids_clean if p not in mapping]
    if missing:
        for pid in missing[:80]:
            ps = f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).ProcessName"
            c2, o2 = _run_powershell(ps, timeout=8)
            if c2 == 0 and o2.strip():
                mapping[pid] = o2.strip().splitlines()[-1].strip()
    return mapping


def check_windows_firewall() -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=15)
    profiles = {}
    current = None
    for line in out.splitlines():
        line = line.strip()
        m = re.search(r"(Domain Profile|Private Profile|Public Profile|Perfil de dominio|Perfil privado|Perfil p.blico)", line, re.IGNORECASE)
        if m:
            current = m.group(1)
        if current and ("State" in line or "Estado" in line):
            profiles[current] = line.split()[-1].upper()
    all_on = bool(profiles) and all(v in FIREWALL_ON_STATES for v in profiles.values())
    return {"name": "Firewall de Windows", "ok": code == 0, "profiles": profiles, "all_enabled": all_on,
            "raw": out[:2000], "risk": "Baja" if all_on else "Crítica",
            "message": "Firewall activo en todos los perfiles." if all_on else "Firewall desactivado o incompleto en algunos perfiles."}


def check_defender() -> Dict[str, Any]:
    ps = ("$p = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
          "if ($p) { $p | Select-Object AMServiceEnabled,AntispywareEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled | ConvertTo-Json -Compress } "
          "else { 'NO_DEFENDER' }")
    code, out = _run_powershell(ps, timeout=25)
    if code != 0 or not out or "NO_DEFENDER" in out:
        return {"name": "Microsoft Defender", "available": False, "enabled": False, "risk": "Alta",
                "message": "No se pudo verificar Microsoft Defender (puede no estar disponible o faltan permisos).", "raw": out[:1500]}
    try:
        m = re.search(r"\{.*\}", out, re.DOTALL)
        data = json.loads(m.group(0)) if m else {}
    except Exception:
        data = {}
    enabled = bool(data.get("RealTimeProtectionEnabled")) and bool(data.get("AntivirusEnabled"))
    return {"name": "Microsoft Defender", "available": True, "enabled": enabled, "details": data,
            "risk": "Baja" if enabled else "Alta",
            "message": "Defender con protección en tiempo real activa." if enabled else "Defender no está completamente activo.", "raw": out[:1500]}


def check_rdp() -> Dict[str, Any]:
    ps = r"(Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections"
    code, out = _run_powershell(ps, timeout=15)
    val = out.strip()
    if val == "0":
        return {"name": "Escritorio Remoto (RDP)", "enabled": True, "risk": "Alta", "message": "RDP (Escritorio Remoto) está HABILITADO. Desactívalo si no se usa."}
    if val == "1":
        return {"name": "Escritorio Remoto (RDP)", "enabled": False, "risk": "Baja", "message": "RDP (Escritorio Remoto) está deshabilitado."}
    return {"name": "Escritorio Remoto (RDP)", "enabled": None, "risk": "Info", "message": f"No se pudo determinar estado de RDP. ({out[:200]})"}


def check_guest_account() -> Dict[str, Any]:
    code, out = _run(["net", "user", "guest"], timeout=15)
    active = None
    for line in out.splitlines():
        if "Account active" in line or "Cuenta activa" in line:
            value = line.rsplit(" ", 1)[-1].strip().lower()
            active = value in ("yes", "sí", "si", "true")
            break
    if active is True:
        return {"name": "Cuenta Invitado", "active": True, "risk": "Alta", "message": "La cuenta Invitado está ACTIVA. Debería desactivarse."}
    if active is False:
        return {"name": "Cuenta Invitado", "active": False, "risk": "Baja", "message": "La cuenta Invitado está desactivada."}
    if re.search(r"(no se ha encontrado|not found|no such user|no existe)", out, re.IGNORECASE):
        return {"name": "Cuenta Invitado", "active": False, "risk": "Baja", "message": "La cuenta Invitado no existe (equivalente a desactivada).", "raw": out[:500]}
    return {"name": "Cuenta Invitado", "active": None, "risk": "Info", "message": "No se pudo verificar la cuenta Invitado.", "raw": out[:500]}


def check_password_policy() -> Dict[str, Any]:
    code, out = _run(["net", "accounts"], timeout=15)
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    min_len = None
    for k, v in info.items():
        kl = k.lower()
        if "minimum password length" in kl or ("longitud" in kl and "contrase" in kl):
            try:
                min_len = int(re.search(r"(\d+)", v).group(1))
            except Exception:
                pass
    risk = "Info"
    msg = "Política de contraseñas obtenida."
    if min_len is not None:
        if min_len < 8:
            risk, msg = "Alta", f"Longitud mínima de contraseña es {min_len} (recomendado >= 12)."
        elif min_len < 12:
            risk, msg = "Media", f"Longitud mínima de contraseña es {min_len} (recomendado >= 12)."
        else:
            risk, msg = "Baja", f"Longitud mínima de contraseña es {min_len} (aceptable)."
    return {"name": "Política de contraseñas", "ok": code == 0, "min_length": min_len, "policy": info, "risk": risk, "message": msg, "raw": out[:2000]}


def check_shares() -> Dict[str, Any]:
    code, out = _run(["net", "share"], timeout=15)
    shares = []
    for line in out.splitlines():
        m = re.match(r"^([A-Za-z0-9$_-]+)\s{2,}(\S+)\s{2,}(.*)$", line.strip())
        if m:
            name, resource, remark = m.groups()
            if name.lower() in ("share name", "nombre de recurso", "nombre"):
                continue
            shares.append({"name": name, "resource": resource, "remark": remark.strip()})
    non_default = [s for s in shares if not s["name"].upper().endswith("$") and s["name"].upper() != "IPC$"]
    return {"name": "Recursos compartidos", "ok": code == 0, "shares": shares, "non_default_shares": non_default,
            "risk": "Media" if non_default else "Baja",
            "message": (f"Se detectaron {len(non_default)} recursos compartidos no predeterminados. Revísalos." if non_default
                        else "Solo se detectaron recursos compartidos predeterminados del sistema."), "raw": out[:2000]}


def check_open_connections() -> Dict[str, Any]:
    code, out = _run(["netstat", "-ano"], timeout=20)
    listening = []
    established = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("TCP") or line.startswith("UDP"):
            parts = line.split()
            if len(parts) >= 4:
                proto = parts[0]
                local = parts[1]
                remote = parts[2]
                state = parts[3] if proto == "TCP" else ""
                pid = parts[-1]
                entry = {"proto": proto, "local": local, "remote": remote, "state": state, "pid": pid}
                if state == "LISTENING":
                    listening.append(entry)
                elif proto == "UDP":
                    listening.append(entry)
                elif state == "ESTABLISHED":
                    established.append(entry)
    listen_ports = set()
    for e in listening:
        try:
            listen_ports.add(int(e["local"].rsplit(":", 1)[-1]))
        except Exception:
            pass
    suspicious = []
    for p in sorted(listen_ports):
        if p in COMMON_PORTS:
            service, risk, desc = COMMON_PORTS[p]
            if risk in ("Crítica", "Alta"):
                suspicious.append({"port": p, "service": service, "risk": risk, "description": desc})
    pid_map = resolve_process_names(sorted(set(e.get("pid", "") for e in listening if e.get("pid", "").isdigit())))
    for e in listening:
        e["process"] = pid_map.get(e.get("pid", ""), "")
    est_pids = sorted(set(e.get("pid", "") for e in established if e.get("pid", "").isdigit()))
    est_map = resolve_process_names(est_pids)
    for e in established:
        e["process"] = est_map.get(e.get("pid", ""), "")
    public_established = [e for e in established if not (e.get("remote", "").startswith("127.") or e.get("remote", "").startswith("[::1]") or e.get("remote", "") in ("0.0.0.0:*", "*:*"))]
    return {"name": "Conexiones/puertos en escucha", "ok": code == 0, "listening_count": len(listening),
            "established_count": len(established), "listening_ports": sorted(listen_ports),
            "suspicious_listening": suspicious, "listening": listening[:250], "established": established[:250],
            "public_established": public_established[:150],
            "risk": "Alta" if suspicious else "Baja",
            "message": (f"{len(suspicious)} puertos sensibles en escucha. {len(public_established)} conexiones establecidas a hosts remotos." if suspicious
                        else f"No se detectaron puertos sensibles críticos en escucha. {len(public_established)} conexiones establecidas a hosts remotos.")}


def check_smbv1() -> Dict[str, Any]:
    ps = ("$ErrorActionPreference='SilentlyContinue'; "
          "$f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; "
          "if ($f) { $f.State } else { "
          "$s = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\MrxSmb10' -Name Start; "
          "if ($s) { if ($s.Start -ge 4) { 'Disabled' } else { 'Enabled' } } else { 'UNKNOWN' } }")
    code, out = _run_powershell(ps, timeout=30)
    state = out.strip().splitlines()[-1].strip() if out.strip() else "UNKNOWN"
    low = state.lower()
    if low in ("enabled", "habilitado"):
        return {"name": "SMBv1", "enabled": True, "risk": "Crítica", "message": "SMBv1 está HABILITADO. Es vulnerable. Desactívalo.", "raw": out[:500]}
    if low in ("disabled", "deshabilitado"):
        return {"name": "SMBv1", "enabled": False, "risk": "Baja", "message": "SMBv1 está deshabilitado (bien).", "raw": out[:500]}
    return {"name": "SMBv1", "enabled": None, "risk": "Info", "message": "No se pudo determinar el estado de SMBv1 (puede requerir permisos de Administrador).", "raw": out[:500]}


def check_uac() -> Dict[str, Any]:
    ps = r"$v = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue; if ($v) { $v | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop | ConvertTo-Json -Compress } else { 'NO' }"
    code, out = _run_powershell(ps, timeout=15)
    if code != 0 or not out or out.strip() == 'NO':
        return {"name": "UAC (Control de cuentas)", "risk": "Info", "message": "No se pudo verificar UAC.", "raw": out[:500]}
    try:
        m = re.search(r"\{.*\}", out, re.DOTALL)
        data = json.loads(m.group(0)) if m else {}
    except Exception:
        data = {}
    enabled = bool(data.get("EnableLUA"))
    return {"name": "UAC (Control de cuentas)", "enabled": enabled, "details": data,
            "risk": "Baja" if enabled else "Alta",
            "message": "UAC está habilitado." if enabled else "UAC está deshabilitado (riesgo alto)."}


def check_bitlocker() -> Dict[str, Any]:
    ps = "Get-BitLockerVolume -ErrorAction SilentlyContinue | Select-Object MountPoint,ProtectionStatus,VolumeStatus,EncryptionPercentage | ConvertTo-Json -Compress"
    code, out = _run_powershell(ps, timeout=30)
    if code != 0 or not out.strip():
        code2, out2 = _run(["manage-bde", "-status"], timeout=20)
        if code2 == 0 and out2:
            protected = "Protection On" in out2 or "Protecci" in out2 and "On" in out2
            return {"name": "BitLocker (cifrado de disco)", "available": True, "protected": protected,
                    "risk": "Baja" if protected else "Media",
                    "message": "BitLocker parece estar activo." if protected else "BitLocker no parece estar activo en todos los volúmenes.", "raw": out2[:2000]}
        return {"name": "BitLocker (cifrado de disco)", "available": False, "risk": "Info", "message": "No se pudo verificar BitLocker (puede requerir Admin/edición Pro).", "raw": out[:500]}
    try:
        m = re.search(r"(\{.*\}|\[.*\])", out, re.DOTALL)
        data = json.loads(m.group(0)) if m else []
        if isinstance(data, dict):
            data = [data]
    except Exception:
        data = []
    unprotected = [v for v in data if str(v.get("ProtectionStatus")) not in ("1", "On", "True")]
    ok = len(data) > 0 and len(unprotected) == 0
    return {"name": "BitLocker (cifrado de disco)", "available": True, "volumes": data, "protected": ok,
            "risk": "Baja" if ok else "Media",
            "message": "Todos los volúmenes detectados tienen protección BitLocker." if ok else "Hay volúmenes sin protección BitLocker activa.", "raw": out[:1500]}


def check_network_profiles() -> Dict[str, Any]:
    ps = "Get-NetConnectionProfile -ErrorAction SilentlyContinue | Select-Object Name,InterfaceAlias,NetworkCategory | ConvertTo-Json -Compress"
    code, out = _run_powershell(ps, timeout=15)
    profiles = []
    if code == 0 and out.strip():
        try:
            m = re.search(r"(\{.*\}|\[.*\])", out, re.DOTALL)
            data = json.loads(m.group(0)) if m else []
            if isinstance(data, dict):
                data = [data]
            profiles = data
        except Exception:
            pass
    if profiles:
        cats = ", ".join([f"{p.get('InterfaceAlias','?')}={NETWORK_CATEGORIES.get(str(p.get('NetworkCategory')), p.get('NetworkCategory','?'))}" for p in profiles])
        msg = f"Perfiles de red: {cats}. (En redes no confiables usa perfil Público)."
    else:
        msg = "No se pudieron leer perfiles de red."
    return {"name": "Perfiles de red", "profiles": profiles, "risk": "Info", "message": msg, "raw": out[:1000]}


def check_local_admins() -> Dict[str, Any]:
    ps = "Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object Name,ObjectClass,PrincipalSource | ConvertTo-Json -Compress"
    code, out = _run_powershell(ps, timeout=20)
    members = []
    if code == 0 and out.strip():
        try:
            m = re.search(r"(\{.*\}|\[.*\])", out, re.DOTALL)
            data = json.loads(m.group(0)) if m else []
            if isinstance(data, dict):
                data = [data]
            members = data
        except Exception:
            pass
    if not members:
        code2, out2 = _run(["net", "localgroup", "Administradores"], timeout=15)
        if code2 != 0:
            code2, out2 = _run(["net", "localgroup", "Administrators"], timeout=15)
        if code2 == 0:
            capture = False
            for line in out2.splitlines():
                if line.strip().startswith("---"):
                    capture = True
                    continue
                if capture and line.strip() and "command completed" not in line.lower() and "comando completado" not in line.lower():
                    members.append({"Name": line.strip()})
    count = len(members)
    return {"name": "Administradores locales", "members": members, "count": count,
            "risk": "Baja" if count <= 2 else "Media",
            "message": f"{count} miembro(s) en Administradores. Revisa que solo sean necesarios."}


def check_windows_update() -> Dict[str, Any]:
    ps = r"$k='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install'; $i=Get-ItemProperty -Path $k -ErrorAction SilentlyContinue; if($i){ $i | Select-Object LastSuccessTime,LastError | ConvertTo-Json -Compress } else { 'NO' }"
    code, out = _run_powershell(ps, timeout=15)
    data = {}
    if code == 0 and out.strip() and out.strip() != 'NO':
        try:
            m = re.search(r"\{.*\}", out, re.DOTALL)
            data = json.loads(m.group(0)) if m else {}
        except Exception:
            pass
    last = data.get("LastSuccessTime")
    if not last:
        c2, o2 = _run_powershell("$h = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($h) { $h.InstalledOn.ToString('yyyy-MM-dd') }", timeout=20)
        if c2 == 0 and o2.strip():
            last = o2.strip().splitlines()[-1].strip()
            data["last_hotfix"] = last
    if last:
        return {"name": "Windows Update", "last_success": last, "details": data, "risk": "Baja",
                "message": f"Última instalación correcta de actualizaciones: {last}. Verifica que el sistema esté al día."}
    return {"name": "Windows Update", "details": data, "risk": "Info",
            "message": "No se pudo determinar la última instalación de actualizaciones. Verifica Windows Update manualmente."}


def check_secure_boot() -> Dict[str, Any]:
    ps = ("$ErrorActionPreference='SilentlyContinue'; $v = Confirm-SecureBootUEFI; "
          "if ($null -ne $v) { $v.ToString() } else { "
          "$r = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State' -Name UEFISecureBootEnabled; "
          "if ($r) { $r.UEFISecureBootEnabled.ToString() } else { 'UNKNOWN' } }")
    code, out = _run_powershell(ps, timeout=20)
    val = out.strip().lower().splitlines()[-1] if out.strip() else "unknown"
    if val in ("true", "1"):
        return {"name": "Secure Boot", "enabled": True, "risk": "Baja", "message": "Secure Boot está habilitado."}
    if val in ("false", "0"):
        return {"name": "Secure Boot", "enabled": False, "risk": "Media", "message": "Secure Boot está deshabilitado."}
    return {"name": "Secure Boot", "enabled": None, "risk": "Info", "message": "No se pudo determinar Secure Boot (posible BIOS/Legacy o falta de permisos)."}


def password_strength(password: str) -> Dict[str, Any]:
    score = 0
    issues = []
    recommendations = []
    length = len(password)
    if length >= 16:
        score += 35
    elif length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    else:
        issues.append("La contraseña es demasiado corta (< 8 caracteres).")
        recommendations.append("Usa al menos 12 caracteres (ideal 16+).")

    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))
    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 10
    if not has_lower: issues.append("Falta minúsculas.")
    if not has_upper: issues.append("Falta mayúsculas.")
    if not has_digit: issues.append("Faltan números.")
    if not has_symbol: issues.append("Faltan símbolos.")
    if variety < 3: recommendations.append("Combina mayúsculas, minúsculas, números y símbolos.")

    common = {"123456", "password", "qwerty", "admin", "letmein", "welcome", "monkey", "12345678", "iloveyou", "empresa", "clave"}
    if password.lower() in common or any(c in password.lower() for c in ["password", "1234", "qwer", "admin"]):
        score -= 25
        issues.append("Contiene patrones comunes o fáciles de adivinar.")
        recommendations.append("Evita palabras comunes, nombres o secuencias.")
    if re.search(r"(.)\1{2,}", password):
        score -= 10
        issues.append("Contiene repeticiones de caracteres.")
        recommendations.append("Evita repetir el mismo carácter varias veces.")

    score = max(0, min(100, score))
    level = "Fuerte" if score >= 80 else "Media" if score >= 55 else "Débil"
    return {"score": score, "level": level, "length": length, "issues": issues,
            "recommendations": recommendations or ["Buena contraseña. Manténla única y usa un gestor de contraseñas."]}


def calculate_overall_score(findings: List[Dict[str, Any]], open_ports: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 100
    deductions = []
    for p in open_ports:
        if not p.get("open"):
            continue
        risk = p.get("risk", "Media")
        d = min(RISK_WEIGHTS.get(risk, 5), 15)
        score -= d
        deductions.append(f"Puerto {p['port']} ({p.get('service')}) abierto: -{d}")
    for f in findings:
        risk = f.get("risk", "Info")
        w = RISK_WEIGHTS.get(risk, 0)
        if w > 0:
            score -= w
            deductions.append(f"{f.get('name', 'Hallazgo')}: -{w}")
    score = max(0, min(100, score))
    label = "Bueno" if score >= 85 else "Mejorable" if score >= 65 else "Alto riesgo" if score >= 40 else "Crítico"
    return {"score": score, "label": label, "deductions": deductions}


def run_full_scan(target: str = "127.0.0.1", profile: str = "estandar", ports: Optional[List[int]] = None, progress_cb=None) -> Dict[str, Any]:
    report = {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "target": target,
        "profile": profile,
        "platform": platform.platform(),
        "hostname": socket.gethostname(),
        "local_ip": get_local_ip(),
        "findings": [],
        "open_ports": [],
        "summary": {},
    }

    def step(msg):
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    selected_ports = ports if ports else PORT_PROFILES.get(profile, PORT_PROFILES["estandar"])
    selected_ports = sorted(set(int(p) for p in selected_ports if 1 <= int(p) <= 65535))
    step(f"Escaneando puertos ({len(selected_ports)} puertos, perfil {profile})...")
    ports_result = scan_ports(target, selected_ports)
    open_ports = [p for p in ports_result if p["open"]]
    report["open_ports"] = open_ports
    report["port_scan"] = ports_result
    report["scanned_ports_count"] = len(selected_ports)

    checks = [
        ("Verificando firewall de Windows...", check_windows_firewall),
        ("Verificando Microsoft Defender...", check_defender),
        ("Verificando RDP...", check_rdp),
        ("Verificando cuenta Invitado...", check_guest_account),
        ("Verificando política de contraseñas...", check_password_policy),
        ("Verificando recursos compartidos...", check_shares),
        ("Verificando conexiones y puertos en escucha...", check_open_connections),
        ("Verificando SMBv1...", check_smbv1),
        ("Verificando UAC...", check_uac),
        ("Verificando BitLocker...", check_bitlocker),
        ("Verificando perfiles de red...", check_network_profiles),
        ("Verificando administradores locales...", check_local_admins),
        ("Verificando Windows Update...", check_windows_update),
        ("Verificando Secure Boot...", check_secure_boot),
    ]
    for msg, fn in checks:
        step(msg)
        try:
            res = fn()
        except Exception as e:
            res = {"name": msg.replace("Verificando ", "").replace("...", ""), "risk": "Info", "message": f"Error al comprobar: {e}"}
        report["findings"].append(res)

    step("Calculando puntuación de seguridad...")
    summary = calculate_overall_score(report["findings"], open_ports)
    recs = []

    def has(name_part, predicate):
        return any(name_part.lower() in f.get("name", "").lower() and predicate(f) for f in report["findings"])

    if has("Firewall de Windows", lambda f: not f.get("all_enabled")):
        recs.append("Activa el Firewall de Windows en todos los perfiles (Dominio, Privado, Público).")
    if has("Microsoft Defender", lambda f: not f.get("enabled")):
        recs.append("Activa Microsoft Defender y la protección en tiempo real.")
    if has("Escritorio Remoto", lambda f: f.get("enabled") is True):
        recs.append("Desactiva RDP si no es necesario o restrígelo por VPN/IP permitida.")
    if has("Cuenta Invitado", lambda f: f.get("active") is True):
        recs.append("Desactiva la cuenta Invitado.")
    if has("Política de contraseñas", lambda f: isinstance(f.get("min_length"), int) and f.get("min_length") < 12):
        recs.append("Aumenta la longitud mínima de contraseña a 12 o más.")
    if has("Recursos compartidos", lambda f: len(f.get("non_default_shares", [])) > 0):
        recs.append("Revisa y elimina recursos compartidos innecesarios.")
    if has("SMBv1", lambda f: f.get("enabled") is True):
        recs.append("Desactiva SMBv1 inmediatamente.")
    if has("UAC", lambda f: f.get("enabled") is False):
        recs.append("Habilita UAC (Control de cuentas de usuario).")
    if has("BitLocker", lambda f: f.get("available") and not f.get("protected")):
        recs.append("Activa BitLocker para cifrar los discos.")
    if has("Secure Boot", lambda f: f.get("enabled") is False):
        recs.append("Habilita Secure Boot en BIOS/UEFI si el hardware lo soporta.")
    if has("Administradores locales", lambda f: (f.get("count") or 0) > 2):
        recs.append("Reduce la cantidad de cuentas administradoras locales al mínimo necesario.")
    for p in open_ports:
        if p["risk"] in ("Crítica", "Alta"):
            recs.append(f"Cierra o restringe el puerto {p['port']} ({p['service']}) con el firewall.")

    seen = set()
    uniq = []
    for r in recs:
        if r not in seen:
            uniq.append(r)
            seen.add(r)
    summary["recommendations"] = uniq or ["No se detectaron problemas críticos. Mantén el sistema actualizado y con copias de seguridad."]
    report["summary"] = summary
    step("Escaneo completado.")
    return report


def compare_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    os_ = old.get("summary", {}).get("score", 0)
    ns = new.get("summary", {}).get("score", 0)
    old_ports = {p["port"] for p in old.get("open_ports", [])}
    new_ports = {p["port"] for p in new.get("open_ports", [])}
    old_find = {f.get("name"): f.get("risk") for f in old.get("findings", [])}
    new_find = {f.get("name"): f.get("risk") for f in new.get("findings", [])}
    return {
        "old_score": os_,
        "new_score": ns,
        "delta": ns - os_,
        "new_open_ports": sorted(new_ports - old_ports),
        "closed_ports": sorted(old_ports - new_ports),
        "new_findings": sorted(new_find.keys() - old_find.keys()),
        "resolved_findings": sorted(old_find.keys() - new_find.keys()),
        "worsened": sorted([k for k in new_find if k in old_find and RISK_WEIGHTS.get(new_find[k], 0) > RISK_WEIGHTS.get(old_find[k], 0)]),
        "improved": sorted([k for k in new_find if k in old_find and RISK_WEIGHTS.get(new_find[k], 0) < RISK_WEIGHTS.get(old_find[k], 0)]),
    }


def generate_html_report(report: Dict[str, Any]) -> str:
    s = report.get("summary", {})
    score = s.get("score", 0)
    label = s.get("label", "")
    color = "#16a34a" if score >= 85 else "#ca8a04" if score >= 65 else "#dc2626"

    def esc(x):
        return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    rows = ""
    for f in report.get("findings", []):
        risk = f.get("risk", "Info")
        rc = {"Crítica": "#dc2626", "Alta": "#ea580c", "Media": "#ca8a04", "Baja": "#16a34a"}.get(risk, "#6b7280")
        rows += f"<tr><td>{esc(f.get('name',''))}</td><td style='color:{rc};font-weight:bold'>{esc(risk)}</td><td>{esc(f.get('message',''))}</td></tr>"

    ports_rows = ""
    for p in report.get("open_ports", []):
        risk = p.get("risk", "Info")
        rc = {"Crítica": "#dc2626", "Alta": "#ea580c", "Media": "#ca8a04", "Baja": "#16a34a"}.get(risk, "#6b7280")
        ports_rows += f"<tr><td>{p.get('port')}</td><td>{esc(p.get('service',''))}</td><td style='color:{rc};font-weight:bold'>{esc(risk)}</td><td>{esc(p.get('description',''))}</td></tr>"
    if not ports_rows:
        ports_rows = "<tr><td colspan='4'>No se detectaron puertos abiertos en el perfil escaneado.</td></tr>"

    recs = "".join(f"<li>{esc(r)}</li>" for r in s.get("recommendations", []))
    return f"""<!doctype html><html lang='es'><head><meta charset='utf-8'><title>SentinelShield - Informe</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#f8fafc;color:#111827}} .card{{background:white;border:1px solid #e5e7eb;border-radius:10px;padding:16px;margin-bottom:16px}} h1{{margin:0 0 8px 0}} table{{width:100%;border-collapse:collapse}} th,td{{border-bottom:1px solid #e5e7eb;padding:8px;text-align:left;vertical-align:top}} th{{background:#f3f4f6}} .score{{font-size:28px;font-weight:bold;color:{color}}} .muted{{color:#6b7280}}</style></head>
<body><div class='card'><h1>🛡️ SentinelShield - Informe de auditoría</h1>
<p><b>Fecha:</b> {esc(report.get('timestamp',''))} | <b>Host:</b> {esc(report.get('hostname',''))} | <b>IP local:</b> {esc(report.get('local_ip',''))} | <b>Objetivo:</b> {esc(report.get('target',''))}</p>
<p><b>Plataforma:</b> {esc(report.get('platform',''))} | <b>Perfil:</b> {esc(report.get('profile',''))} | <b>Puertos escaneados:</b> {esc(report.get('scanned_ports_count',''))}</p>
<p class='score'>Puntuación: {score}/100 ({esc(label)})</p></div>
<div class='card'><h2>Hallazgos</h2><table><tr><th>Área</th><th>Riesgo</th><th>Detalle</th></tr>{rows}</table></div>
<div class='card'><h2>Puertos abiertos</h2><table><tr><th>Puerto</th><th>Servicio</th><th>Riesgo</th><th>Descripción</th></tr>{ports_rows}</table></div>
<div class='card'><h2>Recomendaciones</h2><ul>{recs}</ul></div>
<p class='muted'>Generado por SentinelShield - Auditoría defensiva. Solo para sistemas propios o con autorización.</p>
</body></html>"""
