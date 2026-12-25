"""
SentinelShield - Vulnerability scanner module
"""
from __future__ import annotations

import socket
import ssl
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
    443: ("HTTPS", "Baja", "Web cifrada; revisar configuración TLS."),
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

RISK_WEIGHTS = {"Crítica": 25, "Alta": 15, "Media": 8, "Baja": 2, "Info": 0}


def _run(cmd: List[str], timeout: int = 15) -> Tuple[int, str]:
    try:
        # Use shell=False; on Windows some commands need shell or specific exe
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        out = (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
        return r.returncode, out.strip()
    except FileNotFoundError:
        return 127, f"Comando no encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "Tiempo de espera agotado"
    except Exception as e:
        return 1, str(e)


def _run_powershell(script: str, timeout: int = 20) -> Tuple[int, str]:
    return _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=timeout)


def scan_port(host: str, port: int, timeout: float = 0.6) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        result = s.connect_ex((host, port))
        return result == 0
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def scan_ports(host: str, ports: Optional[List[int]] = None, max_workers: int = 100) -> List[Dict[str, Any]]:
    ports = ports or list(COMMON_PORTS.keys())
    results = []
    # Resolve host
    try:
        target_ip = socket.gethostbyname(host)
    except Exception:
        target_ip = host

    def check(p: int):
        is_open = scan_port(target_ip, p)
        service, risk, desc = COMMON_PORTS.get(p, ("Desconocido", "Media", "Puerto no catalogado."))
        return {
            "port": p,
            "open": is_open,
            "service": service,
            "risk": risk,
            "description": desc,
        }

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
            # extract ON/OFF
            val = line.split()[-1].upper()
            profiles[current] = val
    all_on = bool(profiles) and all(v in ("ON", "ACTIVADO") for v in profiles.values())
    any_off = any(v not in ("ON", "ACTIVADO") for v in profiles.values()) if profiles else True
    return {
        "ok": code == 0,
        "profiles": profiles,
        "all_enabled": all_on,
        "any_disabled": any_off,
        "raw": out[:2000],
        "risk": "Baja" if all_on else "Crítica",
        "message": "Firewall activo en todos los perfiles." if all_on else "Firewall desactivado o incompleto en algunos perfiles.",
    }


def check_defender() -> Dict[str, Any]:
    ps = (
        "$p = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
        "if ($p) { $p | Select-Object AMServiceEnabled,AntispywareEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled | ConvertTo-Json -Compress } "
        "else { Write-Output 'NO_DEFENDER' }"
    )
    code, out = _run_powershell(ps, timeout=25)
    if code != 0 or not out or "NO_DEFENDER" in out:
        return {
            "available": False,
            "enabled": False,
            "risk": "Alta",
            "message": "No se pudo verificar Microsoft Defender (puede no estar disponible o faltan permisos).",
            "raw": out[:1500],
        }
    try:
        # Sometimes output has extra lines; find JSON
        m = re.search(r"\{.*\}", out, re.DOTALL)
        data = json.loads(m.group(0)) if m else {}
    except Exception:
        data = {}
    realtime = bool(data.get("RealTimeProtectionEnabled"))
    av = bool(data.get("AntivirusEnabled"))
    enabled = realtime and av
    return {
        "available": True,
        "enabled": enabled,
        "details": data,
        "risk": "Baja" if enabled else "Alta",
        "message": "Defender con protección en tiempo real activa." if enabled else "Defender no está completamente activo.",
        "raw": out[:1500],
    }


def check_rdp() -> Dict[str, Any]:
    ps = r"(Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections"
    code, out = _run_powershell(ps, timeout=15)
    val = out.strip()
    if val == "0":
        return {"enabled": True, "risk": "Alta", "message": "RDP (Escritorio Remoto) está HABILITADO. Desactívalo si no se usa."}
    if val == "1":
        return {"enabled": False, "risk": "Baja", "message": "RDP (Escritorio Remoto) está deshabilitado."}
    return {"enabled": None, "risk": "Info", "message": f"No se pudo determinar estado de RDP. ({out[:200]})"}


def check_guest_account() -> Dict[str, Any]:
    code, out = _run(["net", "user", "guest"], timeout=15)
    # Look for "Account active" line
    active = None
    for line in out.splitlines():
        if "Account active" in line or "Cuenta activa" in line:
            active = "yes" in line.lower() or "sí" in line.lower() or "si" in line.lower()
            break
    if active is True:
        return {"active": True, "risk": "Alta", "message": "La cuenta Invitado está ACTIVA. Debería desactivarse."}
    if active is False:
        return {"active": False, "risk": "Baja", "message": "La cuenta Invitado está desactivada."}
    return {"active": None, "risk": "Info", "message": "No se pudo verificar la cuenta Invitado.", "raw": out[:500]}


def check_password_policy() -> Dict[str, Any]:
    code, out = _run(["net", "accounts"], timeout=15)
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    # Heuristic
    min_len = None
    for k, v in info.items():
        if "Minimum password length" in k or "Longitud mínima de la contraseña" in k:
            try:
                min_len = int(re.search(r"(\d+)", v).group(1))
            except Exception:
                pass
    risk = "Info"
    msg = "Política de contraseñas obtenida."
    if min_len is not None:
        if min_len < 8:
            risk = "Alta"
            msg = f"Longitud mínima de contraseña es {min_len} (recomendado >= 12)."
        elif min_len < 12:
            risk = "Media"
            msg = f"Longitud mínima de contraseña es {min_len} (recomendado >= 12)."
        else:
            risk = "Baja"
            msg = f"Longitud mínima de contraseña es {min_len} (aceptable)."
    return {"ok": code == 0, "min_length": min_len, "policy": info, "risk": risk, "message": msg, "raw": out[:2000]}


def check_shares() -> Dict[str, Any]:
    code, out = _run(["net", "share"], timeout=15)
    shares = []
    for line in out.splitlines():
        # lines like: C$       C:\                            Default share
        m = re.match(r"^([A-Za-z0-9$_-]+)\s{2,}(\S+)\s{2,}(.*)$", line.strip())
        if m:
            name, resource, remark = m.groups()
            if name.lower() in ("share name", "nombre de recurso", "nombre"):
                continue
            shares.append({"name": name, "resource": resource, "remark": remark.strip()})
    # Non-admin shares (not C$, ADMIN$, IPC$) are more concerning
    non_default = [s for s in shares if not s["name"].upper().endswith("$") and s["name"].upper() != "IPC$"]
    risky = len(non_default) > 0
    return {
        "ok": code == 0,
        "shares": shares,
        "non_default_shares": non_default,
        "risk": "Media" if risky else "Baja",
        "message": (f"Se detectaron {len(non_default)} recursos compartidos no predeterminados. Revísalos." if risky
                    else "Solo se detectaron recursos compartidos predeterminados del sistema."),
        "raw": out[:2000],
    }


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
                if state == "LISTENING" or (proto == "UDP" and state == "*:*"):
                    listening.append(entry)
                elif state == "ESTABLISHED":
                    established.append(entry)
    # extract listening ports
    listen_ports = set()
    for e in listening:
        try:
            port = int(e["local"].rsplit(":", 1)[-1])
            listen_ports.add(port)
        except Exception:
            pass
    suspicious = []
    for p in sorted(listen_ports):
        if p in COMMON_PORTS:
            service, risk, desc = COMMON_PORTS[p]
            if risk in ("Crítica", "Alta"):
                suspicious.append({"port": p, "service": service, "risk": risk, "description": desc})
    return {
        "ok": code == 0,
        "listening_count": len(listening),
        "established_count": len(established),
        "listening_ports": sorted(listen_ports),
        "suspicious_listening": suspicious,
        "risk": "Alta" if suspicious else "Baja",
        "message": (f"Se detectaron {len(suspicious)} puertos sensibles en escucha." if suspicious
                    else "No se detectaron puertos sensibles críticos en escucha."),
        "raw": out[:4000],
    }


def check_smbv1() -> Dict[str, Any]:
    ps = (
        "$f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue; "
        "if ($f) { $f.State } else { 'UNKNOWN' }"
    )
    code, out = _run_powershell(ps, timeout=30)
    state = out.strip().splitlines()[-1].strip() if out.strip() else "UNKNOWN"
    if state.lower() == "enabled":
        return {"enabled": True, "risk": "Crítica", "message": "SMBv1 está HABILITADO. Es vulnerable (EternalBlue). Desactívalo.", "raw": out[:500]}
    if state.lower() == "disabled":
        return {"enabled": False, "risk": "Baja", "message": "SMBv1 está deshabilitado (bien).", "raw": out[:500]}
    return {"enabled": None, "risk": "Info", "message": f"No se pudo determinar estado de SMBv1 ({state}).", "raw": out[:500]}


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
    if not has_lower:
        issues.append("Falta minúsculas.")
    if not has_upper:
        issues.append("Falta mayúsculas.")
    if not has_digit:
        issues.append("Faltan números.")
    if not has_symbol:
        issues.append("Faltan símbolos.")
    if variety < 3:
        recommendations.append("Combina mayúsculas, minúsculas, números y símbolos.")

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
    if score >= 80:
        level = "Fuerte"
    elif score >= 55:
        level = "Media"
    else:
        level = "Débil"
    return {
        "score": score,
        "level": level,
        "length": length,
        "issues": issues,
        "recommendations": recommendations or ["Buena contraseña. Manténla única y usa un gestor de contraseñas."],
    }


def calculate_overall_score(findings: List[Dict[str, Any]], open_ports: List[Dict[str, Any]]) -> Dict[str, Any]:
    # Start at 100 and subtract based on risks
    score = 100
    deductions = []

    # Open risky ports
    for p in open_ports:
        if not p.get("open"):
            continue
        risk = p.get("risk", "Media")
        w = RISK_WEIGHTS.get(risk, 5)
        # Open port on local scan is meaningful but context matters; weight a bit lower
        d = min(w, 15)
        score -= d
        deductions.append(f"Puerto {p['port']} ({p.get('service')}) abierto: -{d}")

    for f in findings:
        risk = f.get("risk", "Info")
        w = RISK_WEIGHTS.get(risk, 0)
        if w > 0:
            # avoid double-counting firewall/ports too harshly
            d = w
            name = f.get("name", "Hallazgo")
            score -= d
            deductions.append(f"{name}: -{d}")

    score = max(0, min(100, score))
    if score >= 85:
        label = "Bueno"
    elif score >= 65:
        label = "Mejorable"
    elif score >= 40:
        label = "Alto riesgo"
    else:
        label = "Crítico"
    return {"score": score, "label": label, "deductions": deductions}


def run_full_scan(target: str = "127.0.0.1", progress_cb=None) -> Dict[str, Any]:
    report = {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "target": target,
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

    step("Escaneando puertos comunes...")
    ports = scan_ports(target)
    open_ports = [p for p in ports if p["open"]]
    report["open_ports"] = open_ports
    report["port_scan"] = ports

    step("Verificando firewall de Windows...")
    fw = check_windows_firewall()
    fw["name"] = "Firewall de Windows"
    report["findings"].append(fw)
    report["firewall"] = fw

    step("Verificando Microsoft Defender...")
    df = check_defender()
    df["name"] = "Microsoft Defender"
    report["findings"].append(df)
    report["defender"] = df

    step("Verificando RDP...")
    rdp = check_rdp()
    rdp["name"] = "Escritorio Remoto (RDP)"
    report["findings"].append(rdp)
    report["rdp"] = rdp

    step("Verificando cuenta Invitado...")
    guest = check_guest_account()
    guest["name"] = "Cuenta Invitado"
    report["findings"].append(guest)
    report["guest"] = guest

    step("Verificando política de contraseñas...")
    pol = check_password_policy()
    pol["name"] = "Política de contraseñas"
    report["findings"].append(pol)
    report["password_policy"] = pol

    step("Verificando recursos compartidos...")
    shares = check_shares()
    shares["name"] = "Recursos compartidos"
    report["findings"].append(shares)
    report["shares"] = shares

    step("Verificando conexiones y puertos en escucha...")
    conns = check_open_connections()
    conns["name"] = "Conexiones/puertos en escucha"
    report["findings"].append(conns)
    report["connections"] = conns

    step("Verificando SMBv1...")
    smbv1 = check_smbv1()
    smbv1["name"] = "SMBv1"
    report["findings"].append(smbv1)
    report["smbv1"] = smbv1

    step("Calculando puntuación de seguridad...")
    summary = calculate_overall_score(report["findings"], open_ports)
    # Recommendations
    recs = []
    if not fw.get("all_enabled"):
        recs.append("Activa el Firewall de Windows en todos los perfiles (Dominio, Privado, Público).")
    if not df.get("enabled"):
        recs.append("Activa Microsoft Defender y la protección en tiempo real.")
    if rdp.get("enabled") is True:
        recs.append("Desactiva RDP si no es necesario o restrígelo por VPN/IP permitida.")
    if guest.get("active") is True:
        recs.append("Desactiva la cuenta Invitado.")
    min_len = pol.get("min_length")
    if isinstance(min_len, int) and min_len < 12:
        recs.append("Aumenta la longitud mínima de contraseña a 12 o más.")
    if shares.get("non_default_shares"):
        recs.append("Revisa y elimina recursos compartidos innecesarios.")
    if smbv1.get("enabled") is True:
        recs.append("Desactiva SMBv1 inmediatamente.")
    for p in open_ports:
        if p["risk"] in ("Crítica", "Alta"):
            recs.append(f"Cierra o restringe el puerto {p['port']} ({p['service']}) con el firewall.")
    # Deduplicate while preserving order
    seen = set()
    uniq = []
    for r in recs:
        if r not in seen:
            uniq.append(r)
            seen.add(r)
    summary["recommendations"] = uniq or ["No se detectaron problemas críticos. Mantén el sistema actualizado."]
    report["summary"] = summary

    step("Escaneo completado.")
    return report
