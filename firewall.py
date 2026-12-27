
"""
SentinelShield - Firewall hardening module (Windows)
"""
from __future__ import annotations

import subprocess
import datetime
import re
import os
import json
from typing import Dict, Any, List, Tuple, Optional

APP_NAME = "SentinelShield"
FIREWALL_ON_STATES = {"ON", "ACTIVADO", "ACTIVAR", "ENABLED", "ACTIVE"}


def _run(cmd: List[str], timeout: int = 30) -> Tuple[int, str]:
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


def is_admin() -> bool:
    code, _ = _run(["net", "session"], timeout=10)
    return code == 0


def _ps(script: str, timeout: int = 60) -> Tuple[int, str]:
    return _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=timeout)


def get_firewall_state() -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=20)
    profiles = {}
    current = None
    for line in out.splitlines():
        line = line.strip()
        m = re.search(r"(Domain Profile|Private Profile|Public Profile|Perfil de dominio|Perfil privado|Perfil p.blico)", line, re.IGNORECASE)
        if m:
            current = m.group(1)
        if current and ("State" in line or "Estado" in line):
            profiles[current] = line.split()[-1].upper()
    return {"ok": code == 0, "profiles": profiles,
            "all_enabled": bool(profiles) and all(v in FIREWALL_ON_STATES for v in profiles.values()), "raw": out}


def enable_firewall() -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "set", "allprofiles", "state", "on"], timeout=30)
    return {"ok": code == 0, "action": "Activar firewall en todos los perfiles", "output": out}


def set_default_policy(inbound: str = "blockinbound", outbound: str = "allowoutbound") -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", f"{inbound},{outbound}"], timeout=30)
    return {"ok": code == 0, "action": f"Pol?tica por defecto: {inbound},{outbound}", "output": out}


def block_port(port: int, proto: str = "TCP", name: Optional[str] = None) -> Dict[str, Any]:
    proto = proto.upper()
    if proto not in ("TCP", "UDP"):
        return {"ok": False, "action": "Bloquear puerto", "output": "Protocolo inv?lido (usa TCP o UDP)."}
    rule_name = name or f"{APP_NAME}_Block_{proto}_{port}"
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=15)
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block",
           f"protocol={proto}", f"localport={port}", "profile=any", "enable=yes"]
    code, out = _run(cmd, timeout=30)
    return {"ok": code == 0, "action": f"Bloquear puerto {proto}/{port}", "output": out, "rule": rule_name}


def allow_port(port: int, proto: str = "TCP", name: Optional[str] = None) -> Dict[str, Any]:
    proto = proto.upper()
    rule_name = name or f"{APP_NAME}_Allow_{proto}_{port}"
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=15)
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=allow",
           f"protocol={proto}", f"localport={port}", "profile=any", "enable=yes"]
    code, out = _run(cmd, timeout=30)
    return {"ok": code == 0, "action": f"Permitir puerto {proto}/{port}", "output": out, "rule": rule_name}


def block_ip(remote_ip: str, name: Optional[str] = None) -> Dict[str, Any]:
    # basic validation
    if not re.match(r"^[0-9a-fA-F\.:/]+$", remote_ip):
        return {"ok": False, "action": "Bloquear IP", "output": "IP/rango inv?lido."}
    rule_name = name or f"{APP_NAME}_BlockIP_{remote_ip.replace('/','_').replace(':','-')}"
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=15)
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block",
           f"remoteip={remote_ip}", "profile=any", "enable=yes"]
    code, out = _run(cmd, timeout=30)
    return {"ok": code == 0, "action": f"Bloquear IP/rango {remote_ip}", "output": out, "rule": rule_name}


def rule_app(program_path: str, action: str = "block", direction: str = "in", name: Optional[str] = None) -> Dict[str, Any]:
    path = (program_path or "").strip().strip('"')
    action = action.lower()
    direction = direction.lower()
    if action not in ("block", "allow") or direction not in ("in", "out"):
        return {"ok": False, "action": "Regla por aplicación", "output": "Acción o dirección inválida."}
    if not path or not os.path.isabs(path) or not path.lower().endswith(".exe") or any(c in path for c in '";|&<>'):
        return {"ok": False, "action": "Regla por aplicación", "output": "Introduce la ruta absoluta a un .exe (ej: C:\\Program Files\\App\\app.exe)."}
    tag = "Block" if action == "block" else "Allow"
    rule_name = name or f"{APP_NAME}_{tag}App_{os.path.basename(path).replace(' ', '_')}"
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=15)
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", f"dir={direction}",
           f"action={action}", f'program="{path}"', "profile=any", "enable=yes"]
    code, out = _run(cmd, timeout=30)
    return {"ok": code == 0, "action": f"{tag.capitalize()} aplicación {path}", "output": out, "rule": rule_name}


def remove_rule(name: str) -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], timeout=20)
    return {"ok": code == 0, "action": f"Eliminar regla {name}", "output": out}


def list_sentinel_rules() -> Dict[str, Any]:
    ps = (f"Get-NetFirewallRule -DisplayName '{APP_NAME}*' -ErrorAction SilentlyContinue | "
          "Select-Object DisplayName,Enabled,Direction,Action,Profile | ConvertTo-Json -Compress")
    code, out = _ps(ps, timeout=30)
    if code != 0 or not out.strip():
        code2, out2 = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], timeout=30)
        rules = []
        if code2 == 0:
            block = {}
            for line in out2.splitlines():
                line = line.rstrip()
                if not line.strip():
                    name = block.get("Rule Name", "") or block.get("Nombre de regla", "")
                    if name.startswith(APP_NAME):
                        rules.append(block)
                    block = {}
                    continue
                if ":" in line:
                    k, v = line.split(":", 1)
                    block[k.strip()] = v.strip()
            name = block.get("Rule Name", "") or block.get("Nombre de regla", "")
            if name.startswith(APP_NAME):
                rules.append(block)
        return {"ok": code2 == 0, "rules": rules, "raw": out2[:3000]}
    try:
        m = re.search(r"(\{.*\}|\[.*\])", out, re.DOTALL)
        data = json.loads(m.group(0)) if m else []
        if isinstance(data, dict):
            data = [data]
        return {"ok": True, "rules": data, "raw": out[:3000]}
    except Exception:
        return {"ok": False, "rules": [], "raw": out[:3000]}


def export_firewall_policy(path: str) -> Dict[str, Any]:
    d = os.path.dirname(path)
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)
    code, out = _run(["netsh", "advfirewall", "export", path], timeout=60)
    return {"ok": code == 0, "action": f"Exportar pol?tica a {path}", "output": out, "path": path}


def import_firewall_policy(path: str) -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "import", path], timeout=60)
    return {"ok": code == 0, "action": f"Importar pol?tica desde {path}", "output": out, "path": path}


def enable_firewall_logging(log_path: str = r"%systemroot%\system32\LogFiles\Firewall\pfirewall.log") -> Dict[str, Any]:
    actions = []
    for profile in ["domainprofile", "privateprofile", "publicprofile"]:
        code, out = _run(["netsh", "advfirewall", "set", profile, "logging", "filename", log_path, "maxfilesize", "4096",
                          "droppedconnections", "enable", "allowedconnections", "disable"], timeout=20)
        actions.append({"profile": profile, "ok": code == 0, "output": out})
    return {"ok": all(a["ok"] for a in actions), "action": "Habilitar logging del firewall (conexiones bloqueadas)", "actions": actions, "log_path": log_path}


def harden_basic() -> Dict[str, Any]:
    actions = []
    actions.append(get_firewall_state())
    actions.append(enable_firewall())
    actions.append(set_default_policy("blockinbound", "allowoutbound"))
    risky_ports = [
        (23, "TCP", "Telnet"), (135, "TCP", "RPC"), (139, "TCP", "NetBIOS"), (445, "TCP", "SMB"),
        (3389, "TCP", "RDP"), (5900, "TCP", "VNC"), (6379, "TCP", "Redis"), (27017, "TCP", "MongoDB"),
        (5985, "TCP", "WinRM_HTTP"),
    ]
    for port, proto, label in risky_ports:
        actions.append(block_port(port, proto, name=f"{APP_NAME}_Block_{label}_{proto}_{port}"))
    result = {"ok": all(a.get("ok", True) for a in actions if "ok" in a),
              "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
              "actions": actions,
              "message": "Endurecimiento b?sico aplicado. Revisa las reglas si alg?n servicio leg?timo necesita acceso."}
    return result


def harden_enterprise() -> Dict[str, Any]:
    # More strict: includes basic + blocks more admin/db ports inbound + enables logging
    actions = [harden_basic()]
    extra = [
        (21, "TCP", "FTP"), (25, "TCP", "SMTP"), (110, "TCP", "POP3"), (143, "TCP", "IMAP"),
        (1433, "TCP", "MSSQL"), (1521, "TCP", "OracleDB"), (3306, "TCP", "MySQL"), (5432, "TCP", "PostgreSQL"),
        (2049, "TCP", "NFS"), (389, "TCP", "LDAP"),
    ]
    for port, proto, label in extra:
        actions.append(block_port(port, proto, name=f"{APP_NAME}_Block_{label}_{proto}_{port}"))
    actions.append(enable_firewall_logging())
    return {"ok": all(a.get("ok", True) for a in actions if isinstance(a, dict)),
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "actions": actions,
            "message": "Plantilla empresa aplicada (b?sico + puertos admin/DB bloqueados + logging). Revisa impacto en servicios."}


def disable_smbv1() -> Dict[str, Any]:
    ps = "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Select-Object FeatureName,State,RestartNeeded | ConvertTo-Json -Compress"
    code, out = _ps(ps, timeout=120)
    return {"ok": code == 0, "action": "Desactivar SMBv1", "output": out, "note": "Puede requerir reinicio."}


def disable_rdp() -> Dict[str, Any]:
    ps = ("Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1; "
          "Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue; 'RDP_DISABLED'")
    code, out = _ps(ps, timeout=60)
    return {"ok": code == 0 and "RDP_DISABLED" in out, "action": "Desactivar RDP", "output": out}


def enable_rdp() -> Dict[str, Any]:
    ps = ("Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0; "
          "Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue; 'RDP_ENABLED'")
    code, out = _ps(ps, timeout=60)
    return {"ok": code == 0 and "RDP_ENABLED" in out, "action": "Activar RDP", "output": out}


def disable_guest_account() -> Dict[str, Any]:
    code, out = _run(["net", "user", "guest", "/active:no"], timeout=20)
    return {"ok": code == 0, "action": "Desactivar cuenta Invitado", "output": out}


def get_status_summary() -> Dict[str, Any]:
    return {"admin": is_admin(), "firewall": get_firewall_state(), "rules": list_sentinel_rules()}


def auto_backup(base_dir: str) -> Dict[str, Any]:
    backup_dir = os.path.join(base_dir, "backups")
    os.makedirs(backup_dir, exist_ok=True)
    path = os.path.join(backup_dir, f"firewall-backup-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.wfw")
    res = export_firewall_policy(path)
    # also keep a latest pointer file
    if res.get("ok"):
        latest = os.path.join(backup_dir, "LATEST_BACKUP.txt")
        try:
            with open(latest, "w", encoding="utf-8") as f:
                f.write(path)
        except Exception:
            pass
    return res


def restore_latest_backup(base_dir: str) -> Dict[str, Any]:
    latest = os.path.join(base_dir, "backups", "LATEST_BACKUP.txt")
    if not os.path.exists(latest):
        return {"ok": False, "action": "Restaurar ?ltimo respaldo", "output": "No hay respaldo previo."}
    try:
        with open(latest, "r", encoding="utf-8") as f:
            path = f.read().strip()
    except Exception as e:
        return {"ok": False, "action": "Restaurar ?ltimo respaldo", "output": str(e)}
    if not path or not os.path.exists(path):
        return {"ok": False, "action": "Restaurar ?ltimo respaldo", "output": f"No se encontr? el archivo de respaldo: {path}"}
    return import_firewall_policy(path)
