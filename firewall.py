"""
SentinelShield - Firewall hardening module (Windows)
"""
from __future__ import annotations

import subprocess
import datetime
import re
import os
from typing import Dict, Any, List, Tuple, Optional

APP_NAME = "SentinelShield"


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
    # net session returns 0 when elevated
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
    return {"ok": code == 0, "profiles": profiles, "raw": out}


def enable_firewall() -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "set", "allprofiles", "state", "on"], timeout=30)
    return {"ok": code == 0, "action": "Activar firewall en todos los perfiles", "output": out}


def set_default_policy(inbound: str = "blockinbound", outbound: str = "allowoutbound") -> Dict[str, Any]:
    # inbound: blockinbound or allowinbound
    # outbound: allowoutbound or blockoutbound
    code, out = _run(["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", f"{inbound},{outbound}"], timeout=30)
    return {"ok": code == 0, "action": f"Política por defecto: {inbound},{outbound}", "output": out}


def block_port(port: int, proto: str = "TCP", name: Optional[str] = None) -> Dict[str, Any]:
    proto = proto.upper()
    if proto not in ("TCP", "UDP"):
        return {"ok": False, "action": "Bloquear puerto", "output": "Protocolo inválido (usa TCP o UDP)."}
    rule_name = name or f"{APP_NAME}_Block_{proto}_{port}"
    # remove existing then add
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=15)
    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}", "dir=in", "action=block",
        f"protocol={proto}", f"localport={port}", "profile=any", "enable=yes",
    ]
    code, out = _run(cmd, timeout=30)
    return {"ok": code == 0, "action": f"Bloquear puerto {proto}/{port}", "output": out, "rule": rule_name}


def allow_port(port: int, proto: str = "TCP", name: Optional[str] = None) -> Dict[str, Any]:
    proto = proto.upper()
    rule_name = name or f"{APP_NAME}_Allow_{proto}_{port}"
    _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=15)
    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}", "dir=in", "action=allow",
        f"protocol={proto}", f"localport={port}", "profile=any", "enable=yes",
    ]
    code, out = _run(cmd, timeout=30)
    return {"ok": code == 0, "action": f"Permitir puerto {proto}/{port}", "output": out, "rule": rule_name}


def remove_rule(name: str) -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], timeout=20)
    return {"ok": code == 0, "action": f"Eliminar regla {name}", "output": out}


def list_sentinel_rules() -> Dict[str, Any]:
    ps = (
        f"Get-NetFirewallRule -DisplayName '{APP_NAME}*' -ErrorAction SilentlyContinue | "
        "Select-Object DisplayName,Enabled,Direction,Action,Profile | ConvertTo-Json -Compress"
    )
    code, out = _ps(ps, timeout=30)
    if code != 0 or not out.strip():
        # fallback to netsh
        code2, out2 = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], timeout=30)
        rules = []
        if code2 == 0:
            block = {}
            for line in out2.splitlines():
                line = line.rstrip()
                if not line.strip():
                    if block.get("Rule Name", "").startswith(APP_NAME) or block.get("Nombre de regla", "").startswith(APP_NAME):
                        rules.append(block)
                    block = {}
                    continue
                if ":" in line:
                    k, v = line.split(":", 1)
                    block[k.strip()] = v.strip()
            if block.get("Rule Name", "").startswith(APP_NAME) or block.get("Nombre de regla", "").startswith(APP_NAME):
                rules.append(block)
        return {"ok": code2 == 0, "rules": rules, "raw": out2[:3000]}
    try:
        import json
        m = re.search(r"(\{.*\}|\[.*\])", out, re.DOTALL)
        data = json.loads(m.group(0)) if m else []
        if isinstance(data, dict):
            data = [data]
        return {"ok": True, "rules": data, "raw": out[:3000]}
    except Exception:
        return {"ok": False, "rules": [], "raw": out[:3000]}


def export_firewall_policy(path: str) -> Dict[str, Any]:
    # netsh advfirewall export "file.wfw"
    d = os.path.dirname(path)
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)
    code, out = _run(["netsh", "advfirewall", "export", path], timeout=60)
    return {"ok": code == 0, "action": f"Exportar política a {path}", "output": out, "path": path}


def import_firewall_policy(path: str) -> Dict[str, Any]:
    code, out = _run(["netsh", "advfirewall", "import", path], timeout=60)
    return {"ok": code == 0, "action": f"Importar política desde {path}", "output": out, "path": path}


def harden_basic() -> Dict[str, Any]:
    """Apply a safe baseline hardening for Windows Firewall."""
    actions = []
    actions.append(get_firewall_state())
    actions.append(enable_firewall())
    actions.append(set_default_policy("blockinbound", "allowoutbound"))

    # Block common high-risk ports if exposed (inbound) - safe default
    risky_ports = [
        (23, "TCP", "Telnet"),
        (135, "TCP", "RPC"),
        (139, "TCP", "NetBIOS"),
        (445, "TCP", "SMB"),
        (3389, "TCP", "RDP"),
        (5900, "TCP", "VNC"),
        (6379, "TCP", "Redis"),
        (27017, "TCP", "MongoDB"),
    ]
    for port, proto, label in risky_ports:
        actions.append(block_port(port, proto, name=f"{APP_NAME}_Block_{label}_{proto}_{port}"))

    # Ensure WinRM HTTP blocked (5985) but leave 5986 note; block 5985 by default
    actions.append(block_port(5985, "TCP", name=f"{APP_NAME}_Block_WinRM_HTTP_TCP_5985"))

    result = {
        "ok": all(a.get("ok", True) for a in actions if "ok" in a),
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "actions": actions,
        "message": "Endurecimiento básico aplicado. Revisa las reglas si algún servicio legítimo necesita acceso.",
    }
    return result


def disable_smbv1() -> Dict[str, Any]:
    # Requires admin; may need reboot
    ps = "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Select-Object FeatureName,State,RestartNeeded | ConvertTo-Json -Compress"
    code, out = _ps(ps, timeout=120)
    return {"ok": code == 0, "action": "Desactivar SMBv1", "output": out, "note": "Puede requerir reinicio."}


def disable_rdp() -> Dict[str, Any]:
    ps = (
        "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1; "
        "Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue; "
        "'RDP_DISABLED'"
    )
    code, out = _ps(ps, timeout=60)
    return {"ok": code == 0 and "RDP_DISABLED" in out, "action": "Desactivar RDP", "output": out}


def enable_rdp() -> Dict[str, Any]:
    ps = (
        "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 0; "
        "Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue; "
        "'RDP_ENABLED'"
    )
    code, out = _ps(ps, timeout=60)
    return {"ok": code == 0 and "RDP_ENABLED" in out, "action": "Activar RDP", "output": out}


def get_status_summary() -> Dict[str, Any]:
    return {
        "admin": is_admin(),
        "firewall": get_firewall_state(),
        "rules": list_sentinel_rules(),
    }
