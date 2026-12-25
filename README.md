# SentinelShield

**Cybersecurity defensiva para auditorías** (Windows).  
Herramienta de escritorio sencilla y eficaz para revisar la exposición y configuración básica de seguridad de un equipo, aplicar endurecimiento básico del cortafuegos y generar informes.

> ⚠️ **Uso ético / legal:** SentinelShield es para **auditoría defensiva** en sistemas propios o con autorización explícita. No realiza explotación ni ataques.

## Características

- **Escáner de vulnerabilidades y exposición (defensivo)**
  - Escaneo de puertos comunes abiertos (RDP, SMB, VNC, Redis, MongoDB, etc.)
  - Clasificación de riesgo por hallazgo/puerto
  - Puntuación de seguridad (0–100) y recomendaciones
- **Auditoría de configuración en Windows**
  - Firewall de Windows (perfiles)
  - Microsoft Defender (protección en tiempo real)
  - RDP (Escritorio Remoto)
  - Cuenta Invitado
  - Política de contraseñas
  - Recursos compartidos SMB
  - SMBv1
  - Puertos sensibles en escucha
- **Cortafuegos / barrera de protección (Windows Firewall)**
  - Activar firewall en todos los perfiles
  - Política por defecto: bloquear entrante / permitir saliente
  - Endurecimiento básico con reglas de bloqueo para puertos de alto riesgo
  - Bloquear/permitir puertos manualmente (TCP/UDP)
  - Desactivar/activar RDP y desactivar SMBv1
  - Exportar/importar política del firewall (respaldo `.wfw`)
- **Evaluador de contraseñas** (local, no se envía ni guarda)
- **Informes** exportables en JSON y TXT

## Requisitos

- Windows 10/11
- Python 3.10+ (recomendado 3.11)
- Tkinter (incluido normalmente con Python en Windows)

No requiere dependencias externas.

## Descargar

Clona el repositorio o descarga el ZIP desde GitHub:

```bash
git clone https://github.com/<TU_USUARIO>/SentinelShield.git
cd SentinelShield
```

También puedes usar el botón **Code > Download ZIP** en GitHub.

## Ejecutar

```powershell
python app.py
```

## Ejecutar como Administrador (recomendado)

El escaneo funciona como usuario normal, pero para aplicar cambios de firewall/endurecimiento abre PowerShell como **Administrador**:

```powershell
python app.py
```

## Estructura del proyecto

- `app.py` — Interfaz gráfica (Tkinter)
- `scanner.py` — Escaneo de puertos y comprobaciones de seguridad
- `firewall.py` — Acciones de firewall/endurecimiento en Windows
- `assets/` — Recursos (QR de donación)
- `reports/` — Informes generados (ignorado por git)

## Capturas / uso

1. Abre la app y pulsa **"Ejecutar escaneo completo"**.
2. Revisa los hallazgos y puertos abiertos.
3. En la pestaña **"Cortafuegos / Endurecimiento"** aplica medidas (como Administrador).
4. Guarda el informe en JSON/TXT.

## Notas de seguridad

- Bloquear puertos puede afectar servicios legítimos. Revisa antes en producción.
- El escaneo por defecto apunta a `127.0.0.1`; puedes indicar otra IP/host de tu red interna **con autorización**.
- Esta herramienta no sustituye un programa completo de seguridad (parcheo, MFA, backups, EDR, monitoreo, etc.).

## Donaciones (Bitcoin / Electrum)

Si quieres apoyar el proyecto:

**Dirección:** `bc1q5amteyf72lzvwtsreq4swje52musen6x83qmly`

![Donación Bitcoin Electrum](assets/donation-electrum-qr.png)

## Licencia

MIT. Ver [LICENSE](LICENSE).
