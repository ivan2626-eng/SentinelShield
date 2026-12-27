# SentinelShield v2.0

**Cybersecurity defensiva para auditorías** (Windows 10/11).  
Herramienta de escritorio sin dependencias externas para auditar la exposición y configuración de seguridad de un equipo, comparar escaneos, generar informes y aplicar endurecimiento del cortafuegos con respaldo automático.

> ⚠️ **Uso ético / legal:** SentinelShield es para **auditoría defensiva** en sistemas propios o con autorización explícita. No realiza explotación ni ataques.

## Características (paquete completo)

### 1. Escáner de exposición y configuración
- **Perfiles de puertos** configurables: `rapido` (21 puertos), `estandar` (26 puertos comunes) y `completo` (1–1024 + comunes).
- **Rango/puertos personalizados**: `22,80,443` o `1-1024` (hasta 5000 puertos por rango).
- Clasificación de riesgo por puerto y por hallazgo, puntuación 0–100 y recomendaciones priorizadas.
- **Auditoría de Windows (14 comprobaciones)**:
  - Firewall de Windows (perfiles Dominio/Privado/Público)
  - Microsoft Defender (protección en tiempo real)
  - RDP (Escritorio Remoto)
  - Cuenta Invitado
  - Política de contraseñas (longitud mínima)
  - Recursos compartidos SMB
  - SMBv1
  - UAC (Control de cuentas de usuario)
  - BitLocker (cifrado de discos)
  - Perfiles de red (Público/Privado/Dominio)
  - Administradores locales
  - Windows Update (última instalación)
  - Secure Boot (UEFI)
  - Puertos en escucha y conexiones establecidas **con nombre de proceso y PID**

### 2. Cortafuegos y endurecimiento
- **Plantillas**: `Endurecimiento básico` y `Plantilla empresa` (bloqueo de puertos de riesgo + logging).
- **Respaldo automático antes de aplicar plantillas** (`.wfw`) y **restauración del último respaldo** (rollback).
- Exportación/importación manual de la política de firewall.
- **Logging del firewall** (conexiones bloqueadas) en los tres perfiles.
- **Reglas manuales por puerto** (TCP/UDP, bloquear/permitir), **por IP o rango remoto** y **por aplicación (.exe)**.
- Listado y eliminación de reglas creadas por SentinelShield.
- Activar firewall, política por defecto (bloquear entrante / permitir saliente), desactivar/activar RDP, desactivar SMBv1 y cuenta Invitado.
- Todas las acciones destructivas piden confirmación y requieren **Administrador**.

### 3. Informes e historial
- **Auto-guardado** de cada escaneo en `reports/scan-YYYYMMDD-HHMMSS.json`.
- Exportación en **JSON**, **TXT** y **HTML** (informe visual con tablas y colores por riesgo).
- **Comparación de informes**: diferencia de puntuación, puertos nuevos/cerrados y hallazgos nuevos/resueltos/mejorados/empeorados.

### 4. Utilidades
- Evaluador local de fortaleza de contraseñas (nunca se envía ni se guarda).
- Pestaña dedicada de conexiones/procesos y panel de resumen.

## Requisitos

- Windows 10/11
- Python 3.10+ (recomendado 3.11)
- Tkinter (incluido con Python en Windows)

Sin dependencias externas (`pip install` no necesario).

## Descargar

```bash
git clone https://github.com/ivan2626-eng/SentinelShield.git
cd SentinelShield
```

O descarga el ZIP desde **Code > Download ZIP** / la sección [Releases](https://github.com/ivan2626-eng/SentinelShield/releases).

## Ejecutar

```powershell
python app.py
```

El escaneo funciona como usuario estándar. Para **aplicar cambios de firewall/endurecimiento**, ejecuta como **Administrador** (o usa el acceso directo `Ejecutar como Administrador.cmd` de la carpeta de escritorio):

```powershell
python app.py
```

## Uso recomendado

1. Abre la app y selecciona perfil (`rapido` / `estandar` / `completo`) o introduce puertos personalizados.
2. Pulsa **"Escanear"** y revisa hallazgos, puertos abiertos y la pestaña **Conexiones/Procesos**.
3. Guarda el informe (JSON/TXT/HTML) y, tras cambios, usa **"Comparar con informe..."** en la pestaña **Informes / Historial**.
4. En **Cortafuegos / Endurecimiento** aplica plantillas o reglas (como Administrador). Antes de cada plantilla se crea un respaldo automático; si algo afecta un servicio legítimo, pulsa **"Restaurar último backup"**.

## Estructura del proyecto

- `app.py` — Interfaz gráfica (Tkinter)
- `scanner.py` — Escáner de puertos, comprobaciones de seguridad, informes HTML y comparación
- `firewall.py` — Plantillas, respaldos/rollback, logging y reglas del firewall de Windows
- `assets/` — Recursos (QR de donación)
- `reports/` — Informes generados (ignorado por git)
- `backups/` — Respaldos de política de firewall (ignorado por git)

## Notas de seguridad

- Bloquear puertos puede afectar servicios legítimos. Revisa el impacto antes de aplicar plantillas en producción.
- El escaneo por defecto apunta a `127.0.0.1`; puedes indicar otra IP/host de tu red **con autorización**.
- Esta herramienta no sustituye un programa completo de seguridad (parcheo, MFA, backups, EDR, monitoreo, etc.).

## Donaciones (Bitcoin / Electrum)

Si quieres apoyar el proyecto:

**Dirección:** `bc1q5amteyf72lzvwtsreq4swje52musen6x83qmly`

![Donación Bitcoin Electrum](assets/donation-electrum-qr.png)

## Licencia

MIT. Ver [LICENSE](LICENSE).
