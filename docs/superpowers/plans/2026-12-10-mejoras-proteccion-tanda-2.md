# Mejoras de protección, tanda 2 — Plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Que ClamGuard corte automáticamente los procesos maliciosos detectados, analice cada programa al arrancar y ofrezca protección DNS opcional (Cloudflare, AdGuard o un servidor propio).

**Architecture:**
- **Corte de procesos:** `src\ProcessTerminator.cs` decide qué se corta (política pura y comprobable) y corta mediante `CulpritFinder`. `ThreatActions.Apply`, que usan todas las vías del servicio, lo llama antes de la cuarentena. La interfaz lo llama en el análisis manual.
- **Arranque de programas:** `src\ProcessStartWatcher.cs`, en el servicio. Suscripción WMI, filtro, caché y análisis prioritario con `clamd`.
- **DNS:** `src\DnsProtection.cs` contiene los proveedores, el modelo de copia, el planificador (lógica pura) y la configuración real de adaptadores tras una interfaz. El servicio lo aplica y lo vigila; Ajustes lo configura.

**Tech Stack:** C# 5 / .NET Framework 4.8 (WinForms + servicio de Windows), `System.Management`, `csc.exe` vía `build.ps1`, pruebas en `tools\test.ps1`.

**Spec:** `docs/superpowers/specs/2026-12-10-mejoras-proteccion-tanda-2-design.md`

## Global Constraints

- C# 5 / .NET 4.8: sin `=>`, sin `$""` y sin `?.`. Sin dependencias nuevas; `System.Management` ya está referenciado.
- Todo texto visible tiene su entrada en `lang\en.json`. Las cadenas compuestas se traducen enteras.
- Estilo del rediseño: `Theme`, `Px()`, `SectionCard`/`StyledListView`/`RoundedButton`. Los mensajes pasan por `Ask`.
- Las pruebas nunca terminan procesos reales, ni se suscriben a WMI real, ni cambian adaptadores o DNS reales. Todo pasa por fuentes y acciones sustituibles. Los archivos de prueba van en `%TEMP%\ClamGuardTest-*` y se borran en `finally`.
- **Nunca se corta:**
  - lo firmado por Microsoft bajo `%WINDIR%`, `%ProgramFiles%\Windows Defender` o `%ProgramData%\Microsoft\Windows Defender\Platform`;
  - ClamGuard, `clamd`, `freshclam` y `clamscan`;
  - `csrss`, `wininit`, `winlogon`, `smss`, `lsass`, `services`, `System`, `Registry` y los PID ≤ 4;
  - lo permitido o excluido por el usuario.
- Las detecciones heurísticas y PUA (`ThreatActions.IsHeuristic`) solo se cortan si el ejecutable no tiene una firma Authenticode válida.
- Orden: cortar, luego la acción de amenaza. Si la cuarentena falla por uso, se reintenta una vez tras 2 s y después va a `pending-quarantine.json`.
- Proveedores DNS (valores exactos):
  - Cloudflare: 1.1.1.2, 1.0.0.2; 2606:4700:4700::1112, 2606:4700:4700::1002; `https://security.cloudflare-dns.com/dns-query`.
  - AdGuard: 94.140.14.14, 94.140.15.15; 2a10:50c0::ad1:ff, 2a10:50c0::ad2:ff; `https://dns.adguard-dns.com/dns-query`.
  - Personalizado: 1 o 2 IPv4 y IPv6 opcional, sin DoH.
- La protección DNS viene desactivada por defecto y el análisis al arrancar activado. Archivos: `dns-backup.json` y `pending-quarantine.json` en `AppPaths.DataDir`, con escritura atómica (`JsonStore.Save`).
- Nunca se cambia el DNS de adaptadores de VPN o virtuales. Un adaptador «modificado por otro programa» no se pisa, y al desactivar se deja como está y se descarta su copia.

## Review Focus

1. **Programa firmado con detección heurística:** un navegador o editor firmado con un falso positivo heurístico **no** se cierra. Prueba en la Task 1.
2. **Arranques en ráfaga:** un arranque de Windows con cientos de procesos de Microsoft no se analiza (se salta por firma, con caché), ni se analiza dos veces el mismo ejecutable sin cambios. Prueba en la Task 4.
3. **Red que bloquea 1.1.1.2:** si el DNS elegido no responde en la red (portal cautivo, red de empresa), se restaura todo y ningún adaptador queda cambiado. Prueba en la Task 5.
4. **Desinstalar con el DNS activo:** se restaura el DNS de cada adaptador protegido antes de quitar el servicio, y no queda `dns-backup.json`. Prueba en la Task 6.
5. **PID reutilizado:** si el proceso detectado ya terminó y su PID lo tiene otro programa, no se corta (se comprueba imagen y hora de inicio). Prueba en la Task 1.

---

### Task 1: Política y corte de procesos

**Files:**
- Create `src\ProcessTerminator.cs`.
- Modify `src\CulpritFinder.cs`: añadir una sobrecarga de terminación que reciba el criterio de confianza en lugar de usar `IsTrustedImage`.
- Test: `tools\test.ps1`, sección «Procesos: corte por deteccion».

**Interfaces (Produces):**
- `public enum KillDecision { Kill, Protected, SignedHeuristic, Allowed }`.
- `public static class ProcessKillPolicy`:
  - `KillDecision Decide(string image, string signature, Func<string,bool> isMicrosoftProtected, Func<string,bool> hasValidSignature, Func<string,bool> isAllowed)`;
  - `bool IsCriticalName(string image)`: los nombres de la lista de «nunca se corta», más ClamGuard y ClamAV.
  - `isMicrosoftProtected` real = `StartupMonitor.IsTrustedMicrosoft || StartupMonitor.IsDefenderMicrosoft`.
- `public interface IProcessSource`:
  - `IList<ProcessIdentity> ProcessesWithImage(string path)`;
  - `IList<ProcessIdentity> ProcessesWithModule(string dllPath)`.
  - Real: `CulpritFinder.Identify` sobre `Process.GetProcesses()` para la imagen, y `CulpritFinder.ProcessesUsingDetailed` (Administración de reinicio) para la DLL.
- `public sealed class KillReport { public int Stopped; public int Protected; public int Failed; public string Note; }`. `Note` es el texto en español para el historial: «Proceso detenido (PID n)», «No se ha detenido: protegido» o «No se pudo detener: …».
- `public static class ProcessTerminator`:
  - `KillReport StopForDetection(string path, string signature)`, con los valores reales;
  - `KillReport StopForDetection(string path, string signature, IProcessSource source, Func<ProcessIdentity,KillOutcome> kill, Func<string,bool> isMicrosoftProtected, Func<string,bool> hasValidSignature, Func<string,bool> isAllowed)`;
  - el `kill` real llama a la sobrecarga nueva de `CulpritFinder` (imagen y hora de inicio verificadas, sin `IsTrustedImage`).

- [ ] **Step 1: Write failing tests**
  - `Decide`:
    - imagen sin firma y firma `Win.Trojan.X` → `Kill`;
    - imagen firmada en `C:\Program Files\App\app.exe` con `Win.Trojan.X` → `Kill`;
    - la misma con `Heuristics.Encrypted.Zip` → `SignedHeuristic`;
    - sin firma con `PUA.Win.Tool` → `Kill`;
    - `C:\Windows\System32\svchost.exe` con `isMicrosoftProtected` = true → `Protected`;
    - `lsass.exe` → `Protected`;
    - imagen permitida → `Allowed`.
  - `StopForDetection` con una fuente falsa con dos procesos de la imagen:
    - `kill` se llama dos veces, `Stopped` = 2 y `Note` contiene «Proceso detenido».
  - DLL detectada (`x.dll`) cargada en `explorer.exe` (protegido) y en `evil.exe`:
    - solo se corta `evil.exe`, `Protected` = 1 y `Note` contiene «protegido».
  - PID reutilizado (`kill` devuelve `NotVerified`) → `Stopped` = 0, `Failed` = 0. Ese proceso no se cuenta como detenido.
  - Sin procesos → `Stopped` = 0 y `Note` vacía.
- [ ] **Step 2: Run** `powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 -Test` y después `tools\test.ps1`. Expected: FAIL (tipo `ClamGuard.ProcessKillPolicy` no encontrado).
- [ ] **Step 3: Implement** `ProcessKillPolicy`, `ProcessTerminator` y la sobrecarga de `CulpritFinder`.
- [ ] **Step 4: Run** the suite. Expected: «0 fallidas».
- [ ] **Step 5: Commit** «Proteccion: corte de procesos en las detecciones (politica)».

### Task 2: Cortar en las vías del servicio y cuarentena pendiente

**Files:**
- Modify `src\ResidentMonitor.cs` (`ThreatActions.Apply`), `src\Quarantine.cs` y `src\ClamGuardService.cs` (reintento al arrancar y cada 10 min).
- Modify `src\MainForm.cs`: el globo de amenaza añade «y se ha detenido el proceso» cuando el historial lo indica.
- Modify `lang\en.json`.
- Test.

**Interfaces:**
- Consumes `ProcessTerminator.StopForDetection` (Task 1).
- Produces:
  - `public static class PendingQuarantine`, con `Add(string path, string signature)`, `IList<PendingItem> Load()` y `int RetryAll(Func<string,string,bool> quarantine)`. Devuelve cuántos quedan. El archivo es `Path.Combine(AppPaths.DataDir, "pending-quarantine.json")`.
  - `ThreatActions.Apply` gana un gancho de prueba `public static Func<string,string,KillReport> StopProcesses` (por defecto `ProcessTerminator.StopForDetection`).

- [ ] **Step 1: Write failing tests**, con `StopProcesses` y la cuarentena sustituidos:
  - `Apply` llama a `StopProcesses` antes de poner en cuarentena (orden registrado);
  - la nota del historial contiene la `Note` del informe;
  - cuarentena que falla por uso dos veces → `PendingQuarantine.Load()` contiene la ruta y el historial dice «se pondrá en cuarentena al reiniciar»;
  - con la política «borrar», se programa además el borrado al reiniciar (`DeleteFilePermanently` con `scheduled`);
  - `RetryAll` con una cuarentena que ahora funciona → 0 pendientes y archivo vacío;
  - con pendientes, el texto de la bandeja (`MainForm`) recomienda «Reinicia el equipo para terminar de poner en cuarentena una amenaza»;
  - `Apply` de un archivo de Defender sigue sin cortar nada (`StopProcesses` no se llama);
  - inglés de los textos nuevos.
- [ ] **Step 2: Run** the suite. Expected: FAIL.
- [ ] **Step 3: Implement.** El servicio llama a `PendingQuarantine.RetryAll` en `OnStart` (antes de arrancar el residente) y cada 10 min en `Supervise`.
- [ ] **Step 4: Run.** Expected: «0 fallidas».
- [ ] **Step 5: Commit** «Proteccion: cortar el proceso antes de la cuarentena».

### Task 3: Análisis manual desde la interfaz

**Files:**
- Modify `src\MainForm.cs` (donde se abre `ThreatDialog`, ~2231 y ~2523) y `src\ThreatDialog.cs` (`QuarantineAll_Click`, `DeleteAll_Click`).
- Test.

**Interfaces:**
- Consumes `ProcessTerminator.StopForDetection` y `ThreatActions.IsHeuristic`.
- Produces `public Func<string,string,KillReport> StopProcesses` en `ThreatDialog`, y lo mismo en `MainForm` para el corte al detectar. Los dos son sustituibles en las pruebas.

- [ ] **Step 1: Write failing tests**, con `StopProcesses` sustituido:
  - el resultado de un análisis con `Win.Trojan.X` y `Heuristics.Y` corta el primero al mostrarse (antes de pulsar nada) y no el segundo;
  - «Cuarentena» en el diálogo corta el heurístico y después lo pone en cuarentena;
  - «Cerrar» no corta el heurístico.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Las detecciones firmes se cortan en cuanto se conocen. Las heurísticas firmadas se cortan solo con Cuarentena o Borrar. Una heurística sin firma se corta al detectarse, por la regla global de la Task 1.
- [ ] **Step 4: Run.** Expected: «0 fallidas».
- [ ] **Step 5: Commit** «Proteccion: cortar procesos en el analisis manual».

### Task 4: Analizar programas al arrancar

**Files:**
- Create `src\ProcessStartWatcher.cs`.
- Modify `src\ClamGuardService.cs` (arrancarlo y pararlo con el residente), `src\AppSettings.cs` (`[DataMember] public bool ScanOnProcessStart = true`, con el siguiente `Order` libre y migración: `true` si falta), `src\SettingsPage.cs` (interruptor «Analizar los programas al arrancarlos», que se desactiva si la protección residente está apagada) y `lang\en.json`.
- Test.

**Interfaces:**
- Consumes:
  - `StartupEntries.Resolve(command, fileExists)` → `LaunchTarget` (`JudgedPath`, `IsLauncher`, `InlineOnly`);
  - `StartupMonitor.IsTrustedMicrosoft`;
  - `ClamAv.ScanStream(path, port, timeoutMs)`;
  - `ThreatActions.Apply` (Task 2).
- Produces:
  - `public interface IProcessStartSource { event Action<int,string> Started; void Start(); void Stop(); }`. Lleva el PID y la línea de comandos. La implementación real usa `ManagementEventWatcher` sobre `SELECT * FROM Win32_ProcessStartTrace`, y la línea de comandos sale de `Win32_Process.CommandLine` por PID.
  - `public sealed class ProcessStartWatcher`:
    - constructor `(IProcessStartSource source, Func<int,string> imageOf, Func<string,ClamdScanResult> scan, Func<string,bool> isTrustedMicrosoft, Func<string,bool> isAllowed, Action<string,string> onThreat, Func<DateTime> clock)`;
    - `public void Handle(int pid, string commandLine)`, que es síncrono y se puede probar;
    - `public void InvalidateCache()`, que llama el servicio tras actualizar las firmas;
    - `public int CacheCount`.
  - Clave de caché: ruta + tamaño + fecha de modificación. Máximo 5000 entradas; al llenarse se vacía entera.
  - Reintentos de la suscripción: 30 s, 2 min, 10 min y después cada 10 min, con un registro por intento.

- [ ] **Step 1: Write failing tests**, con todo falso:
  - proceso de Microsoft → `scan` no se llama;
  - `C:\Users\a\Downloads\x.exe` limpio → se analiza una vez; un segundo arranque igual no vuelve a analizar (`CacheCount` = 1);
  - el mismo archivo con otra fecha → se vuelve a analizar;
  - infectado → `onThreat(path, signature)` se llama;
  - `powershell.exe -File C:\t\a.ps1` → se analiza `C:\t\a.ps1`, no `powershell.exe`;
  - `powershell -enc AAA` → no se analiza ni se llama `onThreat`;
  - 300 arranques de `C:\Windows\System32\svchost.exe` → 0 análisis (Review Focus 2);
  - `InvalidateCache` → el siguiente arranque vuelve a analizar;
  - `Started` que lanza una excepción no se propaga;
  - Ajustes guarda y lee `ScanOnProcessStart`;
  - inglés.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** El `onThreat` real es `ThreatActions.Apply` más un evento de historial «Programa malicioso detenido: X». El análisis usa su propia llamada a `ClamAv.ScanStream` en un hilo aparte, para no esperar a la cola del residente.
- [ ] **Step 4: Run.** Expected: «0 fallidas».
- [ ] **Step 5: Commit** «Proteccion: analizar los programas al arrancar».

### Task 5: DNS: proveedores, copia y planificador

**Files:**
- Create `src\DnsProtection.cs`, con la lógica pura y la interfaz de adaptadores.
- Test.

**Interfaces (Produces):**
- `public enum DnsProvider { Cloudflare, AdGuard, Custom }`.
- `public sealed class DnsProviderInfo { public string[] V4, V6; public string DohTemplate; }` y `public static DnsProviderInfo DnsProviders.Get(DnsProvider p, string customV4, string customV6)`, con los valores de Global Constraints. `Custom` valida con `IPAddress.TryParse` y devuelve `null` si no es válido.
- `public sealed class AdapterDns { public string Id, Name, Description; public bool IsVirtualOrVpn, HasIPv6, Dhcp4, Dhcp6; public string[] Servers4, Servers6; public string DohMode; }`.
- `public interface INetworkConfig`:
  - `IList<AdapterDns> Adapters()`;
  - `void SetDns(string id, string[] v4, string[] v6)`;
  - `void SetDhcp(string id)`;
  - `void SetDoh(string id, string template, string mode)`;
  - `bool Resolves(string host)`;
  - `void FlushCache()`;
  - `bool SupportsDoh { get; }`.
- `public sealed class DnsBackup`: por adaptador, la configuración previa y `Modified` (bool). `DnsBackupStore.Load()/Save()`, en `Path.Combine(AppPaths.DataDir, "dns-backup.json")`.
- `public static class DnsPlanner`:
  - `bool IsVirtualOrVpn(AdapterDns a)`. Reconoce por descripción o nombre Hyper-V, vEthernet, WSL, VirtualBox, VMware, TAP, TUN, WireGuard, WAN Miniport, OpenVPN, Tailscale, ZeroTier, Cisco AnyConnect y Fortinet.
  - `DnsResult Enable(INetworkConfig net, DnsProvider p, string customV4, string customV6, DnsBackup backup)`. Guarda solo los adaptadores aún no guardados y aplica. Después comprueba la salud con `Resolves("www.microsoft.com")`. Si falla, lo restaura todo y devuelve `HealthFailed`.
  - `void Disable(INetworkConfig net, DnsBackup backup)`. Restaura los adaptadores no `Modified` (DHCP a DHCP, estático a estático, y el modo DoH anterior), descarta los `Modified`, vacía la caché y deja la copia vacía.
  - `void Reconcile(INetworkConfig net, DnsProvider p, ..., DnsBackup backup)`. Lo llama el servicio cada 5 min. Protege los adaptadores nuevos y marca `Modified` a los que tengan servidores distintos de los del proveedor.

- [ ] **Step 1: Write failing tests**, con un `INetworkConfig` falso de tres adaptadores (wifi DHCP, ethernet estática 192.168.1.1, «Hyper-V Virtual Ethernet»):
  - `Enable(Cloudflare)` → wifi y ethernet con 1.1.1.2 y 1.0.0.2; Hyper-V sin tocar; la copia tiene wifi=DHCP y ethernet=192.168.1.1;
  - `Disable` → wifi=DHCP y ethernet=192.168.1.1 otra vez; caché vaciada; copia vacía;
  - con `Resolves`=false → `HealthFailed`, y los dos adaptadores restaurados (Review Focus 3);
  - cambio de Cloudflare a AdGuard con la opción activa → 94.140.14.14 y 94.140.15.15, y la copia sigue siendo la original;
  - `SupportsDoh`=true → `SetDoh` con la plantilla del proveedor y modo «cifrado preferido», solo en los adaptadores protegidos; con `Custom` no se llama;
  - `Reconcile` con la ethernet cambiada a 10.8.0.1 (VPN) → `Modified`; `Disable` la deja en 10.8.0.1;
  - `Reconcile` con un adaptador nuevo → se guarda y se protege;
  - `Custom` con «999.1.1.1» → `null` y `Enable` no cambia nada;
  - `IsVirtualOrVpn` reconoce «WireGuard Tunnel» y «TAP-Windows Adapter V9», y no «Intel(R) Wi-Fi 6 AX201».
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** la lógica pura.
- [ ] **Step 4: Run.** Expected: «0 fallidas».
- [ ] **Step 5: Commit** «Proteccion: DNS, proveedores y copia de seguridad».

### Task 6: DNS en el servicio y en la desinstalación

**Files:**
- Modify `src\DnsProtection.cs`: `RealNetworkConfig : INetworkConfig`, con WMI `Win32_NetworkAdapterConfiguration` (`SetDNSServerSearchOrder`, `EnableDHCP` solo para DNS) o `netsh interface ipv4/ipv6 set dnsservers` mediante `Proc`. En Windows 11 (build ≥ 22000), `netsh dns add encryption server=<ip> dohtemplate=<t> autoupgrade=yes udpfallback=no` y el modo por adaptador. El constructor elige y lo justifica en el informe.
- Modify `src\AppSettings.cs`: `DnsProtectionEnabled = false`, `DnsProvider = "cloudflare"`, `DnsCustomV4 = ""` y `DnsCustomV6 = ""`.
- Modify `src\ClamGuardService.cs`: al arrancar y cada 5 min, más `NetworkChange.NetworkAddressChanged`, llama a `Reconcile` si está activa. Cuando cambian los ajustes, llama a `Enable` o `Disable`.
- Modify `src\Uninstaller.cs`: `DnsPlanner.Disable` antes de quitar el servicio.
- Test.

**Interfaces:**
- Consumes la Task 5.
- Produces:
  - `public static DnsStatus DnsProtection.CurrentStatus()`, que lee la copia y el estado de los adaptadores para la interfaz. Por adaptador da «Protegido», «Protegido (cifrado)», «Modificado por otro programa» o «No disponible».
  - `public static Action<INetworkConfig> UninstallHook`, sustituible en las pruebas.

- [ ] **Step 1: Write failing tests**, con `INetworkConfig` falso inyectado en el servicio y el desinstalador:
  - desinstalar con la opción activa → adaptadores restaurados y `dns-backup.json` borrado (Review Focus 4);
  - un `HealthFailed` al cambiar los ajustes → `DnsProtectionEnabled` vuelve a `false` y queda un evento con «El DNS elegido no responde en esta red; se ha restaurado el anterior»;
  - `CurrentStatus` devuelve un estado por adaptador.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** `RealNetworkConfig` nunca se ejecuta en las pruebas. Compruébalo en modo solo lectura (`Adapters()`) en esta máquina y anótalo en el informe.
- [ ] **Step 4: Run.** Expected: «0 fallidas».
- [ ] **Step 5: Commit** «Proteccion: DNS aplicado por el servicio y restaurado al desinstalar».

### Task 7: Ajustes: tarjeta «Protección DNS»

**Files:**
- Modify `src\SettingsPage.cs`, `lang\en.json`, `tools\UiShots.cs` y `tools\ui-shots.ps1`.
- Test.

**Interfaces:**
- Consumes `AppSettings.Dns*` y `DnsProtection.CurrentStatus()` (Task 6), así como `ScanOnProcessStart` (Task 4).

- Tarjeta «Protección DNS», con:
  - interruptor «Activar la protección DNS»;
  - lista con «Cloudflare: bloquea malware», «AdGuard DNS: bloquea publicidad, rastreadores y malware» y «Personalizado (por ejemplo, tu Pi-hole)»;
  - dos campos de IP visibles solo con Personalizado, validados con `IPAddress.TryParse` y un error en línea si no son válidos;
  - línea de estado por adaptador;
  - notas:
    - «En Windows 10 el DNS no va cifrado.»;
    - «Bloquear publicidad puede romper alguna web; si pasa, vuelve a Cloudflare o desactívalo.» (solo con AdGuard);
    - «No tiene efecto si el navegador usa su propio DNS seguro o con una VPN que fuerce el suyo.»
- [ ] **Step 1: Write failing tests**:
  - guardar con AdGuard → `DnsProvider`=«adguard»;
  - Personalizado con «abc» → no se guarda y aparece el error;
  - la nota de AdGuard solo se ve con AdGuard;
  - inglés.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the suite y `tools\ui-shots.ps1`. Revisa las capturas de Ajustes (es y en, 100 y 150) y corrige los defectos de esta tarjeta.
- [ ] **Step 5: Commit** «Proteccion: ajustes de la proteccion DNS».

### Task 8: Documentación y verificación final

- `README.md` y `README.en.md`:
  - corte de procesos: qué se corta y qué nunca;
  - análisis al arrancar: su límite (el programa llega a ejecutarse 1–2 s);
  - protección DNS: proveedores, Windows 10 frente a 11, VPN y navegador, cómo se restaura;
  - actualizar «Limitaciones», que ya no dirá «no termina procesos en marcha»;
  - «Novedad de la versión 1.5.0».
- `AppPaths.ProductVersion` = «1.5.0» y la prueba de versión.
- `build.ps1 -Test`, `tools\test.ps1` (0 fallidas), `build.ps1` y commit «Documentacion: mejoras de proteccion, tanda 2 y version 1.5.0».
