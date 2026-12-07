# Anti-ransomware por comportamiento (archivos trampa) — Diseño

Fecha: 2026-12-07 · Proyecto: ClamGuard (`src\*.cs`, C# 5, .NET Framework 4.8, compilado con `csc.exe` sin SDK ni NuGet)

## 1. Intención y por qué

El usuario quiere una protección "al estilo Malwarebytes": que ClamGuard no dependa solo de las firmas de ClamAV y detecte a un programa que **se comporta** como un ransomware (cifra o renombra los archivos del usuario en masa), aunque no exista firma para él, y que **lo corte automáticamente**.

Decisiones tomadas por el usuario en la conversación:
- **Reacción (opción A):** cuando un programa toque un **archivo trampa**, ClamGuard lo corta automáticamente, lo pone en cuarentena y avisa. En los demás indicios (ráfagas de renombrados, etc.) **solo avisa**, no corta.
- **Identificación del culpable:** combinar dos métodos:
  1. preguntar a Windows qué proceso tiene abierto el archivo trampa (Restart Manager);
  2. si eso no da resultado, buscar el proceso que más está escribiendo en disco en ese momento.

  Solo se corta si la deducción es clara; si no, se avisa sin cortar.

Contexto relevante del equipo del usuario: el Escritorio y los Documentos están dentro de **OneDrive** (`C:\Users\<u>\OneDrive\Escritorio`, `...\OneDrive\Documentos`), y el residente vigila 11 carpetas (configuradas + Escritorio/Descargas/Documentos/Temp de cada perfil, `AppPaths.EffectiveMonitorPaths`, `src\AppPaths.cs:206`).

## 2. Objetivos, no objetivos, anti-objetivos

**Objetivos**
- Detectar en segundos un ransomware en curso en las carpetas vigiladas, sin firmas.
- Cortar automáticamente el proceso culpable cuando toque un archivo trampa y la identificación sea fiable; poner su ejecutable en cuarentena y registrar la amenaza (historial, log, globo de la bandeja).
- Avisar (sin cortar) ante ráfagas sospechosas de renombrados o cambios de extensión.
- Interruptor en Ajustes para activar o desactivar la función (activada por defecto).
- Corregir de paso el fallo detectado: al cambiar opciones que afectan a `clamd.conf` (p. ej. PUA), `clamd` no se reinicia y el residente sigue con la configuración antigua.

**No objetivos (esta entrega)**
- Bloquear la primera escritura (exige un minifiltro del kernel firmado por Microsoft).
- Restaurar los archivos ya cifrados (se remite a las versiones de OneDrive y a las copias de seguridad).
- Vigilancia de procesos en general, persistencia (Run, tareas) y regla anti-exploit de Office: son entregas posteriores.
- Rastreo ETW del kernel.

**Anti-objetivos (sería un fracaso aunque "funcione")**
- Cerrar un programa legítimo (OneDrive, Explorer, Office, una copia de seguridad, un instalador firmado).
- Romper o ensuciar la sincronización de OneDrive, o llenar el Escritorio del usuario de archivos visibles.
- Avisos frecuentes que el usuario aprenda a ignorar.
- Vender la función como "bloqueo": en la interfaz y en el README se llama **detección y respuesta**.

## 3. Restricciones

- C# 5, .NET Framework 4.8, sin paquetes. P/Invoke permitido (como `src\Authenticode.cs`).
- Corre dentro del servicio `ClamGuardResident` (LocalSystem). El ransomware corre normalmente en la sesión del usuario.
- `FileSystemWatcher` no informa del proceso que hizo el cambio.
- No hay proyecto de pruebas unitarias; la verificación es compilando con `build.ps1 -Test` y con pruebas manuales o un simulador (§8).
- Los archivos de idioma están en `lang\*.json` y se incrustan; los textos nuevos de interfaz deben ir en ES y EN.

## 4. Enfoques considerados

| Enfoque para identificar el culpable | Ventaja | Inconveniente | Decisión |
|---|---|---|---|
| 1. Restart Manager (`RmStartSession`/`RmRegisterResources`/`RmGetList`, `rstrtmgr.dll`) sobre el archivo trampa | Exacto, rápido, API nativa | Solo ve procesos que **aún** tienen el archivo abierto | **Elegido, primer paso** |
| 2. Mayor escritor en disco (delta de `GetProcessIoCounters.WriteTransferCount` en ~1 s) filtrado por firma y ruta | Atrapa al ransomware aunque ya haya cerrado el archivo | Deducción: puede confundirse con una copia de seguridad o un juego actualizándose | **Elegido, segundo paso, con umbrales estrictos** |
| 3. ETW (kernel file I/O) | Exacto siempre | Complejo y frágil en C# 5 sin librerías | Descartado |

Reacción: el usuario eligió **A** (cortar automáticamente solo en el caso de los archivos trampa) frente a **B** (solo avisar siempre).

## 5. Diseño

### 5.1 Componentes nuevos

- **`src\RansomwareGuard.cs`** — clase `RansomwareGuard` con el patrón de componente del servicio (`Start()`/`Stop()`, recibe `Func<AppSettings>` y `CancellationToken`, como `RemovableDriveWatcher`, `src\RemovableDriveWatcher.cs:23`). Contiene:
  - `CanaryStore`: crea, verifica, recrea y borra los archivos trampa; guarda su manifiesto (ruta + SHA-256 + tamaño) en `DataDir` (p. ej. `canaries.json`).
  - `BurstDetector`: contadores por ventana deslizante de renombrados o cambios de extensión.
  - `CulpritFinder`: Restart Manager + muestreo de E/S + filtros (§5.4).
  - Reacción (§5.5).
- Registro en `src\ClamGuardService.cs` junto a los demás componentes (creación en `OnStart`, `:62-78`; parada en `OnStop`).

### 5.2 Archivos trampa (canarios)

- **Dónde:** en la raíz de cada carpeta vigilada **excepto las temporales** (`AppData\Local\Temp`, que se vacía sola), es decir, Escritorio, Documentos y Descargas de cada perfil más las rutas que el usuario haya añadido. Se recalculan cuando cambian las rutas vigiladas (`UpdatePaths`).
- **Cuántos y cómo se llaman:** dos por carpeta, con nombres que queden **al principio y al final** del orden alfabético, porque muchos ransomware recorren las carpetas en ese orden. El nombre **incluye el nombre del equipo** (decisión del usuario, por OneDrive), saneado a caracteres válidos: por ejemplo, `!!!ClamGuard-no-tocar-PORTATIL.docx` y `~~~ClamGuard-no-tocar-PORTATIL.xlsx`. El constructor puede variar las extensiones entre .docx/.xlsx/.pdf/.jpg; deben ser extensiones que el ransomware ataque.
- **Trampas de otros equipos:** si en una carpeta sincronizada aparecen trampas con otro nombre de equipo (patrón `ClamGuard-no-tocar-*`), este equipo las **ignora por completo**: no las vigila, no las recrea, no dan alarma y `FileMonitor` no las analiza. Así dos PCs con la misma cuenta de OneDrive no se pisan.
- **Perfiles de otros usuarios (llamada del diseñador):** con `MonitorAllProfiles` se ponen trampas en todas las raíces vigiladas, también en las de otros usuarios del equipo, porque también hay que proteger sus archivos. Los archivos heredan los permisos de la carpeta donde se crean.
- **Contenido:** datos de aspecto plausible y no vacíos (unos pocos KB), con una cabecera mínima válida del tipo si es fácil; si no, texto. Su SHA-256 se guarda en el manifiesto.
- **Atributos:** `Hidden` (para no molestar al usuario), **no** `System`, porque algunos ransomware se saltan los archivos de sistema. Llamada del diseñador: si Hidden resulta molesto en OneDrive, se puede revisar.
- **Ciclo de vida:**
  - Se crean al arrancar la función o al activarla.
  - Se verifican periódicamente: existencia y hash, cada ~5 min y al arrancar.
  - Se recrean si desaparecen **sin** alarma (p. ej., el usuario los borró).
  - Se borran todos al desactivar la función y en la desinstalación (`src\Uninstaller.cs`).
- **El residente no debe analizarlos ni tratarlos como cambios normales:** `FileMonitor` los ignora (`IsIgnoredPath`, `src\ResidentMonitor.cs:265`).

### 5.3 Detección

- **Disparo por trampa (decisión del usuario):** según lo que le pase a la trampa de **este** equipo:
  - **Contenido modificado** (hash distinto) **o renombrada** (sobre todo a otra extensión) → **alarma siempre**: se busca al culpable (§5.4); se corta si se identifica y, si no, aviso urgente.
  - **Borrada**, y en esa raíz no hay más actividad sospechosa (ningún otro renombrado o modificación en los ~10 s alrededor), o el destino del renombrado está en `$Recycle.Bin` (enviada a la Papelera) → **sin alarma**: se registra como información y se recrea.
  - **Borrada mientras hay más archivos cambiando** en la misma raíz (por ejemplo, ≥ 5 modificaciones o renombrados en los ~10 s alrededor) → se intenta identificar al culpable; si se identifica y no es de confianza, se corta; si no, **aviso**.
  - **Evento sin cambio real** (mismo hash, archivo presente; p. ej., OneDrive tocando metadatos o deshidratando) → se descarta.

  `RansomwareGuard` necesita guardar un pequeño historial de eventos recientes por raíz (los últimos ~10 s) para evaluar "más actividad"; por eso escucha también los cambios del resto de archivos de la raíz, no solo los de las trampas.
- **Disparo por ráfaga (solo aviso):** en una misma carpeta raíz, N renombrados en los que **cambia la extensión** o aparece una extensión desconocida o repetida (`foto.jpg` → `foto.jpg.locked`) en una ventana corta. Valores de partida: 20 en 10 s. Se excluyen los patrones de OneDrive y de archivos temporales (`~$*`, `*.tmp`, carpetas `.git`, etc.). Como máximo un aviso por raíz cada 10 min.
- **Vigilantes propios (llamada del diseñador):** `RansomwareGuard` tiene sus propios `FileSystemWatcher`, independientes de `FileMonitor`. Motivo: `FileMonitor` solo funciona mientras `clamd` está en marcha (`ClamGuardService.Supervise`, `src\ClamGuardService.cs:119-124`, `:154`), y las trampas no deben quedar sin vigilar mientras `clamd` arranca, se cae o se reinicia (con §5.7 se reiniciará más a menudo). Los vigilantes se ponen sobre las mismas raíces que las trampas, con un `NotifyFilter` limitado a `FileName | LastWrite | Size` y escuchando `Changed`, `Renamed` y `Deleted`. Los manejadores solo encolan; el trabajo se hace en un hilo propio. Siguen las rutas de `AppPaths.EffectiveMonitorPaths` y funcionan aunque `OnAccessEnabled` esté apagado; solo dependen de `AntiRansomwareEnabled`.

### 5.4 Identificación del culpable (orden estricto)

1. **Restart Manager** sobre la ruta de la trampa (y sobre la ruta nueva si fue un renombrado). Si devuelve uno o más PIDs que no sean procesos de confianza (ver filtro), el culpable es ese o esos.
2. Si no, **muestreo de E/S:**
   - Tomar `WriteTransferCount` de todos los procesos (`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetProcessIoCounters`), esperar ~1 s y volver a tomarlo.
   - El candidato es el mayor escritor. Solo se acepta si cumple **todo**:
     - escribe por encima de un mínimo (p. ej. ≥ 2 MB/s);
     - escribe al menos 3× más que el segundo;
     - su ejecutable **no tiene firma válida** (`Authenticode.Verify != 0`, `src\Authenticode.cs:56`);
     - su ejecutable está fuera de `C:\Windows` y `C:\Program Files*`.
3. **Filtro de confianza (nunca se cortan; se aplica a los dos métodos):**
   - procesos con imagen en `C:\Windows` o en `C:\Program Files` / `C:\Program Files (x86)`;
   - ejecutables con **firma válida de cualquier empresa** (`Authenticode.Verify == 0`; decisión del usuario: incluye Dropbox, Google Drive, programas de copias, etc.);
   - el propio ClamGuard y ClamAV;
   - `explorer.exe`;
   - OneDrive;
   - ejecutables en la lista de permitidos (`AllowList.IsAllowed`, `src\Quarantine.cs:741`).

   Si se identifica a un proceso de confianza como autor de una modificación o renombrado de la trampa, **no se corta**: se registra un aviso (`Heuristics.ClamGuard.Ransomware.Suspected`, con el nombre del programa) y se recrea la trampa. Si es Explorer u OneDrive, se registra solo como información, sin aviso.
4. **Sin culpable claro:** aviso urgente (amenaza registrada + globo) **sin cortar**.

### 5.5 Reacción

- **Si hay culpable:**
  1. Terminar el proceso (`TerminateProcess` / `Process.Kill`; `Proc.Kill`, `src\ProcessRunner.cs:235`).
  2. Poner su ejecutable en cuarentena con la firma `Heuristics.ClamGuard.Ransomware.Canary` (`QuarantineStore.QuarantineFile`, `src\Quarantine.cs:116`). El prefijo `Heuristics.` hace que la política existente lo trate como "solo cuarentena, nunca borrar" (`ThreatActions.IsHeuristic`, `src\ResidentMonitor.cs:764`).
  3. Registrar la amenaza: `AppLog.Threat`, `StateStore.RecordThreat`, `ThreatHistory.Add`. La interfaz ya muestra el globo de la bandeja a partir de `StateStore` (`src\MainForm.cs:1574-1582`).
- **Si no hay culpable claro**, se registra la amenaza con la firma `Heuristics.ClamGuard.Ransomware.Suspected`, sin cortar.
- **Ráfaga:** la firma es `Heuristics.ClamGuard.Ransomware.Burst` y solo se registra y avisa.
- **Después de cualquier alarma** se recrean las trampas tocadas.
- **Límite:** como máximo una reacción de corte por proceso. Las alarmas repetidas de la misma raíz en pocos segundos se agrupan en una.

### 5.6 Ajustes e interfaz

- **Ajuste nuevo:** `AppSettings.AntiRansomwareEnabled` (`[DataMember(Order = 26)]`), **activado por defecto**. Basta con ponerlo a `true` en `ApplyDefaults`: `AppSettings.OnDeserializing` aplica los valores por defecto antes de deserializar, así que las configuraciones existentes, que no tienen el campo, también quedan activadas.
- **Casilla en Ajustes** (`src\SettingsDialog.cs`), en la página de protección: "Protección anti-ransomware (archivos trampa): corta el programa que intente cifrarlos". Textos en ES y EN.
- **README:** una sección que lo describa como detección y respuesta, con sus límites.

### 5.7 Corrección del fallo de PUA (incluida en esta entrega)

`ClamGuardService.ReloadSettingsIfChanged` (`src\ClamGuardService.cs:174`) reescribe `clamd.conf` pero solo reinicia `clamd` si cambia el puerto. Cambio: comparar el contenido de `clamd.conf` antes y después de `ClamAv.WriteConfigs` y reiniciar `clamd` (`_clamd.Restart()`) si cambió.

## 6. Lo que queda al constructor

- Los valores exactos de los umbrales (ráfaga, MB/s, ventana de muestreo), dentro de los rangos indicados.
- El formato del manifiesto y el contenido exacto de los archivos trampa.
- La estructura interna de clases dentro de `RansomwareGuard.cs`.
- Cómo se marcan los textos nuevos en `lang\*.json`.

## 7. Riesgos conocidos

- **Ransomware que abre, escribe y cierra muy rápido mientras escribe poco:** puede escapar a los dos métodos; en ese caso hay aviso pero no corte.
- **Ransomware firmado (raro) o alojado en Program Files:** no se corta por el filtro; hay aviso.
- **OneDrive con "Archivos a petición":** puede deshidratar las trampas. La confirmación por hash o existencia y el filtro de OneDrive evitan la falsa alarma, pero hay que probarlo.
- **La protección no impide los primeros archivos cifrados:** las trampas al principio del orden alfabético reducen ese número.

## 8. Verificación

- `.\build.ps1 -Test` compila sin errores ni avisos nuevos.
- **Simulador** (herramienta de prueba sin firma, en `tools\`, fuera del ejecutable principal): un .exe que, ejecutado desde Descargas, sobrescribe y renombra archivos de una carpeta vigilada empezando por la trampa. Resultado esperado: proceso cortado en segundos, exe en cuarentena, amenaza en el historial y globo en la bandeja.
- **Pruebas negativas:**
  - borrar una trampa desde el Explorador (a la Papelera y con Mayús+Supr) sin más actividad en la carpeta → sin alarma y trampa recreada;
  - una trampa con el nombre de otro equipo (copiada a mano) → ignorada: sin alarma y sin recrear;
  - un programa firmado (no de Microsoft) que modifica una trampa → aviso, sin corte;
  - renombrar 50 fotos con una herramienta firmada → solo aviso de ráfaga (o ninguno si la extensión no cambia);
  - OneDrive sincronizando → sin alarmas.
- **PUA:** cambiar "Detectar PUA" en Ajustes → el log del residente muestra el reinicio de `clamd` y `clamd.conf` refleja el cambio.
