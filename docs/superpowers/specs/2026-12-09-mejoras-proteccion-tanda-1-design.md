# Mejoras de protección, tanda 1 — Diseño

## Intención

Una revisión del antivirus (informe de carencias del 2026-12-09) encontró huecos reales en la protección. El usuario quiere cerrarlos. Esta tanda reúne los cuatro que más protección dan con menos trabajo. La tanda 2 (cortar los procesos maliciosos que ya están en marcha y analizar cada programa al arrancarlo) va aparte.

## Objetivos

1. **Aviso de firmas viejas.**
   - Hoy el estado sigue en verde aunque la actualización lleve semanas fallando (`MainForm.ProtectionProblem`, `MainForm.cs` ~1874). Solo se avisa si faltan las firmas.
   - A partir de ahora, la antigüedad de las firmas se mide por la fecha de `daily` (cld/cvd):
     - **más de 3 días:** estado amarillo, «Las firmas tienen N días»;
     - **más de 7 días:** estado rojo, «Las firmas están desactualizadas (N días)».
   - Se ve en la tarjeta de estado del Panel, en la franja de aviso superior con un botón «Actualizar ahora» y en el icono y el texto de la bandeja.
   - Mientras se está actualizando no se avisa.
2. **Más carpetas vigiladas en tiempo real.** A las rutas por defecto del residente (hoy Escritorio, Descargas, Documentos y Temp; `AppPaths.DefaultMonitoredPaths`/`EffectiveMonitorPaths`) se añaden:
   - Inicio del usuario y común (`Start Menu\Programs\Startup` de cada perfil y de ProgramData).
   - `AppData\Roaming` y `AppData\Local` de cada perfil, con exclusiones para no saturar:
     - cachés de navegador (`Google\Chrome\User Data\*\Cache`, `Code Cache`, `GPUCache`, `Microsoft\Edge\User Data\*\Cache`, `Mozilla\Firefox\Profiles\*\cache2`);
     - `Packages`, `Microsoft\Windows\INetCache` (salvo `Content.Outlook`), `Microsoft\Windows\Explorer`, `Temp` (ya vigilada), `CrashDumps`, `D3DSCache`, `NVIDIA`/`AMD` shader caches;
     - la propia carpeta de datos de ClamGuard.
   - Solo la raíz de `C:\ProgramData`, sin subcarpetas: allí se dejan caer ejecutables sueltos. Nunca la carpeta de Defender ni la de ClamGuard.
   - `C:\Users\Public` (Escritorio y Descargas públicos).
   - La caché de adjuntos de Outlook (`INetCache\Content.Outlook`).
   - Escritorio y Documentos redirigidos (por ejemplo a OneDrive) de cada usuario. Se leen de `User Shell Folders` en su colmena cargada (`HKU\<SID>`); si no está cargada, se usa la ruta por defecto del perfil.

   El usuario sigue pudiendo añadir y quitar carpetas en Ajustes como hoy. Las nuevas rutas entran en la lista por defecto y no duplican las que ya existen.
3. **Discos USB externos.**
   - `RemovableDriveWatcher` solo trata `DriveType.Removable` (`RemovableDriveWatcher.cs` ~74). También debe tratar las unidades `Fixed` que estén en un bus USB, sabido por WMI (`Win32_DiskDrive.InterfaceType='USB'` o `MSFT_Disk.BusType=7`, a través de partición y unidad lógica).
   - Al conectarlas se analizan igual que los pendrives.
   - Además, mientras estén conectadas, el residente vigila su contenido completo como una carpeta más y deja de vigilarlo al desconectarlas.
   - Nunca se trata como USB la unidad del sistema ni la que contiene los datos de ClamGuard.
4. **Vigilancia del arranque automático (opción A, elegida por el usuario).** El servicio residente vigila:
   - las claves `Run` y `RunOnce` de HKLM (vistas de 64 y 32 bits) y de cada `HKU\<SID>` cargado de usuarios reales;
   - las carpetas de Inicio (de cada usuario y común);
   - las tareas programadas (`C:\Windows\System32\Tasks`, de forma recursiva);
   - los servicios nuevos (`HKLM\SYSTEM\CurrentControlSet\Services`, solo las claves nuevas con `ImagePath`).

   Cuando aparece una entrada nueva (o cambia el ejecutable de una existente):
   - Se resuelve el ejecutable al que apunta: ruta del valor `Run`, destino del `.lnk`, `Exec/Command` del XML de la tarea o `ImagePath` del servicio. Se quitan los argumentos y se expanden las variables.
   - Se analiza con el motor.
   - **Si es malicioso:**
     - el archivo va a cuarentena con la política de amenazas actual;
     - se quita la entrada del arranque: se borra el valor `Run`, el acceso directo o la tarea (`schtasks /Delete /F`), o se deshabilita el servicio (`Start=4`) sin borrarlo;
     - se avisa como una amenaza («Amenaza en el inicio de Windows: X»).
   - **Si está limpio:**
     - se avisa de forma informativa: «X se ha añadido al inicio de Windows»;
     - el aviso trae la ruta y un enlace que lleva a ClamGuard, donde hay un botón «Quitar del inicio» con confirmación (por defecto «No»).
   - **Si es de confianza, no se avisa:** ejecutables firmados por Microsoft y bajo `%WINDIR%`; actualizaciones de una entrada existente que solo cambian la versión en la ruta, con el mismo editor firmante.
   - Hay un registro de entradas vistas: en la primera ejecución se toma una foto inicial sin avisar.

   La comprobación es por sondeo cada 30 s (registro y carpetas) más `FileSystemWatcher` en las carpetas de Inicio y Tasks para reaccionar antes. No hace falta `RegNotifyChangeKeyValue` en la versión 1.

   **Dónde se ve en la interfaz:** una nueva tarjeta «Inicio de Windows» en la página Historial, o una sección nueva del Panel (lo decide quien lo construya, siguiendo el estilo de las páginas). Muestra las últimas entradas nuevas (fecha, nombre, ruta, «Limpio», «Amenaza» o «Quitado») con «Quitar del inicio».

## Decisiones tras la revisión del diseño (decisión del diseñador)

- **Lanzadores genéricos.** Si la entrada usa `cmd.exe`, `powershell.exe`/`pwsh.exe`, `wscript.exe`/`cscript.exe`, `mshta.exe`, `rundll32.exe` o `regsvr32.exe`, lo que se analiza es la carga útil, no el lanzador:
  - el script o archivo de `-File`;
  - el `.js`, `.vbs` o `.hta`;
  - la DLL de `rundll32`/`regsvr32`;
  - la ruta que ejecute `cmd /c`.

  Esto se resuelve con un analizador de línea de comandos con reglas por lanzador. Una entrada con un lanzador **nunca** cuenta como de confianza, aunque el lanzador esté firmado por Microsoft. Si no hay archivo que analizar (comando en línea, `-EncodedCommand`, URL en `mshta`), se avisa como «Comando sospechoso en el inicio de Windows» con nivel de atención, sin cuarentena automática, y con «Quitar del inicio».
- **«Quitar del inicio».** Lo hace la interfaz directamente, porque siempre corre como administrador, con el mismo código de retirada que usa el servicio. No hace falta un canal nuevo hacia el servicio. Si una amenaza no se puede poner en cuarentena porque el archivo está en uso, la entrada del arranque se retira igualmente y el evento lo indica («Quitado del inicio; el archivo está en uso»). Terminar el proceso queda para la tanda 2.
- **Colmenas de usuario no cargadas.** En la versión 1 se ignoran. La primera vez que aparece un SID cargado se toma su foto en silencio, sin avisar, para no generar una avalancha de avisos al iniciar sesión.
- **Confianza por firma.** Se reutiliza la verificación Authenticode que ya tiene el proyecto (la de `CulpritFinder`). Si no admite firmas por catálogo, se amplía con `WinVerifyTrust` y búsqueda en catálogo, de modo que los binarios de Windows firmados por catálogo cuenten como de Microsoft.
- **USB.**
  - El vigilante de la unidad USB usa la misma cola y los mismos límites del residente.
  - El análisis al conectar y la vigilancia pueden convivir.
  - Las unidades bloqueadas (BitLocker) o sin letra se saltan.
  - Al desconectarse se suelta el vigilante sin error.
  - La comparación con la unidad del sistema y la de datos se hace por disco físico si se puede saber; si no, por letra.
- **Exclusiones de AppData.** Hay un único comparador de patrones por segmentos de ruta (`*` vale un segmento) que comparten las exclusiones nuevas.
- **Avisos ya mostrados.** La interfaz guarda, en su propio estado, el último identificador de evento mostrado. Los eventos de más de 24 h que encuentre al arrancar no generan globo, solo aparecen en la lista. El servicio escribe `startup-events.json` de forma atómica (`JsonStore`).
- **Antigüedad de las firmas.** Se toma la fecha de compilación de la cabecera de `daily.cld` o `daily.cvd`, la más reciente si existen las dos. Si la cabecera no se puede leer, se usa la fecha de modificación del archivo. «Actualizando» es el indicador de actualización en curso que ya existe. El Panel y la bandeja usan un único evaluador.
- **Entradas vistas.** La clave es (ubicación, nombre de la entrada) más la ruta resuelta. El mismo archivo con un hash distinto (programas que se actualizan solos) no avisa. Si el registro de entradas vistas se pierde o se daña, se vuelve a tomar la foto en silencio y se anota en el registro; es un riesgo aceptado.

## Avisos del servicio a la interfaz

Hoy el servicio comunica solo la última amenaza mediante `StateStore` (`LastThreatUtc/Name/Path`). Las novedades del arranque necesitan una lista: un archivo propio en los datos de ClamGuard (`startup-events.json`), con las últimas 200 entradas, que la interfaz lee en su temporizador actual y convierte en globos. Cada evento se avisa una vez.

## Fuera de alcance (tanda 2 o después)

- Terminar procesos maliciosos en marcha y analizar programas al arrancar.
- Avisos para usuarios sin permisos de administrador.
- Anti-ransomware más estricto.
- Reglas ASR y Protección de red de Defender.
- Que los fallos del motor no hagan perder archivos.
- Más archivos trampa.
- Análisis completo programado y modo juego.

## Anti-objetivos

- Que vigilar AppData haga ir lento el equipo o llene el registro: las exclusiones de cachés son obligatorias y el residente mantiene su límite de cola actual.
- Avisos constantes por actualizaciones normales de programas: el aviso es solo para entradas nuevas o cambios de ejecutable que no sean actualizaciones de confianza.
- Borrar servicios o tareas del sistema: un servicio solo se deshabilita, y nunca se toca nada firmado por Microsoft.
- Falsos rojos: «firmas viejas» se mide con la fecha de la base `daily` instalada, no con la fecha del último intento.

## Enfoques considerados

- **Arranque A (elegido):** analizar y avisar; si es malicioso, cuarentena y retirada.
- **Arranque B:** retener cada entrada nueva hasta que el usuario la apruebe. Se descarta por ser demasiado pesado: cada instalación preguntaría.

## Restricciones

- Las mismas del proyecto: C# 5 / .NET 4.8, sin dependencias nuevas, en.json, pruebas en `tools\test.ps1` sin tocar el sistema real (registro, tareas y USB mediante fuentes que las pruebas sustituyen) y estilo de las páginas del rediseño.
- La vigilancia del arranque corre en el servicio (SYSTEM), no en la interfaz.
- Lo que se haga sobre el arranque del sistema (borrar valores, tareas, deshabilitar servicios) solo ocurre por una detección del motor o por la confirmación del usuario.

## Lo que decide quien lo construya

- Dónde vive la lista del arranque en la interfaz.
- Los umbrales exactos de sondeo.
- El formato del registro de entradas vistas.
- Cómo se resuelve la ruta de los `.lnk` (COM `WScript.Shell`, o el formato binario si COM no está disponible en el servicio).
