# ClamGuard

![Captura de ClamGuard](captura-clamguard.png)

*English version: [README.en.md](README.en.md)*

## Qué es ClamGuard

ClamGuard es una interfaz gráfica gratuita para Windows que envuelve el motor
antivirus libre **ClamAV** y su actualizador **freshclam**. Ofrece análisis bajo
demanda y una protección residente que analiza en segundo plano los archivos
nuevos o modificados de las carpetas vigiladas.

ClamGuard **no incluye** el motor ni las firmas de ClamAV: descarga el instalador
oficial de Cisco Talos desde GitHub, verifica su huella SHA-256, lo instala en
silencio y después descarga las firmas de virus.

ClamGuard está pensado para **funcionar junto a Windows Defender**, no para
sustituirlo.

## Funciones principales

- Análisis rápido, de una carpeta, del equipo, de la memoria y desde el menú
  contextual del Explorador.
- Protección residente (servicio de Windows) siempre activa: vigila también
  AppData, las carpetas de Inicio, la raíz de ProgramData y los adjuntos de
  Outlook, y analiza y vigila las unidades USB (pendrives y discos externos)
  mientras están conectadas.
- Vigilancia del arranque de Windows: analiza cada programa nuevo que se añade
  al inicio (claves Run, carpetas de Inicio, tareas programadas y servicios).
- Corte de los procesos de una amenaza (versión 1.5.0): al detectar un archivo
  malicioso se detiene el programa que lo ejecuta antes de ponerlo en
  cuarentena, y se analiza cada programa al arrancarlo (interruptor que
  funciona junto con la protección en tiempo real).
- Protección DNS opcional (versión 1.5.0): Cloudflare, AdGuard o un DNS propio
  en los adaptadores de red, con restauración automática.
- Aviso de firmas viejas: el estado pasa a amarillo o rojo si las firmas llevan
  días sin actualizarse.
- Protección anti-ransomware con archivos trampa.
- Cuarentena cifrada, lista de archivos seguros e historial de amenazas
  exportable.
- Convivencia con Windows Defender sin pausarlo.
- Actualización diaria silenciosa de ClamGuard (solo versiones firmadas), del
  motor ClamAV y de las firmas.
- Búsqueda de indicadores de compromiso (IOC), auditoría de archivos y
  administrador del cortafuegos de Windows.
- Herramientas de Windows (versión 1.3.0): liberar espacio, comprobar y reparar
  los archivos del sistema, comprobar y optimizar discos y arreglar la red.
- Interfaz en español y en inglés.

## Requisitos

- Windows 10 u 11 (x64 o ARM64).
- .NET Framework 4.8 (incluido en Windows 10/11 actualizados).
- Conexión a Internet para instalar ClamAV y para las actualizaciones.
- **Permisos de administrador (UAC)**.

## Instalación y primer arranque

1. Ejecuta `ClamGuard.exe` y acepta el aviso de **Control de cuentas de usuario
   (UAC)**.
2. ClamGuard se copia a `Archivos de programa\ClamGuard`, crea un acceso directo
   en el menú Inicio y se registra en **Aplicaciones instaladas** de Windows. A
   partir de ahí se usa siempre esa copia, que solo pueden modificar los
   administradores. Si abres una versión más nueva desde otra carpeta, sustituye
   a la instalada; una más antigua nunca sustituye a una más reciente.
3. Pulsa **Instalar ClamAV** en el aviso superior. ClamGuard descarga el MSI
   oficial (unos 220 MB), comprueba su SHA-256, lo instala en silencio y
   descarga las firmas (unos 300 MB más). Puede tardar varios minutos.
4. Al terminar, la **protección residente se activa sola**, sin preguntar.

### UAC y permisos

Instalar ClamAV, escribir en `%ProgramData%` y registrar el servicio residente
requieren privilegios de administrador:

- `ClamGuard.exe` incluye un manifiesto con `requireAdministrator`, así que
  Windows muestra el aviso de UAC al abrirlo.
- Si el proceso arranca sin privilegios (por ejemplo, una compilación sin
  manifiesto), ClamGuard se relanza con el verbo `runas` para pedir UAC.
- Si rechazas el aviso, ClamGuard no puede instalar ClamAV ni activar la
  protección residente y se cierra.

La variable `CLAMGUARD_NO_ELEVATE=1` y el argumento `--no-elevate` existen **solo
para pruebas automatizadas** y desactivan esta comprobación; no los uses en un
equipo real.

### Arranque con Windows

ClamGuard se inicia **siempre** solo al iniciar sesión, minimizado en la bandeja
y **sin aviso de UAC**. Lo hace el mismo `ClamGuard.exe` de Archivos de programa,
con el argumento `--tray`, mediante una tarea programada por usuario llamada
`ClamGuard Bandeja (<SID del usuario>)`. Cada vez que se abre ClamGuard la tarea
se vuelve a registrar, por si se borró o cambió la ruta. El interruptor
correspondiente de Ajustes aparece activado y no se puede desactivar.

## Uso diario

### Ventana principal

A la izquierda, un **menú lateral** reúne todas las secciones: **Panel**,
**Cortafuegos**, **Cuarentena**, **IOC**, **Auditoría**, **Historial**,
**Herramientas** y, abajo,
**Ajustes** y **Acerca de**. Cada entrada es una página de la propia ventana
(no se abren ventanas aparte): arriba, una tarjeta de resumen con el estado y
las cifras clave, y debajo tarjetas por tema. Mientras hay una tarea en curso,
el menú muestra su progreso; puedes seguir visitando las páginas, pero las
acciones de Cortafuegos, IOC y Auditoría esperan a que termine (Cuarentena e
Historial siguen funcionando).

- **Panel**: tarjetas de análisis, protección residente, firmas, IOC,
  cortafuegos y auditoría, y el registro de actividad.
- **Ajustes**: toda la configuración en tarjetas (General, Carpetas, Protección
  avanzada, Mantenimiento y Actualizaciones) que se recorren con la rueda del
  ratón. Al cambiar algo aparece abajo una barra con **Guardar cambios** y
  **Descartar**; nada se aplica hasta guardar. Si sales de Ajustes, ocultas la
  ventana o cierras ClamGuard con cambios sin guardar, se pregunta si quieres
  guardarlos.
- **Cortafuegos**: estado de los perfiles, modo (Normal, Bloquear todo, Permitir
  todo) en tarjetas seleccionables y listas de programas, puertos y reglas
  activas (ver [Cortafuegos de Windows](#cortafuegos-de-windows)).
- **Cuarentena**: archivos aislados con restaurar, eliminar y consulta en
  VirusTotal. Al terminar un análisis la lista se actualiza sola.
- **IOC**: indicadores disponibles, búsqueda en el equipo (que se puede detener)
  y resultados (ver [Indicadores de compromiso](#indicadores-de-compromiso-ioc)).
- **Auditoría**: estado de la auditoría de Windows, carpeta y accesos que se
  registran, y los eventos leídos, que se actualizan cada minuto mientras la
  página está a la vista (ver [Auditoría de archivos](#auditoría-de-archivos)).
- **Historial**: todas las detecciones con exportación a CSV o HTML (ver
  [Amenazas y cuarentena](#amenazas-y-cuarentena)) y, debajo, la tarjeta
  **Inicio de Windows** con las novedades del arranque (ver
  [Vigilancia del arranque de Windows](#vigilancia-del-arranque-de-windows)).
- **Herramientas**: utilidades de Windows para liberar espacio y comprobar el
  sistema (ver [Herramientas de Windows](#herramientas-de-windows)).
- **Acerca de**: versión, enlaces, licencia y convivencia con Windows.

### Análisis

- **Análisis rápido**: analiza las carpetas habituales (Escritorio, Descargas,
  Documentos, temporal y carpeta de inicio). La lista se cambia en
  **Ajustes → Carpetas**. También puedes **Elegir otra carpeta…**.
- **Analizar memoria**: analiza los procesos en ejecución y sus módulos
  (`clamscan --memory`). Al terminar, cada detección confirmada se trata como las demás:
  se detiene el proceso (ver [Corte de procesos](#corte-de-procesos)).
- **Analizar con ClamGuard** en el menú contextual del Explorador, para
  archivos, carpetas y unidades (ver [Configuración avanzada](#configuración-avanzada)).
  Si ClamGuard ya está abierto, el análisis se hace en esa ventana.
- **Comprobar y actualizar**: ejecuta `freshclam`, recarga las firmas en `clamd`
  y muestra la fecha y el tamaño de la base de datos.

#### Aviso de firmas viejas

La antigüedad de las firmas se mide por la fecha de compilación de la base
`daily` instalada (`daily.cld` o `daily.cvd`, la más reciente; si su cabecera no
se puede leer, la fecha del archivo), no por la del último intento de
actualizar. Así un equipo cuya actualización lleva días fallando deja de verse
en verde:

- **más de 3 días**: estado amarillo, «Las firmas tienen N días»;
- **más de 7 días**: estado rojo, «Las firmas están desactualizadas (N días)».

El aviso se ve en la tarjeta de protección del Panel, en la franja superior (con
un botón **Actualizar ahora**) y en el icono y el texto de la bandeja. Mientras
se están actualizando las firmas no se avisa, y al terminar con éxito el aviso
desaparece.

### Icono de la bandeja

Mientras ClamGuard está abierto muestra un icono en el **área de notificación**.
El punto verde solo aparece si la protección funciona de verdad: análisis en
tiempo real activado y motor respondiendo. El menú del icono permite abrir la
ventana, iniciar un análisis rápido, activar o detener el residente y salir.

- Si cierras la ventana con la protección residente activa, ClamGuard se oculta
  en la bandeja.
- **Salir de ClamGuard** cierra la interfaz pero mantiene la protección, porque
  el residente es un servicio de Windows. También puedes elegir detenerla al
  salir (ver [Protección residente](#protección-residente)).
- La ventana no impide apagar el equipo ni cerrar sesión.
- Se muestran **avisos en la bandeja** cuando el residente detecta una amenaza
  y cuando hay novedades en el arranque de Windows. Una amenaza del arranque
  muestra un solo aviso («Amenaza en el inicio de Windows»), no dos.
- Si las firmas llevan más de 3 días sin actualizarse, el punto del icono pasa
  a amarillo, y a rojo con más de 7 (ver [Aviso de firmas viejas](#aviso-de-firmas-viejas)).

### Amenazas y cuarentena

Si se detecta una amenaza, ClamGuard muestra un diálogo para **Poner en
cuarentena** o **Eliminar** el archivo. En **Ajustes → General** se elige
qué hace el residente por sí solo (**Poner en cuarentena (recomendado)** o
**Eliminar permanentemente**). Las detecciones heurísticas y PUA nunca se borran
automáticamente: solo se ponen en cuarentena y, si el archivo tiene una **firma
digital válida**, solo se avisa (una vez) y se deja en su sitio. Antes de la cuarentena o el borrado
se detiene el proceso del archivo (ver [Corte de procesos](#corte-de-procesos)).

- La **cuarentena** guarda una copia cifrada que no puede ejecutarse y permite
  restaurarla si es un falso positivo. Al restaurar puedes **marcar el archivo
  como seguro** para que no vuelva a detectarse. En Archivos de programa solo se
  restauran archivos con firma digital válida.
- El **Historial de amenazas** recoge todas las detecciones, cuarentenas y
  borrados, con exportación a **CSV** o **HTML** y consulta opcional del hash en
  VirusTotal (solo se envía la huella, y solo si lo pides).
- **Autodiagnóstico** comprueba permisos, instalación de ClamAV, firmas,
  servicio, motor (con prueba EICAR opcional), Defender y cortafuegos.

## Protección residente

El servicio `ClamGuardResident` arranca con Windows y vigila las carpetas
configuradas en **Ajustes → Carpetas**. De forma predeterminada vigila
también el Escritorio, Descargas, Documentos y temporal de todos los usuarios
del equipo. Con la opción **Analizar unidades extraíbles (USB) al conectarlas**
analiza por completo cada unidad nueva y la vigila mientras está conectada (ver
[Unidades USB y discos externos](#unidades-usb-y-discos-externos)). Además
vigila el arranque de Windows (ver
[Vigilancia del arranque de Windows](#vigilancia-del-arranque-de-windows)).

- **Siempre activa**: cada vez que se abre ClamGuard (también al iniciar sesión)
  y ClamAV está instalado, el servicio se instala si falta y se arranca si está
  detenido. Detenerlo es **temporal**: vuelve a activarse la próxima vez que se
  abre ClamGuard o al iniciar sesión.
- Se ejecuta como `LocalSystem`, siempre desde `Archivos de programa\ClamGuard`
  y nunca desde el `.exe` que hayas abierto desde Descargas o el Escritorio. Si
  tenías el residente instalado con una versión anterior en otra ruta, ClamGuard
  lo traslada al abrirse.
- Analiza con varios hilos, recuerda los archivos limpios hasta que cambian las
  firmas y reintenta los archivos bloqueados. Si pierde eventos (por ejemplo, al
  copiar miles de archivos de golpe) analiza la carpeta completa en lugar de
  descartarlos, sin las cachés ni las exclusiones. Como mucho hace un análisis
  completo de cada carpeta por hora: si vuelve a perder eventos antes, lo junta
  todo en un único análisis al terminar ese plazo.
- Los archivos que superan los límites de análisis no se tratan como amenaza.
- Ejecuta el **análisis programado** (ver [Configuración avanzada](#configuración-avanzada)).

### Más carpetas vigiladas

Novedad de la versión **1.4.0**.

El interruptor **Vigilar también AppData, Inicio, ProgramData y adjuntos de
Outlook** (**Ajustes → Protección avanzada**, activado por defecto) añade a la
vigilancia, en cada perfil de usuario:

- las carpetas de **Inicio** del usuario y la común;
- `AppData\Roaming` y `AppData\Local`;
- la caché de adjuntos de Outlook (`INetCache\Content.Outlook`);
- el **Escritorio** y los **Documentos**, también si están redirigidos (por
  ejemplo, a OneDrive). La ruta se lee de `User Shell Folders` en la colmena
  cargada del usuario; si no está cargada, se usa la del perfil.

Y, para todo el equipo, `C:\Users\Public` y **solo la raíz** de
`C:\ProgramData`, sin sus subcarpetas (allí se dejan caer ejecutables sueltos,
pero sus subcarpetas cambian sin parar).

Para no saturar el equipo, dentro de AppData no se analizan las cachés que
cambian constantemente: las de Chrome, Edge y Firefox, `Packages`, `INetCache`
(salvo los adjuntos de Outlook), `Explorer`, `CrashDumps`, `D3DSCache` y las
cachés de sombreadores de NVIDIA y AMD. Tampoco la carpeta de datos de ClamGuard
ni la de Windows Defender. El residente mantiene su límite de cola. Las carpetas
que añadas o quites en **Ajustes → Carpetas** siguen funcionando como antes, y
al apagar el interruptor se vigila lo mismo que en versiones anteriores.

### Unidades USB y discos externos

Novedad de la versión **1.4.0**.

Además de los pendrives (unidades extraíbles), ClamGuard trata como USB los
**discos fijos conectados por USB** (discos externos), según WMI
(`MSFT_Disk.BusType = 7` o `Win32_DiskDrive.InterfaceType = 'USB'`).

- Al conectarlos se analizan por completo, igual que los pendrives.
- Mientras están conectados, el residente vigila todo su contenido como una
  carpeta más, con la misma cola y los mismos límites. Solo lo hace si Windows
  acepta avisar a ClamGuard de su expulsión; si no, la unidad se analiza al
  conectarla pero no se vigila (se anota en el registro y se reintenta cada
  15 segundos), para no impedir la expulsión segura.
- Al **expulsarlos de forma segura**, el residente suelta la unidad antes de que
  Windows responda, para que la expulsión no falle por estar en uso; si la
  expulsión no se completa, la unidad vuelve a vigilarse. Al desconectarlos sin
  más, el vigilante se suelta sin errores.
- Nunca se trata como USB la unidad del sistema ni la que contiene los datos de
  ClamGuard. Las unidades sin letra o bloqueadas con BitLocker se saltan.
- Con **Analizar unidades extraíbles (USB) al conectarlas** desactivado no se
  analiza ni se vigila ninguna unidad USB.

### Vigilancia del arranque de Windows

Novedad de la versión **1.4.0**.

El servicio residente vigila lo que se ejecuta solo al iniciar Windows:

- las claves `Run` y `RunOnce` de `HKLM` (vistas de 64 y 32 bits) y de cada
  usuario con la sesión cargada (`HKU\<SID>`);
- las carpetas de **Inicio** de cada usuario y la común;
- las **tareas programadas** (`C:\Windows\System32\Tasks`, con sus subcarpetas);
- los **servicios** nuevos (`HKLM\SYSTEM\CurrentControlSet\Services` con
  `ImagePath`). En los servicios alojados en `svchost.exe` se juzga su
  `ServiceDll`, no `svchost.exe`.

Cuando aparece una entrada nueva (o cambia el programa de una existente),
ClamGuard averigua el archivo que ejecuta (la ruta del valor `Run`, el destino
del acceso directo, la acción de la tarea o el `ImagePath` del servicio, sin
argumentos y con las variables expandidas) y lo analiza con el motor. Las
variables de las entradas de un usuario (`%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`…)
se expanden con su perfil y sus valores del registro, no con los de SYSTEM.

- **Si es malicioso**: el archivo va a cuarentena (o se elimina) según la
  política de amenazas, la entrada se quita del inicio y se avisa con «Amenaza
  en el inicio de Windows». Si el archivo está en uso, la entrada se retira
  igualmente y se indica.
- **Si está limpio**: se avisa de forma informativa («X se ha añadido al inicio
  de Windows»). Al pulsar el aviso se abre la tarjeta **Inicio de Windows** del
  Historial, donde el botón **Quitar del inicio** permite retirarla (pregunta
  antes, con «No» por defecto).
- **Si no se ha podido analizar**: aparece como «No analizado» con el motivo
  («el archivo no existe», «demasiado grande para analizar» o «el motor no
  respondió») y se avisa de forma informativa («X se ha añadido al inicio de
  Windows sin analizar»). Si el archivo no existe
  porque el residente ya lo puso en la cuarentena de ClamGuard (malware que se
  deja en AppData y luego se añade al inicio), cuenta como amenaza y la entrada
  se quita del inicio.
- **Lanzadores**: si la entrada usa `cmd`, `powershell`/`pwsh`, `wscript`,
  `cscript`, `mshta`, `rundll32`, `regsvr32` u otras herramientas de Microsoft
  que suelen usarse para ejecutar otra cosa (`msiexec`, `regasm`, `regsvcs`,
  `InstallUtil`, `MSBuild`, `cmstp`, `odbcconf`, `forfiles`, `schtasks`, `wmic`,
  `bitsadmin`, `certutil`), se analiza la carga útil (el script, la DLL, el
  `.hta`…), no el lanzador, y la entrada nunca cuenta como de confianza. Si no hay
  archivo que analizar (comando en línea, `-EncodedCommand`, una URL), se avisa
  como «Comando sospechoso en el inicio de Windows», sin cuarentena.
- **Sin aviso**: los programas firmados por Microsoft dentro de `%WINDIR%`, y las
  actualizaciones de confianza: la misma entrada cuyo programa solo cambia en
  el número de versión de la ruta y está firmado por el mismo editor que el
  anterior (se analiza igualmente).
- La primera vez se toma una foto de lo que ya hay, sin avisar; lo mismo la
  primera vez que aparece la sesión cargada de cada usuario. Los avisos se
  muestran una sola vez y los de más de 24 horas solo aparecen en la lista.

Lo que **no** hace:

- Nunca borra un servicio: solo lo deshabilita (`Start=4`). No deshabilita el
  propio servicio de ClamGuard.
- Nunca pone en cuarentena ni quita del inicio un archivo firmado por Microsoft
  en Windows o en la carpeta de Windows Defender (lo más probable es un falso
  positivo), ni un programa con firma válida cuya detección es solo heurística o
  PUA, ni un archivo que hayas marcado como seguro o excluido; solo lo
  anota en la lista.
- Nunca retira por sí solo una entrada «Comando sospechoso» ni una limpia: eso
  solo lo hace el usuario con **Quitar del inicio**. Lo que se hace sobre el
  arranque solo ocurre por una detección del motor o por tu confirmación.
- **Quitar del inicio** tampoco retira una entrada cuyo archivo (o la carga útil
  de su lanzador, por ejemplo la DLL de `rundll32`) esté firmado por Microsoft en
  Windows o en Windows Defender, ni una tarea programada de la carpeta
  `\Microsoft\` salvo que el motor haya detectado su archivo; lo explica en un
  mensaje.
- No usa avisos del registro (`RegNotifyChangeKeyValue`): comprueba el registro
  y las carpetas **cada 30 segundos**, y vigila además las carpetas de Inicio y
  de tareas para reaccionar antes. Una entrada puede ejecutarse antes de que se
  revise.
- No revisa a los usuarios sin la sesión iniciada (su colmena no está cargada).
  Si el programa de una entrada maliciosa ya está en marcha, se detiene según el
  [corte de procesos](#corte-de-procesos).

## Corte de procesos

Novedad de la versión **1.5.0**.

Cuando el residente, el análisis programado, la vigilancia de USB o del arranque
o el análisis manual detectan un archivo malicioso, ClamGuard **detiene primero
el proceso** que lo ejecuta (o que lo tiene cargado, si es una DLL, OCX o CPL) y
después lo pone en cuarentena o lo elimina. Así el archivo deja de estar en uso.
En el análisis manual el corte se hace al terminar el análisis, antes de que
decidas qué hacer con la detección; cerrar el diálogo no deshace nada.

**Qué se corta**: los procesos cuyo programa es el archivo detectado, o que lo
tienen cargado. Antes de cerrar cada proceso se comprueba con un único handle
que sigue siendo el mismo (misma imagen y misma hora de inicio), para no cortar
otro proceso que haya reutilizado el PID.

**Qué no se corta nunca**:

- los procesos del sistema (`csrss`, `wininit`, `winlogon`, `smss`, `lsass`,
  `services`, `System`, `Registry`, solo si están en `System32` o `SysWOW64`, o
  sin ruta) y el PID 4 o menor;
- ClamGuard y ClamAV (`ClamGuard.exe`, `clamd.exe`, `freshclam.exe` y
  `clamscan.exe`, solo si son los archivos exactos de la instalación), y el propio
  proceso de ClamGuard;
- lo firmado por Microsoft y los archivos de Windows Defender;
- los archivos de la lista de **archivos seguros** y las exclusiones del usuario;
- un programa con **firma Authenticode válida** cuya detección es solo
  **heurística** o PUA. En el análisis manual, si lo confirmas tú al ponerlo en
  cuarentena o eliminarlo, sí se corta (salvo lo protegido de las líneas
  anteriores).

Si el archivo sigue en uso, se espera 2 segundos y se reintenta una vez. Si aún
sigue en uso, queda **pendiente**: el historial lo anota («se pondrá en
cuarentena al reiniciar» o «se eliminará al reiniciar»), la bandeja pide reiniciar
y el servicio lo reintenta al arrancar y cada 10 minutos aproximadamente. No se
programa ningún borrado al reiniciar de Windows. En el historial aparece qué
procesos se detuvieron (con su PID) y cuáles no, y por qué; el aviso de la bandeja
dice «y se ha detenido el proceso».

### Análisis al arrancar un programa

Novedad de la versión **1.5.0**.

El interruptor **Analizar los programas al arrancarlos** (**Ajustes →
General**, activado de forma predeterminada; requiere el
análisis en tiempo real) hace que el servicio se suscriba a los inicios de
proceso de Windows (WMI, `Win32_ProcessStartTrace`) y analice cada programa
al abrirse, o el script que ejecuta un intérprete (`cmd`, PowerShell, etc.).
Se salta lo firmado por Microsoft, lo permitido y lo ya analizado sin cambios
(se reanaliza si cambian las firmas). Si es malicioso, se aplica el corte de
procesos descrito arriba y la política de amenazas.

**Límite**: el análisis no es previo a la ejecución. El programa **llega a
ejecutarse** durante 1 o 2 segundos, lo que tarda el análisis; en ese tiempo
puede hacer daño. Es una red de seguridad, no un
bloqueo. Si la suscripción de WMI falla o se cae, el servicio la reintenta
(a los 30 segundos, 2 y 10 minutos) y lo anota en el registro.

## Protección DNS

Novedad de la versión **1.5.0**.

**Ajustes → Protección DNS** (desactivada de forma predeterminada) hace que el
servicio cambie el DNS de tus adaptadores de red por el de un proveedor que
bloquea sitios peligrosos:

| Proveedor | DNS (IPv4) | DNS (IPv6) |
|---|---|---|
| **Cloudflare** (bloquea malware) | `1.1.1.2`, `1.0.0.2` | `2606:4700:4700::1112`, `2606:4700:4700::1002` |
| **AdGuard DNS** (bloquea publicidad, rastreadores y malware) | `94.140.14.14`, `94.140.15.15` | `2a10:50c0::ad1:ff`, `2a10:50c0::ad2:ff` |
| **Personalizado** (por ejemplo, tu Pi-hole) | 1 o 2 IPv4 | hasta 2 IPv6 (opcionales) |

- **Sin cifrar**: en esta versión el DNS **no va cifrado** (no se usa DNS sobre
  HTTPS) con ningún proveedor, tampoco en Windows 11. Las consultas siguen
  pasando sin cifrar por la red, como con el DNS de tu router.
- Los adaptadores virtuales y de VPN (Hyper-V, WSL, VMware, VirtualBox, VPN, etc.)
  no se tocan, y solo se cambia el IPv6 de los adaptadores que lo usan.
- Tras aplicarlo se comprueba que el DNS resuelve. Si el proveedor elegido no
  responde en esa red, se **restaura el DNS anterior**, se desactiva la opción y
  se avisa. AdGuard bloquea publicidad y puede romper alguna web: si pasa, vuelve
  a Cloudflare o desactiva la opción.
- **VPN y navegador**: no tiene efecto si el navegador usa su propio DNS seguro o
  con una VPN que fuerce el suyo.
- El servicio revisa los adaptadores cada 5 minutos y cuando cambia la red:
  vuelve a comprobar que el DNS elegido resuelve (si te conectas a una red que lo
  bloquea, restaura el anterior, desactiva la opción y avisa con un globo en la
  bandeja y en la tarjeta), protege los adaptadores nuevos y **no sobrescribe** un
  adaptador cuyo DNS haya cambiado otro programa (se marca «Modificado por otro
  programa»). La tarjeta muestra el estado de cada adaptador.

**Cómo se restaura**: antes de cambiar nada, ClamGuard guarda en
`%ProgramData%\ClamGuard\dns-backup.json` la configuración anterior de cada
adaptador (automática por DHCP o fija, incluidas las direcciones IPv4 e IPv6 por
separado). Al **desactivar** la opción el servicio devuelve cada adaptador a su
estado anterior. Un adaptador que no está conectado en ese momento (una base o un
adaptador USB) conserva su copia y se restaura cuando vuelve. La
**desinstalación** también lo restaura; si algún adaptador no se puede restaurar
o no está conectado, el informe lo indica con su DNS anterior y la
desinstalación continúa.

## Protección anti-ransomware

El servicio residente coloca **archivos trampa** ocultos en cada carpeta vigilada
(excepto la carpeta temporal): `!!!ClamGuard-no-tocar-<NOMBRE-EQUIPO>-<xxxx>.docx`
y `~~~ClamGuard-no-tocar-<NOMBRE-EQUIPO>-<xxxx>.xlsx`, donde `<xxxx>` son cuatro
caracteres propios de cada equipo.

- Llevan el nombre del equipo para distinguirse de cualquier otro archivo, y el
  sufijo para que dos equipos con el mismo nombre que comparten una carpeta
  sincronizada no se pisen las trampas.
- Su contenido depende solo del equipo y de la ruta: si una copia de seguridad o
  la sincronización devuelven una trampa antigua, sigue contando como intacta.
- Un ransomware que recorre las carpetas cifrando todo lo que encuentra las toca
  casi seguro, y eso lo delata.
- Funciona con vigilantes de carpetas propios, así que sigue activo aunque el
  motor (`clamd`) esté caído.

Cuando una trampa se modifica o se renombra (o se borra en medio de mucha otra
actividad en disco):

- ClamGuard busca el programa responsable: primero con el Administrador de
  reinicio de Windows y, si no basta, el proceso que más escribe en disco.
- Si el programa **no es de confianza**, lo corta y manda su ejecutable a
  cuarentena. No es de confianza si no está en `C:\Windows` (salvo subcarpetas
  donde un usuario puede escribir, como `Windows\Temp`) ni en Program Files, no
  tiene firma digital válida, no es ClamGuard, ClamAV, el Explorador ni OneDrive
  y no está en la lista de archivos marcados como seguros.
- Si el responsable es de confianza, solo se muestra un **aviso**.
- Aviso adicional por ráfaga: 20 archivos que cambian de extensión en 10
  segundos dentro de una misma carpeta.
- Si una trampa se borra, ClamGuard espera unos 10 segundos: si en los 10 s
  anteriores y posteriores al borrado cambian o se renombran al menos 5 archivos
  distintos de esa carpeta, da la alarma; si no, o si la trampa se envió a la
  Papelera, la vuelve a crear en silencio.

Las detecciones aparecen como `Heuristics.ClamGuard.Ransomware.Canary`,
`.Suspected` y `.Burst`. Windows Defender nunca se corta ni se cuenta como
culpable.

**Acceso controlado a carpetas de Windows:** si está activado, Windows impide que
ClamGuard cree las trampas en las carpetas protegidas (Documentos,
Escritorio…). Añade `ClamGuard.exe` a las aplicaciones permitidas en *Seguridad
de Windows → Protección antivirus y contra amenazas → Protección contra
ransomware → Permitir una aplicación a través del acceso controlado a carpetas*.
Mientras no se pueda, ClamGuard lo vuelve a intentar al cabo de 1 h, luego de
6 h y después cada 24 h, con un solo aviso en el registro por intento.

Lo que **no** hace: no impide que se cifren los primeros archivos antes de que se
toque una trampa ni restaura lo cifrado. Para recuperar, usa el historial de
versiones de OneDrive o copias de seguridad fuera del equipo.

Se desactiva en **Ajustes → Protección avanzada** (interruptor «Protección
anti-ransomware»). Al desactivarlo se borran las trampas y el vigilante se
detiene. El desinstalador también las elimina.

## Convivencia con Windows Defender

ClamGuard y Windows Defender protegen a la vez, y ClamGuard **nunca pausa ni
desactiva Defender**. Defender bloquea los archivos antes de que se ejecuten;
ClamGuard añade una segunda opinión con las firmas de ClamAV. ClamGuard no se
registra como antivirus en el Centro de seguridad de Windows, así que Windows
nunca apaga Defender por tenerlo instalado.

Para que no se estorben, al arrancar el servicio residente ClamGuard:

1. Añade **exclusiones mínimas** en Defender:
   - sus carpetas internas: firmas (`db`), motor (`engine`), temporales (`temp`),
     cuarentena cifrada (`quarantine`) e IOC (`iocs`);
   - los **procesos** `clamd.exe`, `clamscan.exe`, `clamdscan.exe` y
     `freshclam.exe` de ClamAV y el `ClamGuard.exe` de Archivos de programa,
     para que Defender no vuelva a analizar lo que ClamGuard ya está analizando.

   **No** se excluyen la carpeta de descargas ni la del programa: ahí llegan
   ejecutables que Defender debe revisar. Las exclusiones se aplican por WMI
   (`MSFT_MpPreference`), sin PowerShell oculto; PowerShell solo se usa como
   respaldo si WMI falla.
2. Retira **una sola vez** las exclusiones amplias de versiones anteriores (toda
   la carpeta de datos, la de ClamAV o la de ClamGuard). Si las vuelves a poner a
   mano, se respetan.
3. Si una versión anterior dejó Defender en pausa (la opción «Pausar Windows
   Defender» ya no existe), lo **reactiva** y borra la marca
   `defender-state.json`. La interfaz hace lo mismo al arrancar si el servicio no
   está en marcha.

Además, ClamGuard **no toca nunca los archivos de Defender**: no analiza, no pone
en cuarentena ni borra nada de sus carpetas (definiciones, cuarentena,
historial). Si Defender bloquea o elimina un archivo antes que ClamGuard, el
historial lo registra como «gestionado por Windows Defender» en lugar de como
error. La desinstalación retira todas las exclusiones que añadió ClamGuard.

## Actualizaciones automáticas

Una vez al día, al abrir ClamGuard (también al iniciar sesión, desde la bandeja)
y cuando cambia el día si el equipo sigue encendido, ClamGuard se actualiza solo
y sin ventanas, en este orden:

1. **ClamGuard**: solo si la nueva versión publicada en GitHub Releases está
   **firmada** (ver abajo). Se instala en `Archivos de programa\ClamGuard`, se
   reinicia el residente y la ventana se vuelve a abrir con la versión nueva.
   Una misma versión se intenta instalar **como máximo dos veces**; si falla, se
   espera a la siguiente.
2. **Motor ClamAV**: solo si **lo instaló ClamGuard** (se reconoce por el código
   de producto de su MSI); un ClamAV instalado por otros medios no se toca. Si
   hay una versión oficial más nueva, se descarga el MSI, se verifica su SHA-256
   y se instala en silencio, deteniendo el residente mientras dura. Como con
   ClamGuard, cada versión se intenta como máximo dos veces.
3. **Firmas de virus**: `freshclam`.

Cada paso recuerda su fecha: si uno falla (por ejemplo, sin red) se reintenta a
los 15 minutos, a la hora y luego cada 3 horas, sin repetir los que ya salieron
bien. Si hay un análisis en curso, el paso se aplaza. Todo queda anotado en el
registro.

Una versión nueva de ClamGuard **sin firma** no se instala sola: se ofrece al
usuario **una sola vez**. El botón **Buscar actualizaciones** de **Ajustes →
Actualizaciones** sigue permitiendo comprobarlo a mano.

### Actualizar a mano

Novedad de la versión **1.5.1**.

Si abres a mano un `ClamGuard.exe` más nuevo (por ejemplo, descargado en
Descargas), ClamGuard lo instala en `Archivos de programa\ClamGuard` y, si el
servicio residente está en marcha, **lo reinicia** para que use la versión
nueva. Antes el servicio seguía con la versión anterior hasta reiniciar el
equipo. Si no se puede reiniciar, el registro pide reiniciar el equipo o el
servicio. Los equipos que ya se quedaron así se corrigen solos: al abrir
ClamGuard como administrador, si el servicio sigue ejecutando la copia anterior
(`ClamGuard.exe.old-…` en uso y el servicio arrancado antes de instalar el
`ClamGuard.exe` actual), se reinicia una vez.

### Firma de las versiones

Las versiones solo se aceptan del repositorio configurado en la constante
`UpdateChecker.Repo` (`src/UpdateChecker.cs`). Ahora mismo apunta al fork
`Christiam180696-Paris/ClamGuard`; el proyecto original es
`davidcasascompetenciadigital-prog/ClamGuard`.

Cada versión publica `SHA256SUMS.txt` y su firma `SHA256SUMS.txt.sig` (RSA 3072,
SHA-256, en Base64). La clave pública está en `src/ReleaseSignature.cs`; la
privada nunca va al repositorio.

- **Crear la clave** (una sola vez): `tools\new-release-key.ps1` la guarda en
  `%USERPROFILE%\.clamguard\release-signing-key.xml`, legible solo por ti, y
  muestra la clave pública que hay que copiar en `ReleaseSignature.PublicKeyXml`.
  Guarda una copia de seguridad: sin ella no se pueden firmar nuevas versiones.
- **Firmar una versión**: al publicar la etiqueta `vX.Y.Z`, GitHub Actions vuelve
  a compilar y publica el ZIP y `SHA256SUMS.txt`; esos archivos no son los de tu
  `dist\`. Descarga los dos en una carpeta y ejecuta
  `tools\sign-release.ps1 -Sums <carpeta>\SHA256SUMS.txt`. El script comprueba que
  las huellas coinciden con el ZIP y con el `ClamGuard.exe` que lleva dentro, y
  genera `SHA256SUMS.txt.sig`. Adjúntalo a la versión de GitHub (Editar → adjuntar
  archivo, o `gh release upload vX.Y.Z <carpeta>\SHA256SUMS.txt.sig`). Hasta
  entonces, la versión no se instala sola.

Antes de instalar, ClamGuard comprueba la firma, que el ZIP y `ClamGuard.exe`
coinciden con las huellas firmadas, que el ejecutable es ClamGuard y que su
versión es la publicada y más nueva. Si algo falla, no instala nada.

## Indicadores de compromiso (IOC)

Busca **indicadores de compromiso** en el equipo descargando bases públicas en
formato **STIX2** (repositorios como `mvt-indicators` de AmnestyTech) y
comparándolas con procesos, archivos, caché DNS y claves de inicio del registro.
Cubren spyware (Pegasus, Predator, stalkerware…) y otras amenazas.

- **Actualizar IOCs**: descarga o actualiza la base local.
- **Buscar en el equipo**: muestra en tiempo real cada elemento analizado y lista
  las coincidencias.
- Las descargas solo usan `https`, tienen tiempo y tamaño máximos (50 MB por
  archivo), validan los orígenes del índice de MVT y que el contenido sea STIX2,
  y conservan la versión anterior si algo falla. Cada origen se guarda con un
  nombre único.
- Los hashes STIX (`file:hashes.'SHA-256'`, `MD5`, `SHA-1`) se reconocen y cada
  archivo se lee una sola vez. Los nombres de archivo y de proceso deben
  coincidir exactamente; las rutas y dominios solo se buscan como subcadena si
  tienen al menos 6 caracteres, para evitar falsos positivos.

## Auditoría de archivos

Activa la auditoría de acceso a archivos de Windows (`auditpol` y SACL) y muestra
los eventos 4663 de forma legible. Los scripts de PowerShell que usa (igual que
los de Windows Defender y la limpieza final de la desinstalación) se ejecutan
sin escribirse en disco (`-EncodedCommand`) y reciben los datos por variables de
entorno, de modo que una ruta con comillas no puede alterar el script.

## Cortafuegos de Windows

Administrador sencillo del cortafuegos de Windows (similar a TinyWall):

- **Modos**:
  - *Normal (recomendado)*: bloquea entradas y permite salidas. Solo reactiva las
    reglas que estaban activas antes de usar «Bloquear todo»; **no** activa las
    que Windows trae desactivadas (Escritorio remoto, SMB, WinRM…).
  - *Bloquear todo*: bloquea entradas y salidas y deshabilita temporalmente las
    reglas activas (la lista se guarda la primera vez para poder restaurarla).
  - *Permitir todo (no recomendado)*: permite todo el tráfico sin apagar el
    cortafuegos. Pide confirmación.
- **Programas**: añadir o quitar ejecutables de la lista de excepciones.
- **Puertos**: abrir o cerrar puertos TCP o UDP (solo regla de entrada), listar
  abiertos, cerrados o todos y editarlos.

Los nombres de regla se limpian de caracteres especiales antes de pasarlos a
`netsh`.

## Herramientas de Windows

Novedad de la versión **1.3.0**. La página **Herramientas** reúne utilidades del
propio Windows para que no tengas que abrir una consola de administrador. Arriba,
un resumen con la última limpieza; debajo, cuatro tarjetas. Solo corre una
herramienta a la vez, y cada fila recuerda su último resultado («Última vez: …»)
con **Ver detalles** para leer la salida completa.

- **Liberar espacio**: **Analizar** calcula, sin borrar nada, cuánto ocupa cada
  categoría: temporales de Windows (`%WINDIR%\Temp`), temporales de cada usuario
  (`AppData\Local\Temp` de cada perfil), papelera de reciclaje, caché de Windows
  Update (`SoftwareDistribution\Download`), miniaturas (`thumbcache_*.db`) e
  informes de errores de Windows (WER). Todo queda marcado salvo la papelera.
  **Limpiar seleccionado** pregunta antes de borrar, con la cantidad aproximada
  (la real puede variar), y se puede cancelar entre un archivo y el siguiente.
  Los archivos en uso se saltan, y en los temporales (de Windows y de los
  usuarios) se conservan los archivos y carpetas creados o modificados en las
  últimas 24 horas, que pueden ser de una instalación en curso. Para borrar la
  caché de Update se detiene Windows Update y después se vuelve a arrancar.
- **Reparación de Windows**: **Comprobar archivos del sistema** (`sfc /scannow`)
  y **Reparar la imagen de Windows** (`DISM /Online /Cleanup-Image
  /RestoreHealth`), con su porcentaje. Si SFC no puede reparar algo, propone
  ejecutar DISM y volver a comprobar.
- **Disco**: eliges la unidad (con su tipo, SSD o HDD, si Windows lo sabe).
  **Comprobar errores** (`chkdsk X: /scan`, solo NTFS) busca errores sin dejar
  de usar la unidad; si hay algo que reparar sin conexión, aparece **Reparar al
  reiniciar** (`fsutil dirty set X:`), que pregunta antes. **Optimizar unidad**
  (`defrag X: /O`) desfragmenta los discos duros y envía TRIM a los SSD. Cada
  unidad muestra su propio resultado.
- **Red**: **Vaciar caché DNS** (`ipconfig /flushdns`) y **Restablecer Winsock**
  (`netsh winsock reset`, pregunta antes; luego hay que reiniciar).

SFC, DISM, chkdsk y la optimización no ocupan ClamGuard: puedes seguir usándolo
y cancelarlos (Escape pregunta antes). Si sales con uno en marcha, ClamGuard
pregunta y lo termina. Los comandos se ejecutan desde `System32` con su ruta
completa, sin consola y sin ventana.

**La limpieza nunca toca tus archivos personales ni los datos de ClamGuard**:
solo trabaja dentro de las carpetas de las categorías anteriores, nunca entra en
la carpeta de datos de ClamGuard (`%ProgramData%\ClamGuard`) ni en nada cuyo nombre
empiece por «ClamGuard», y no sigue uniones ni enlaces simbólicos. Cada carpeta y
archivo se abre sin seguir puntos de reanálisis y se comprueba que su ruta real
está dentro de la categoría antes de borrarlo con ese mismo identificador; las
carpetas que recorre quedan bloqueadas contra cambios de nombre mientras tanto.
Lo que no supera esas comprobaciones se salta.

## Configuración avanzada

En **Ajustes → Protección avanzada**:

- **Detección de PUA**: detecta aplicaciones potencialmente no deseadas
  (adware, mineros…). Puede dar más falsos positivos.
- **Protección anti-ransomware**: ver [su sección](#protección-anti-ransomware).
- **Análisis programado**: el servicio residente ejecuta un análisis rápido el
  día y la hora elegidos (o todos los días). Si el equipo estaba apagado, lo hace
  en las 6 horas siguientes.
- **Exclusiones**: carpetas y extensiones que no se analizan.
- **Firmas adicionales**: URL `https` de bases de firmas de terceros que
  freshclam descarga junto a las oficiales, e importación de archivos de firmas o
  reglas **YARA** (`.ndb`, `.hdb`, `.ldb`, `.yar`, `.yara`, `.ign2`…).
- **Residente y cuarentena**: vigilar las carpetas de todos los usuarios del
  equipo (activado por defecto), motor con pocos privilegios (recomendado),
  arranque con Windows (siempre activado), hilos de análisis, días y espacio
  máximo de la cuarentena y la lista de **Archivos marcados como seguros**
  (botón **Ver**).

En **Ajustes → General** se ajustan además la carpeta de ClamAV, el
análisis en tiempo real, el análisis de unidades USB, el tamaño máximo de archivo
que se analiza, cada cuánto se comprueban las firmas, el puerto local de `clamd`
la acción ante una amenaza, el idioma y la entrada «Analizar con ClamGuard» del
menú contextual del Explorador (archivos, carpetas y unidades).

## Idioma

ClamGuard está en español y en inglés. El idioma se elige en **Ajustes →
General → Idioma / Language** y se aplica al reiniciar la aplicación.

Las traducciones están en `lang\en.json` (se incrustan en el ejecutable al
compilar) como pares `"texto original en español": "traducción"`. La interfaz se
traduce automáticamente: ventanas, menús, mensajes y el registro de actividad en
pantalla. Las frases compuestas se traducen por partes (solo fragmentos de
varias palabras, para no alterar rutas) y los textos cuyo orden cambia entre
idiomas usan plantillas como `L10n.T("hace {0} min", n)`. Los registros en disco
se mantienen en español. Para añadir un idioma, crea `lang\<código>.json` con el
mismo formato.

## Desinstalación

ClamGuard incluye una desinstalación completa. Formas de iniciarla:

1. Desde la aplicación: **Ajustes → Mantenimiento → Desinstalar ClamGuard
   por completo…**.
2. Desde la línea de comandos o el acceso directo: `ClamGuard.exe --uninstall`.
3. Desde Windows: **Configuración → Aplicaciones → Aplicaciones instaladas →
   ClamGuard → Desinstalar** (ClamGuard se registra ahí en cada arranque).

En la ventana de desinstalación puedes elegir qué eliminar:

- **Servicio residente**: se detiene y se quita el arranque automático. Es
  obligatorio.
- **Motor ClamAV**: se desinstala con su instalador oficial MSI. Si no se
  encuentra un instalador registrado y ClamAV está dentro de la carpeta de datos,
  se borra con ella; si está en otra ruta, no se toca para no eliminar una
  instalación ajena.
- **DNS**: si la protección DNS estaba activa, se restaura el DNS anterior de
  los adaptadores (ver [Protección DNS](#protección-dns)).
- **Registros, firmas, configuración y descargas**: se borra el contenido de
  `%ProgramData%\ClamGuard`, salvo la cuarentena si la conservas.
- **Cuarentena**: se borran los archivos cifrados de forma **permanente**. Si
  necesitas conservarlos, restáuralos antes.
- **Archivos del programa**: `ClamGuard.exe`, `README.md` y el paquete ZIP. Un
  proceso auxiliar elimina lo que siga en uso después de cerrar la aplicación.

Además, siempre se retiran las exclusiones de Windows Defender que añadió
ClamGuard (y se reactiva Defender si una versión anterior lo dejó en pausa) y los
archivos trampa anti-ransomware. Si eliminas los archivos del programa, también
se quitan el registro en Aplicaciones instaladas, el acceso directo del menú
Inicio, el menú contextual y las tareas de arranque con Windows.

**Advertencias:**

- La cuarentena puede contener malware real. Revísala antes de borrarla.
- Si ClamAV ya estaba instalado antes de usar ClamGuard, la desinstalación
  completa también lo desinstalará si marcas el motor.
- Algunos archivos pueden estar en uso (por ejemplo, el registro). El proceso
  auxiliar los elimina tras cerrar ClamGuard; si algo queda, bórralo a mano o
  reinicia Windows.
- Si ejecutas ClamGuard desde una carpeta de desarrollo (con `src` o
  `build.ps1`), los archivos del programa no se borran automáticamente para no
  perder el proyecto.

## Datos y configuración

ClamGuard guarda sus datos en `%ProgramData%\ClamGuard`. Solo SYSTEM y
Administradores tienen acceso a esta carpeta. El programa está en
`Archivos de programa\ClamGuard`.

| Ruta | Contenido |
| --- | --- |
| `settings.json` | Configuración de la interfaz y del residente. |
| `state.json` | Último análisis, última actualización, última amenaza, estado del motor y de la actualización diaria. |
| `defender-state.json` | Marca de pausa de Windows Defender de versiones anteriores (se elimina al reactivarlo). |
| `allowlist.txt` | Archivos marcados como seguros (SHA-256). |
| `firewall-state.txt` | Reglas activas guardadas al usar «Bloquear todo». |
| `tools.json` | Último resultado de cada herramienta de la página Herramientas. |
| `startup-events.json` | Últimas 200 novedades del arranque de Windows (las escribe el servicio y las lee la interfaz). |
| `startup-baseline.json` | Entradas del arranque ya vistas. Si se pierde o se daña, se vuelve a tomar la foto sin avisar. |
| `logs\clamguard.log` | Registro de la interfaz. |
| `logs\resident.log` | Registro del servicio residente. |
| `logs\msi-install.log` | Registro de la instalación del MSI de ClamAV. |
| `engine\clamd.log` | Registro del motor `clamd`. |
| `engine\tmp\` | Archivos temporales del motor. |
| `db\` | Base de firmas de ClamAV y firmas o reglas YARA importadas. |
| `quarantine\` | Archivos cifrados en cuarentena y sus metadatos. |
| `history\threats.csv` | Historial de amenazas. |
| `iocs\` | Indicadores de compromiso descargados. |
| `downloads\` | Instalador MSI y actualizaciones descargadas. |
| `temp\` | Listas de archivos de los análisis. |
| `locks\` | Candados entre la interfaz y el servicio. |

Para pruebas se puede cambiar la carpeta de datos con la variable de entorno
`CLAMGUARD_DATA`, **solo con la compilación de prueba** (`ClamGuard.Test.exe`) o
sin privilegios. La versión normal la ignora: cualquier programa del usuario
puede definir variables de entorno y así desviar ClamGuard a una carpeta suya.

```powershell
$env:CLAMGUARD_DATA = 'D:\ClamGuardData'
.\dist\ClamGuard.Test.exe --no-elevate
```

## Seguridad

- **Instalador de ClamAV**: el MSI se descarga solo de las versiones oficiales de
  `Cisco-Talos/clamav` en GitHub, con tamaño máximo. Si la API no está
  disponible se usa una versión de referencia fijada con su hash SHA-256. El
  hash se verifica antes de ejecutarlo. Si el MSI tiene firma Authenticode, debe
  ser válida y de Cisco; si no la tiene, se confía en el SHA-256 y se registra.
- **Motor `clamd`**: escucha solo en `127.0.0.1` (puerto 3310 por defecto) y no
  se expone a la red. Se ejecuta con la cuenta **LocalService** (pocos
  privilegios), solo puede leer las firmas y escribir en `engine\`, y recibe el
  contenido de los archivos por la conexión local, así que no lee archivos de
  usuarios. Si no puede arrancar así, se usa SYSTEM y se avisa. La orden
  `SHUTDOWN` se desactiva (ClamAV 1.5 o posterior) para que otros programas no
  puedan apagarlo. Antes de enviarle archivos, ClamGuard comprueba que el
  proceso que escucha en el puerto es el `clamd.exe` de la instalación de
  confianza.
- **Cuarentena**: AES-256-CBC + HMAC-SHA256 con claves distintas para cifrar y
  autenticar (derivadas de una clave protegida con DPAPI de equipo), sin copias
  duplicadas, con caducidad y espacio máximo configurables.
- **Servicio como `LocalSystem`**, siempre desde `Archivos de programa\ClamGuard`.
  Por eso:
  - Si la carpeta de datos (o algo dentro) la creó un usuario sin privilegios
    antes que ClamGuard, se aparta a `ClamGuard.untrusted-…`; se eliminan los
    enlaces y uniones y se restablecen los permisos.
  - Solo se acepta ClamAV en una carpeta que únicamente puedan modificar SYSTEM,
    Administradores o TrustedInstaller (también sus DLL y carpetas superiores).
  - La cuarentena y el borrado abren el archivo una sola vez, comprueban que su
    ruta real no pasa por uniones ni enlaces simbólicos y lo cifran y borran a
    través del mismo identificador. No se programa el borrado al reiniciar.
  - Al restaurar, toda la cadena de carpetas de destino queda bloqueada mientras
    se escribe, y no se restaura en Windows, ProgramData, carpetas de inicio
    ni en las carpetas de ClamGuard y ClamAV. En Archivos de programa, solo si
    el archivo descifrado tiene una firma Authenticode válida.
  - Los candados entre la interfaz y el servicio son archivos dentro de la
    carpeta protegida, no mutex globales que cualquier programa podría tomar.
- **Procesos externos**: las herramientas del sistema (`cmd`, `powershell`,
  `msiexec`, `auditpol`, `ipconfig`…) se lanzan con su ruta completa de
  `System32`, nunca desde la carpeta de ClamGuard; los scripts de PowerShell no
  se escriben en disco y las DLL solo se cargan desde `System32`.
- **Actualizaciones de ClamGuard**: solo del repositorio configurado, firmadas
  con la clave del proyecto y verificadas con SHA-256. Los enlaces web se abren
  sin privilegios de administrador.
- **Arranque con Windows**: el XML de la tarea programada se escribe en la
  carpeta de instalación (solo administradores), nunca en `%TEMP%`.

## Limitaciones

- La protección residente se basa en `FileSystemWatcher`, no en un minifiltro del
  kernel. No bloquea un archivo antes de que se ejecute: lo analiza al crearse o
  modificarse. No sustituye a una suite antivirus completa.
- No hay protección de correo, navegación web ni memoria en tiempo real. La
  vigilancia del arranque comprueba cada 30 segundos: no impide que una entrada
  nueva se ejecute antes de revisarla. El análisis al arrancar un programa tampoco
  es previo: el programa llega a ejecutarse 1 o 2 segundos antes de cortarse. El
  corte no actúa sobre procesos protegidos (sistema, Microsoft, ClamGuard y ClamAV,
  archivos permitidos) ni sobre programas firmados con una detección solo
  heurística, y la protección DNS no sirve si el navegador o una VPN usan su propio
  DNS.
- El análisis puede consumir CPU y disco, sobre todo la primera vez que se cargan
  las firmas.
- ClamAV puede producir falsos positivos. Revisa siempre la cuarentena antes de
  eliminar archivos importantes.

## Solución de problemas

- Revisa `%ProgramData%\ClamGuard\logs\clamguard.log` y `resident.log`.
- Si falla la instalación de ClamAV, revisa `logs\msi-install.log`.
- Si el residente no arranca, comprueba que el servicio `ClamGuardResident`
  existe y que el puerto configurado no está ocupado.
- Si Windows Defender bloquea un archivo de prueba (por ejemplo, EICAR), no es un
  fallo de ClamGuard: Defender intercepta el archivo antes de que ClamAV lo vea.
- Si ClamGuard no aparece en la bandeja al iniciar sesión, ábrelo una vez desde
  el menú Inicio: así vuelve a registrar la tarea `ClamGuard Bandeja (<SID>)`.
- Para probar sin UAC, usa una compilación `-Test` y define
  `CLAMGUARD_NO_ELEVATE=1`. Así no se pueden instalar el servicio ni el MSI.

## Compilación y pruebas

El proyecto usa C# para .NET Framework 4.8 y se compila con el `csc.exe` incluido
en Windows, sin instalar el SDK:

```powershell
cd ClamGuard
.\build.ps1          # genera dist\ClamGuard.exe con manifiesto UAC, el ZIP y SHA256SUMS.txt
.\build.ps1 -Test    # genera dist\ClamGuard.Test.exe sin manifiesto (pruebas)
```

La compilación final verifica que el ejecutable contenga `requireAdministrator`;
si falta, el script falla. El paquete resultante es
`dist\ClamGuard-<versión>-win.zip`, junto con `dist\SHA256SUMS.txt`.

La versión se define en un único sitio, `AppPaths.ProductVersion`
(`src\AppPaths.cs`); `AssemblyVersion` y `AssemblyFileVersion` se derivan de
ella. Se usa para no sustituir una copia instalada más reciente por una más
antigua.

### Capturas de la interfaz

```powershell
.\tools\ui-shots.ps1                 # PNG en dist\shots\
.\tools\ui-shots.ps1 -Out C:\capturas
```

Compila `dist\ClamGuard.Shots.Test.exe` (todo `src\*.cs` más
`tools\UiShots.cs`) y lo ejecuta con una carpeta de datos temporal y
`CLAMGUARD_NO_ELEVATE=1`. No pide permisos de administrador ni instala, despliega
o arranca nada: la ventana se crea sin su trabajo de arranque. Guarda todas las
páginas del menú lateral (Panel; Ajustes arriba, en Carpetas, Protección
avanzada, Mantenimiento y con cambios sin guardar; Cortafuegos, Cuarentena, IOC,
Auditoría, Historial, Herramientas y Acerca de en varios estados, con datos de
ejemplo) en
español e inglés, a escala 1.0 y 1.5 (`Form.Scale`, aproximada) y
con el DPI real de la pantalla (`-dpi<ppp>`, la referencia para revisar el
escalado). `dist\` no se sube al repositorio.

### Pruebas automáticas

```powershell
.\build.ps1 -Test
.\tools\test.ps1     # devuelve código 0 si todo pasa
```

Unas 1100 comprobaciones cargan `dist\ClamGuard.Test.exe` en un proceso aparte,
con una carpeta de datos temporal, sin permisos de administrador, sin ClamAV
instalado y sin red: carpetas de confianza, ataques con uniones (*junctions*)
contra la cuarentena y el borrado, detección de un programa que suplanta a
`clamd`, validación de URL, migración de la configuración, exclusiones, análisis
programados, historial CSV/HTML, instalación, cuarentena, lista de seguros,
candados, auditoría, firmas digitales, actualización diaria, carpetas vigiladas,
unidades USB, arranque de Windows (con fuentes falsas, sin tocar el registro, las
tareas ni los servicios reales) y traducción.

### Integración continua

El workflow `.github/workflows/build.yml` (con las acciones fijadas por su commit)
compila, ejecuta las pruebas y publica el paquete como artefacto en cada cambio
en `main` y en cada *pull request*. Al publicar una etiqueta `vX.Y.Z` crea la
versión en GitHub con el ZIP y `SHA256SUMS.txt`. La firma `SHA256SUMS.txt.sig`
no la genera el workflow: se crea y se sube a mano con
`tools\sign-release.ps1` (ver [Firma de las versiones](#firma-de-las-versiones)).

## Firma de código y SmartScreen

El ejecutable no tiene firma Authenticode. Windows SmartScreen puede mostrar una
advertencia al descargarlo o ejecutarlo por primera vez. Para distribuirlo de
forma pública, firma `ClamGuard.exe` con un certificado de firma de código y
conserva el manifiesto UAC. (Esto es independiente de la firma RSA de las
versiones, que solo usa la actualización automática.)

## Créditos y licencia

- **Creado por:** David Casas M
- **Continuado por:** Christiam, con una readaptación más completa sobre la base
  de David Casas, con funciones nuevas y mejoradas, y con Windows Defender y
  ClamGuard funcionando juntos para reforzar la seguridad (también en **Acerca
  de**).
- **GitHub:** [davidcasascompetenciadigital-prog](https://github.com/davidcasascompetenciadigital-prog)
- **YouTube:** Competencia_Digital
- **Twitch:** davidcasasm
- **Licencia:** Creative Commons Compartir-Igual-Mención
- **Software GRATUITO, sin garantía ni soporte adicional.**

ClamAV y freshclam son proyectos de Cisco Talos y se distribuyen bajo su propia
licencia. ClamGuard no incluye el motor ni las firmas: los descarga desde las
fuentes oficiales.
