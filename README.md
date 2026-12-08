# ClamGuard
![Captura del proyecto](captura-clamguard.png)
ClamGuard es una interfaz gráfica gratuita para Windows que envuelve el motor
antivirus libre **ClamAV** y su actualizador **freshclam**. Incluye análisis bajo
demanda y una protección residente que analiza en segundo plano los archivos
nuevos o modificados de las carpetas configuradas.

ClamGuard **no incluye** el motor ni las firmas de ClamAV: en la primera ejecución
descarga el instalador oficial de Cisco Talos desde GitHub, verifica su huella
SHA-256 y lo instala de forma silenciosa. Después descarga las firmas de virus.

## Requisitos

- Windows 10 u 11 (x64 o ARM64).
- .NET Framework 4.8 (incluido en Windows 10/11 actualizados).
- Conexión a Internet para la primera instalación y para actualizar firmas.
- **Permisos de administrador (UAC)**.

## UAC y permisos

Instalar ClamAV, escribir en `%ProgramData%` y registrar el servicio residente
requieren privilegios de administrador. Por eso:

- `ClamGuard.exe` incluye un manifiesto con `requireAdministrator`; Windows
  mostrará el aviso de **Control de cuentas de usuario (UAC)** al abrirlo.
- Además, si el proceso arranca sin privilegios (por ejemplo, una compilación de
  prueba sin manifiesto), ClamGuard se relanza a sí mismo con el verbo `runas`
  para solicitar UAC antes de continuar.
- Si rechazas el aviso de UAC, la aplicación no podrá instalar ClamAV ni activar
  la protección residente y se cerrará.

Acepta el aviso de UAC para que la instalación funcione correctamente. La
variable `CLAMGUARD_NO_ELEVATE=1` y el argumento `--no-elevate` existen **solo
para pruebas automatizadas** y desactivan esta comprobación; no los uses en un
equipo real.

## Uso

1. Ejecuta `ClamGuard.exe` y acepta el aviso de UAC.
2. Pulsa **Instalar ClamAV** en el aviso superior. ClamGuard descarga el MSI
   oficial (unos 220 MB), comprueba su SHA-256, lo instala y descarga las firmas
   (varios cientos de MB). Puede tardar varios minutos.
3. **Análisis rápido**: analiza las carpetas habituales (Escritorio, Descargas,
   Documentos, temporal y carpeta de inicio). También puedes elegir otra carpeta.
4. **Instalar residente**: copia ClamGuard a `Archivos de programa\ClamGuard`,
   crea un acceso directo en el menú Inicio y registra el servicio
   `ClamGuardResident`, que arranca con Windows y vigila las carpetas
   configuradas. El servicio se ejecuta como `LocalSystem`, así que siempre usa
   la copia de Archivos de programa (que solo pueden modificar los
   administradores) y nunca el `.exe` que hayas abierto desde Descargas o el
   Escritorio. Si tenías el residente instalado con una versión anterior,
   ClamGuard lo traslada automáticamente al abrirse.
5. **Comprobar y actualizar**: ejecuta `freshclam`, recarga las firmas en `clamd`
   y muestra la fecha y el tamaño de la base de datos.

Mientras el residente está activo, ClamGuard muestra un icono en el **área de
notificación** (bandeja del sistema) con un punto verde. El menú del icono
permite abrir la ventana, iniciar un análisis rápido, activar o detener el
residente y salir. Si cierras la ventana con la protección residente activa,
ClamGuard se oculta en la bandeja. **Salir de ClamGuard** cierra la interfaz pero
mantiene la protección (el residente es un servicio de Windows); también puedes
elegir detenerla al salir. El punto verde solo aparece si la protección funciona
de verdad: análisis en tiempo real activado y motor respondiendo. La ventana no
impide apagar ni cerrar sesión. Puedes hacer que el icono aparezca al iniciar
sesión en Configuración → Protección avanzada.

Si se detecta una amenaza, ClamGuard muestra un diálogo para poner el archivo en
cuarentena o eliminarlo. La cuarentena guarda una copia cifrada y permite
restaurarla si se trata de un falso positivo.

## Convivencia con Windows Defender

ClamGuard está pensado para **funcionar junto a Windows Defender**, no para
sustituirlo: los dos protegen a la vez y ClamGuard **nunca pausa ni desactiva
Defender**. Defender bloquea los archivos antes de que se ejecuten; ClamGuard
añade una segunda opinión con las firmas de ClamAV.

Para que no se estorben, cuando arranca el servicio residente ClamGuard:

1. Añade **exclusiones** en Windows Defender solo para lo imprescindible:
   - sus carpetas internas: firmas (`db`), motor (`engine`), temporales (`temp`),
     cuarentena cifrada (`quarantine`) e IOC (`iocs`);
   - los programas `clamd.exe`, `clamscan.exe`, `clamdscan.exe` y `freshclam.exe`
     de ClamAV y el `ClamGuard.exe` instalado en *Archivos de programa*, para que
     Defender no vuelva a analizar lo que ClamGuard ya está analizando.

   **No** se excluyen la carpeta de descargas ni la del programa: ahí llegan
   ejecutables que Defender debe revisar. Las exclusiones más amplias de versiones
   anteriores (toda la carpeta de datos, la de ClamAV o la de ClamGuard) se
   retiran. Las exclusiones se aplican por WMI, sin PowerShell oculto, y la
   desinstalación las retira todas.
2. Si una **versión anterior** de ClamGuard dejó Defender en pausa (la opción
   «Pausar Windows Defender» ya no existe), lo **reactiva** y borra la marca
   `defender-state.json`. La interfaz hace lo mismo al arrancar si el servicio
   no está en marcha.

Además, ClamGuard **no toca nunca los archivos de Defender**: no analiza, no pone
en cuarentena ni borra nada de sus carpetas (definiciones, cuarentena, historial).
Si Defender bloquea o elimina un archivo antes que ClamGuard, se registra como
«gestionado por Windows Defender» en el historial en lugar de como error. El
anti-ransomware tampoco corta nunca a Defender ni cuenta su escritura en disco al
buscar al culpable.

ClamGuard no se registra como antivirus en el Centro de seguridad de Windows, así
que Windows nunca apaga Defender por tenerlo instalado.

## Datos y configuración

De forma predeterminada, ClamGuard guarda todo en `%ProgramData%\ClamGuard`. Solo
SYSTEM y Administradores tienen acceso a esta carpeta.

| Ruta | Contenido |
| --- | --- |
| `settings.json` | Configuración de la interfaz y del residente. |
| `state.json` | Último análisis, última actualización, última amenaza y estado del motor. |
| `defender-state.json` | Marca de pausa de Windows Defender de versiones anteriores (se elimina al reactivarlo). |
| `allowlist.txt` | Archivos marcados como seguros (SHA-256). |
| `firewall-state.txt` | Reglas activas guardadas al usar «Bloquear todo». |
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

El programa se instala en `Archivos de programa\ClamGuard` en el primer arranque.

Para pruebas se puede cambiar la carpeta de datos con la variable de entorno
`CLAMGUARD_DATA`, **solo con la compilación de prueba** (`ClamGuard.Test.exe`) o
sin privilegios. La versión normal la ignora: cualquier programa del usuario puede
definir variables de entorno y así desviar ClamGuard a una carpeta suya.

```powershell
$env:CLAMGUARD_DATA = 'D:\ClamGuardData'
.\dist\ClamGuard.Test.exe --no-elevate
```

## Seguridad

- El MSI de ClamAV se descarga únicamente desde las versiones oficiales de
  `Cisco-Talos/clamav` en GitHub, con tamaño máximo. Si la API no está disponible
  se usa una versión de referencia fijada con su hash SHA-256.
- El hash del instalador se verifica antes de ejecutarlo. Si el MSI tiene firma
  digital Authenticode, debe ser válida y de Cisco; si no la tiene, se confía en
  el SHA-256 y se registra.
- `clamd` escucha solo en `127.0.0.1` (puerto 3310 por defecto) y no se expone a
  la red. Se ejecuta con la cuenta **LocalService** (pocos privilegios) y solo
  puede leer las firmas y escribir en `engine\`; recibe el contenido de los
  archivos por la red local, así que no lee archivos de usuarios. Si no puede
  arrancar así, se usa SYSTEM y se avisa. La orden `SHUTDOWN` se desactiva
  (ClamAV 1.5 o posterior) para que otros programas no puedan apagarlo.
- Antes de enviar archivos a `clamd`, se comprueba que el proceso que escucha en
  el puerto es el `clamd.exe` de la instalación de confianza.
- La cuarentena usa AES-256-CBC + HMAC-SHA256 con claves distintas para cifrar y
  autenticar (derivadas de una clave protegida con DPAPI de equipo), sin copias
  duplicadas, con caducidad y espacio máximo configurables.
- El servicio residente se ejecuta como `LocalSystem`, siempre desde
  `Archivos de programa\ClamGuard`. Por eso:
  - Si la carpeta de datos (o algo dentro) la creó un usuario sin privilegios
    antes que ClamGuard, se aparta a `ClamGuard.untrusted-…`; se eliminan los
    enlaces y uniones y se restablecen los permisos.
  - Solo se acepta ClamAV en una carpeta que únicamente puedan modificar SYSTEM,
    Administradores o TrustedInstaller (también sus DLL y carpetas superiores).
  - La cuarentena y el borrado abren el archivo una sola vez, comprueban que su
    ruta real no pasa por uniones ni enlaces simbólicos y lo cifran y borran a
    través del mismo identificador. No se programa el borrado al reiniciar.
  - Al restaurar, toda la cadena de carpetas de destino queda bloqueada mientras
    se escribe, y no se restaura en Windows, Archivos de programa, ProgramData,
    carpetas de inicio ni en la carpeta de ClamGuard.
  - Los candados entre la interfaz y el servicio son archivos dentro de la
    carpeta protegida (antes, mutex globales que cualquier programa podía tomar).
  - Las herramientas del sistema se lanzan con su ruta completa de `System32`, los
    scripts de PowerShell no se escriben en disco y las DLL solo se cargan desde
    `System32`.
- Las actualizaciones de ClamGuard solo se aceptan del repositorio configurado, deben
  estar firmadas con la clave del proyecto y se verifican con SHA-256. Los enlaces se abren sin
  privilegios de administrador.

## Limitaciones

- La protección residente se basa en `FileSystemWatcher`, no en un minifiltro del
  kernel. No bloquea un archivo antes de que se ejecute; lo analiza al crearse o
  modificarse. No sustituye a una suite antivirus completa.
- No hay protección de arranque, correo, navegación web ni memoria en tiempo real.
- El análisis puede consumir CPU y disco, especialmente la primera vez que se
  cargan las firmas.
- ClamAV puede producir falsos positivos. Revisa siempre la cuarentena antes de
  eliminar archivos importantes.
- La aplicación se distribuye sin garantías. ClamAV es software libre de Cisco
  Talos bajo su propia licencia; consulta su documentación para más detalles.

## Créditos y licencia

- **Creado por:** David Casas M
- **YouTube:** Competencia_Digital
- **Twitch:** davidcasasm
- **Licencia:** Creative Commons Compartir-Igual-Mención
- **Software GRATUITO, sin garantía ni soporte adicional.**

ClamAV y freshclam son proyectos de Cisco Talos y se distribuyen bajo su propia
licencia. ClamGuard no incluye el motor ni las firmas: los descarga desde las
fuentes oficiales.

## Actualizaciones

Una vez al día, al abrir ClamGuard (también al iniciar sesión, desde la bandeja) y
cuando cambia el día si el equipo sigue encendido, ClamGuard se actualiza solo y
sin ventanas, en este orden:

1. **ClamGuard**: solo si la nueva versión publicada en GitHub Releases está
   **firmada** (ver abajo). Se instala en `Archivos de programa\ClamGuard`, se
   reinicia el residente y la ventana se vuelve a abrir con la versión nueva.
   Una versión que falla al instalarse no se reintenta más de dos veces.
2. **Motor ClamAV**: si hay una versión oficial más nueva, se descarga el MSI, se
   verifica su SHA-256 y se instala en silencio deteniendo el residente mientras dura.
3. **Firmas de virus**: `freshclam`.

Cada paso recuerda su fecha: si uno falla (por ejemplo, sin red) se reintenta a los
15 minutos, a la hora y luego cada 3 horas, sin repetir los que ya salieron bien.
Todo queda anotado en el registro. El enlace «Actualizaciones» de la cabecera sigue
permitiendo comprobarlo a mano.

### Firma de las versiones

Las versiones se aceptan solo del repositorio configurado en
`UpdateChecker.Repo` (`src/UpdateChecker.cs`). Cada versión publica
`SHA256SUMS.txt` y su firma `SHA256SUMS.txt.sig` (RSA 3072, SHA-256, en Base64). La
clave pública está en `src/ReleaseSignature.cs`; la privada nunca va al repositorio.

- Crear la clave (una sola vez): `tools\new-release-key.ps1` la guarda en
  `%USERPROFILE%\.clamguard\release-signing-key.xml`, legible solo por ti, y muestra
  la clave pública que hay que copiar en `ReleaseSignature.PublicKeyXml`.
- Firmar una versión: tras compilar, `tools\sign-release.ps1` genera
  `dist\SHA256SUMS.txt.sig`, que se sube a la versión de GitHub junto al zip y a
  `SHA256SUMS.txt`.

ClamGuard comprueba la firma, que el zip y `ClamGuard.exe` coinciden con las huellas
firmadas, que el ejecutable es ClamGuard y que su versión es la publicada y más nueva.
Si algo falla, no instala nada. Una versión sin firma no se instala sola: solo se ofrece
desde el enlace «Actualizaciones».

## Autor

- **David Casas M**
- GitHub: https://github.com/davidcasascompetenciadigital-prog
- YouTube: Competencia_Digital
- Twitch: davidcasasm

## Compilación

El proyecto usa C# para .NET Framework 4.8 y se compila con el `csc.exe` incluido
en Windows, sin necesidad de instalar el SDK:

```powershell
cd ClamGuard
.\build.ps1          # genera dist\ClamGuard.exe con manifiesto UAC y el ZIP
.\build.ps1 -Test    # genera dist\ClamGuard.Test.exe sin manifiesto (pruebas)
```

La compilación final verifica que el ejecutable contenga la cadena
`requireAdministrator`; si falta, el script falla. El paquete resultante es
`dist\ClamGuard-<versión>-win.zip`.

`AssemblyFileVersion` (en `src\AssemblyInfo.cs`) debe coincidir con
`AppPaths.ProductVersion`: se usa para no sustituir una copia instalada más
reciente por una más antigua.

### Pruebas automáticas

```powershell
.\build.ps1 -Test
.\tools\test.ps1     # devuelve código 0 si todo pasa
```

Las pruebas cargan `dist\ClamGuard.Test.exe` en un proceso aparte, con una
carpeta de datos temporal, y comprueban sin permisos de administrador ni ClamAV
instalado: carpetas de confianza, ataques con uniones (*junctions*) contra la
cuarentena y el borrado, detección de un programa que suplanta a `clamd`,
validación de URL, migración de la configuración, exclusiones, análisis
programados, historial CSV/HTML, instalación, cuarentena v2, lista de seguros,
candados, auditoría, firmas digitales y traducción. El workflow
`.github/workflows/build.yml` (con las acciones fijadas por su commit) compila,
ejecuta las pruebas y publica el paquete en cada cambio y en cada *pull
request*. Al publicar una etiqueta `vX.Y.Z` crea la versión en GitHub con el
paquete y `SHA256SUMS.txt`; ClamGuard verifica esa huella antes de ofrecer la
actualización.

La versión se define en un único sitio: `AppPaths.ProductVersion`.

## Firma de código y SmartScreen

El ejecutable no está firmado. Windows SmartScreen puede mostrar una advertencia
al descargarlo o ejecutarlo por primera vez. Para distribuirlo de forma pública,
firma `ClamGuard.exe` con un certificado de firma de código y conserva el
manifiesto UAC.

## Indicadores de compromiso (IOC)

ClamGuard incluye un módulo para buscar **Indicadores de Compromiso** en el equipo,
descargando bases públicas en formato **STIX2** (repositorios como `mvt-indicators`,
AmnestyTech, etc.) y comparándolas con procesos, archivos, caché DNS y claves de
inicio del registro.

- **Actualizar IOCs**: descarga/actualiza la base local desde internet.
- **Buscar en el equipo**: muestra en tiempo real cada elemento analizado y lista
  las coincidencias.
- Los IOCs cubren spyware (Pegasus, Predator, stalkerware, etc.) y otras amenazas.
- Las descargas solo usan `https`, tienen tiempo y tamaño máximos (50 MB por
  archivo), validan los orígenes del índice de MVT y que el contenido sea STIX2,
  y conservan la versión anterior si algo falla. Cada origen se guarda con un
  nombre único.
- Los hashes STIX (`file:hashes.'SHA-256'`, `MD5`, `SHA-1`) se reconocen
  correctamente y cada archivo se lee una sola vez. Los nombres de archivo y de
  proceso deben coincidir exactamente, y las rutas y dominios solo se buscan como
  subcadena si tienen al menos 6 caracteres, para evitar falsos positivos.

## Auditoría de archivos

Activa la auditoría de acceso a archivos de Windows (`auditpol` y SACL) y muestra
los eventos 4663 de forma legible. Los scripts de PowerShell que usa (igual que
los de Windows Defender y la limpieza final de la desinstalación) se ejecutan
sin escribirse en disco (`-EncodedCommand`) y reciben los datos por variables de
entorno, de modo que una ruta con comillas no puede alterar el script. Todas las
herramientas del sistema (`cmd`, `powershell`, `msiexec`, `auditpol`,
`ipconfig`…) se lanzan con su ruta completa de `System32`, nunca desde la carpeta
de ClamGuard.

## Cortafuegos de Windows

Administrador sencillo del firewall de Windows (similar a TinyWall):

- **Modos**:
  - *Normal (recomendado)*: bloquea entradas y permite salidas. Solo reactiva las
    reglas que estaban activas antes de usar «Bloquear todo»; **no** activa las
    reglas que Windows trae desactivadas (Escritorio remoto, SMB, WinRM…).
  - *Bloquear todo*: bloquea entradas y salidas y deshabilita temporalmente las
    reglas activas (se guarda la lista la primera vez para poder restaurarla).
  - *Permitir todo (no recomendado)*: permite todo el tráfico sin apagar el
    cortafuegos. Pide confirmación.
- **Programas**: añadir/quitar ejecutables de la lista de excepciones.
- **Puertos**: abrir/cerrar puertos TCP o UDP (solo regla de entrada), listar
  abiertos/cerrados/todos y editar.

Los nombres de regla se limpian de caracteres especiales antes de pasarlos a
`netsh`. Requiere permisos de administrador para aplicar cambios.

## Idioma

ClamGuard está en español y en inglés. El idioma se elige en **Configuración →
Protección avanzada → Idioma / Language** y se aplica al reiniciar la aplicación.

Las traducciones están en `lang\en.json` (se incrustan en el ejecutable al
compilar) como pares `"texto original en español": "traducción"`. La interfaz
se traduce automáticamente: ventanas, menús, mensajes y el registro de actividad
en pantalla. Las frases compuestas se traducen por partes (solo fragmentos de
varias palabras, para no alterar rutas) y los textos cuyo orden cambia entre
idiomas usan plantillas como `L10n.T("hace {0} min", n)`. Los registros en disco
se mantienen en español. Para añadir un idioma, crea `lang\<código>.json` con el
mismo formato.

## Protección avanzada

En **Configuración → Protección avanzada**:

- **Detección de PUA**: detecta aplicaciones potencialmente no deseadas
  (adware, mineros…). Puede dar más falsos positivos.
- **Análisis programado**: el servicio residente ejecuta un análisis rápido el
  día y la hora elegidos (o todos los días). Si el equipo estaba apagado, lo hace
  en las 6 horas siguientes.
- **Exclusiones**: carpetas y extensiones que no se analizan.
- **Firmas adicionales**: URL `https` de bases de firmas de terceros que
  freshclam descarga junto a las oficiales, e importación de archivos de firmas o
  reglas **YARA** (`.ndb`, `.hdb`, `.ldb`, `.yar`, `.yara`, `.ign2`…).
- **Menú contextual**: añade «Analizar con ClamGuard» al Explorador para
  archivos, carpetas y unidades. Si ClamGuard ya está abierto, el análisis se
  hace en esa ventana.
- **Residente y cuarentena**: vigilar las carpetas de todos los usuarios del
  equipo (activado por defecto), motor con pocos privilegios (recomendado), hilos
  de análisis, días y espacio máximo de la cuarentena y la lista de **archivos
  marcados como seguros**.
- **Arranque con Windows**: ClamGuard se inicia siempre solo al iniciar sesión,
  minimizado en la bandeja y sin aviso de UAC. Lo hace el mismo `ClamGuard.exe`
  instalado en Archivos de programa (con `--tray`), mediante la tarea programada
  «ClamGuard Bandeja», que se vuelve a registrar cada vez que se abre.

El residente analiza con varios hilos, recuerda los archivos limpios hasta que
cambian las firmas, reintenta los archivos bloqueados y, si pierde eventos (por
ejemplo, al copiar miles de archivos de golpe), analiza la carpeta completa en
lugar de descartarlos. Las detecciones heurísticas y PUA nunca se borran
automáticamente, solo se ponen en cuarentena, y los archivos que superan los
límites de análisis no se tratan como amenaza.

Al restaurar un archivo de la cuarentena puedes **marcarlo como seguro** para
que no vuelva a detectarse.

Además, en la ventana principal:

- **Analizar memoria**: analiza los procesos en ejecución y sus módulos
  (`clamscan --memory`). No termina procesos; muestra lo encontrado.
- **Historial de amenazas**: todas las detecciones, cuarentenas y borrados, con
  exportación a **CSV** o **HTML** y consulta opcional del hash en VirusTotal
  (solo se envía la huella, y solo si lo pides).
- **Autodiagnóstico**: comprueba permisos, instalación de ClamAV, firmas,
  servicio, motor (con prueba EICAR opcional), Defender y cortafuegos.
- **Avisos en la bandeja** cuando el servicio residente detecta una amenaza.

ClamGuard incluye una desinstalación completa que elimina el programa, el motor
ClamAV, el servicio residente, las firmas, los registros, la configuración, las
descargas y la cuarentena.

Formas de iniciarla:

1. Desde la aplicación: **Configuración → Mantenimiento → Desinstalar ClamGuard
   por completo…**.
2. Desde la línea de comandos o el acceso directo: `ClamGuard.exe --uninstall`.
3. Desde Windows: **Configuración → Aplicaciones → Aplicaciones instaladas →
   ClamGuard → Desinstalar** (ClamGuard se registra ahí en cada arranque).

En la ventana de desinstalación puedes elegir qué eliminar:

- **Servicio residente**: se detiene y se quita el arranque automático (siempre
  se elimina cuando se borra el motor, los datos, la cuarentena o el programa).
- **Motor ClamAV**: se desinstala con su instalador oficial MSI. Si no se
  encuentra un instalador registrado y ClamAV está dentro de la carpeta de datos,
  se borra con ella; si está en otra ruta, no se toca para no eliminar una
  instalación ajena.
- **Registros, firmas, configuración y descargas**: se borra el contenido de
  `%ProgramData%\ClamGuard` salvo la cuarentena si la conservas.
- **Cuarentena**: se borran los archivos cifrados de forma **permanente**. Si
  necesitas conservarlos, restáuralos antes de continuar.
- **Archivos del programa**: `ClamGuard.exe`, `README.md`, el paquete ZIP y un
  proceso auxiliar que elimina lo que esté en uso después de cerrar la
  aplicación.

También se reactiva Windows Defender si una versión anterior lo dejó en pausa y se retiran las
exclusiones que ClamGuard añadió.

**Advertencias:**

- La cuarentena puede contener malware real. Revísala antes de borrarla.
- Si ClamAV ya estaba instalado antes de usar ClamGuard, la desinstalación
  completa también lo desinstalará.
- Algunos archivos pueden estar en uso (por ejemplo, el registro). El proceso
  auxiliar los elimina tras cerrar ClamGuard; si algo queda, bórralo
  manualmente o reinicia Windows.
- Si ejecutas ClamGuard desde una carpeta de desarrollo (con `src` o
  `build.ps1`), los archivos del programa no se borran automáticamente para no
  perder el proyecto.

El servicio residente arranca automáticamente con Windows cuando está instalado,
así que la protección se mantiene tras reiniciar el equipo.

## Protección anti-ransomware

El servicio residente coloca **archivos trampa** ocultos en cada carpeta vigilada
(excepto la carpeta temporal): `!!!ClamGuard-no-tocar-<NOMBRE-EQUIPO>-<xxxx>.docx` y
`~~~ClamGuard-no-tocar-<NOMBRE-EQUIPO>-<xxxx>.xlsx`, donde `<xxxx>` son cuatro
caracteres propios de cada equipo. Llevan el nombre del equipo para que se
distingan de cualquier otro archivo, y el sufijo para que dos equipos con el mismo
nombre que comparten una carpeta sincronizada no se pisen las trampas. Su
contenido depende solo del equipo y de la ruta: si una copia de seguridad o la
sincronización devuelven una trampa antigua, sigue contando como intacta.
Un ransomware que recorre las carpetas cifrando todo lo que encuentra los toca
casi seguro, y eso lo delata.
Funciona con vigilantes de carpetas propios, así que sigue activo aunque el motor
(clamd) esté caído.

Qué ocurre cuando una trampa se modifica o se renombra (o se borra en medio de
mucha otra actividad en disco):

- ClamGuard busca el programa responsable (primero con el Administrador de
  reinicio de Windows y, si no basta, el proceso que más escribe en disco).
- Si el programa **no es de confianza** lo corta y manda su ejecutable a
  cuarentena. No es de confianza si no está en `C:\Windows` (salvo subcarpetas
  donde un usuario puede escribir, como `Windows\Temp`), ni en Program Files, no
  tiene firma digital válida, no es ClamGuard, ClamAV, el Explorador ni OneDrive y
  no está en la lista de archivos marcados como seguros.
- Si el responsable es de confianza, solo se muestra un **aviso**.
- Aviso adicional por ráfaga: 20 archivos que cambian de extensión en 10 segundos
  dentro de una misma carpeta.
- Si una trampa se borra, ClamGuard espera unos 10 segundos: si en los 10 s
  anteriores y posteriores al borrado cambian o se renombran al menos 5 archivos
  distintos de esa carpeta, da la alarma; si no, o si la trampa se envió a la
  Papelera, la vuelve a crear en silencio.

Las detecciones aparecen con los nombres `Heuristics.ClamGuard.Ransomware.Canary`,
`.Suspected` y `.Burst`. El desinstalador elimina las trampas.

**Acceso controlado a carpetas de Windows:** si está activado, Windows impide que
ClamGuard cree las trampas en las carpetas protegidas (Documentos, Escritorio...).
Añade `ClamGuard.exe` a las aplicaciones permitidas en *Seguridad de Windows →
Protección antivirus y contra amenazas → Protección contra ransomware → Permitir
una aplicación a través del acceso controlado a carpetas*. Mientras no se pueda,
ClamGuard lo vuelve a intentar al cabo de 1 h, luego de 6 h y después cada 24 h, con
un solo aviso en el registro por intento.

Lo que **no** hace: no impide que se cifren los primeros archivos antes de que se
toque una trampa, y no restaura nada de lo cifrado. Como recuperación, usa el
historial de versiones de OneDrive o copias de seguridad que estén fuera del
equipo.

Se desactiva en **Configuración → Protección avanzada** (casilla «Protección
anti-ransomware»). Al desactivarla se borran las trampas y el vigilante se
detiene.

## Solución de problemas

- Revisa `%ProgramData%\ClamGuard\logs\clamguard.log` y `resident.log`.
- Si falla la instalación, revisa `logs\msi-install.log`.
- Si el residente no arranca, comprueba que el servicio `ClamGuardResident`
  existe y que el puerto configurado no esté ocupado.
- Si Windows Defender bloquea un archivo de prueba (por ejemplo, EICAR), no es un
  fallo de ClamGuard: Defender intercepta el archivo antes de que ClamAV lo vea.
- Para probar sin UAC, usa una compilación `-Test` y define
  `CLAMGUARD_NO_ELEVATE=1`. Esto no permite instalar el servicio ni el MSI.
