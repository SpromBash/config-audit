# CLAUDE.md — config-audit

Instrucciones permanentes para Claude Code al trabajar en este repositorio.

## Qué es este repo
`config-audit`: herramienta de línea de comandos en Python que revisa la
configuración de seguridad de un objetivo **autorizado** y señala cada fallo con
su severidad y cómo corregirlo: cabeceras HTTP de seguridad, configuración TLS
(protocolos, cifrados, certificado) y, en local, permisos inseguros en Linux.
**Solo lee y reporta; nunca modifica nada.** Exporta también el contrato
`pentest-report/finding@1` para que `pentest-report import` lo lea.

Se desarrolla en Windows y se usa en Kali/Parrot (nmap opcional para TLS; la
auditoría local es para Linux).

## Ámbito ético (innegociable)
- HTTP y TLS solo contra objetivos **autorizados**: el objetivo debe estar en
  `scope` o pasarse `--authorized`. Sin eso no se envía ni un byte.
- **Solo lectura**: HTTP solo `GET`/`HEAD` al origen indicado, sin seguir
  redirecciones a otros hosts y con presupuesto de peticiones; TLS solo
  handshakes, con límite; la auditoría local solo hace `lstat` y lecturas, sin
  seguir symlinks, y **nunca** escribe, cambia permisos ni borra.
- Nada de explotación, fuerza bruta, evasión de defensas ni DoS.
- Lo que no se pudo comprobar se reporta como "no comprobado", nunca como correcto.
- Las salvaguardas tienen tests. **No las debilites ni las quites**, y añade un
  test por cada salvaguarda nueva.
- Nada de datos reales en el repo: `example.com`, `*.htb` ficticios e IPs de
  documentación (192.0.2.x, 198.51.100.x, 203.0.113.x). `reports/` y `*.log`
  están en `.gitignore`.

## Git (innegociable)
- **Nunca** hagas commit, crees el repo en GitHub, hagas push ni cambies la
  visibilidad sin mi OK expreso. No publiques en PyPI.
- Commits **sin** `Co-Authored-By` ni ninguna mención a Claude o a una IA.
  El autor local de este repo es `SpromBash`.
- Mensajes en imperativo (`Add TLS prober`, `Fix CSP parser`).
- Antes de cada commit, enséñame `git status` y `git diff`, y revisa que no se
  cuelen secretos ni datos reales.

## Forma de trabajar
- Primero un plan; cambios pequeños, verificables y reversibles.
- Explícame qué haces y por qué, y qué comandos usas: quiero aprender.
- No afirmes que algo funciona sin comprobarlo. Si algo no se puede comprobar
  aquí (nmap, la auditoría local en un Linux real), dilo claramente.

## Pendiente de verificar en Kali
- **nmap `ssl-enum-ciphers`**: los fixtures `tests/fixtures/nmap-tls-*.xml` siguen la
  estructura del `@xmloutput` y del código del script, pero no salen de una ejecución
  real. Hay que capturar una salida real (`nmap -Pn -sT -p 443 --script
  ssl-enum-ciphers -oX - <lab>`), sustituir los fixtures y confirmar los nombres de
  protocolo (`tls.PROTOCOLS`) y de las suites TLS 1.3.
- La auditoría local en un Linux real: los tests usan un sistema de archivos en
  memoria (y `RealFS` sobre un árbol temporal en Windows, sin permisos reales). Falta
  ejecutarla en Kali (como usuario y como root), el test de enlaces simbólicos reales
  (en Windows se salta) y los caminos de `PermissionError` de `RealFS`.
- `sshd_config`: comparar el resultado con `sudo sshd -T` y confirmar si un `Match`
  dentro de un archivo incluido afecta a las líneas posteriores del principal (ahora
  se deja de leer opciones globales en cuanto aparece un `Match`).

## Comandos (Windows, desde la raíz)
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\pytest.exe -q
.\.venv\Scripts\pytest.exe --cov=config_audit --cov-branch --cov-report=term-missing
.\.venv\Scripts\mypy.exe
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\python.exe -m build ; .\.venv\Scripts\twine.exe check dist/*
```
Un cambio no está terminado hasta que pasan pytest, mypy y ruff.

## Convenciones técnicas
- `mypy --strict` (con `platform = "linux"`), sin `# type: ignore` injustificados.
- **Los tests nunca usan la red ni herramientas externas**: HTTP simulado,
  nmap simulado con su salida XML como fixture, sistema de archivos local
  inyectable. Excepción: servidores locales (127.0.0.1) levantados por el test.
- Herramientas externas: argv en lista, **nunca** `shell=True`; su salida es no
  fiable y se valida.
- Una comprobación que falla lanza `CheckError` y queda "no comprobada"; nunca
  tumba la auditoría. Los errores de usuario son `ConfigAuditError` con `exit_code`.
- YAML siempre con `yaml.safe_load`. Configuración validada estrictamente.
- La documentación tiene tests (`tests/test_docs.py`): cada comando y opción del
  README debe existir, los enlaces deben resolver y el número de reglas y la tabla
  de códigos de salida deben cuadrar con el código. Si cambias `rules.yaml`,
  regenera `docs/rules.md` con `config-audit rules --markdown -o docs/rules.md`.
- Finales de línea LF (`.gitattributes`). En scripts de Python en Windows,
  `Path.write_text()` escribe CRLF: usa el editor o `write_bytes`.
- Dependencias en tiempo de ejecución: typer, pyyaml, httpx, cryptography.
  Pregúntame antes de añadir otra.
