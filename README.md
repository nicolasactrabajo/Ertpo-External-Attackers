# Ertpo External Attackers

Aplicación local de formación para observar cómo una bandeja puede clasificar
correos sintéticos. No envía mensajes, no crea archivos ejecutables y nunca
visita los enlaces que muestra: el análisis de URL se limita a procesar texto.

## Requisitos y ejecución

Se recomienda Python 3.10 o posterior.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
flask --app app run --debug
```

Abre `http://127.0.0.1:5000`. La base `data/telemetry.db` se crea en el primer
arranque. Para cambiar el secreto de sesión, define `ERTPO_SECRET_KEY` en el
entorno antes de iniciar Flask.

## Vistas

- **Simulaciones:** los escenarios individuales generan un único mensaje con
  asunto, contenido formal y remitente ficticio según el contexto elegido. Las
  campañas mixtas comparten el selector de contexto y generan hasta 50 mensajes
  con remitentes de instituciones ficticias y una cantidad configurable de
  amenazas aleatorias. Por defecto, una nueva simulación reemplaza la ronda
  anterior; se puede desactivar el reemplazo en el formulario.
- **Receptor:** investiga sin ver la etiqueta real; puede revelar la auditoría
  o pulsar enlaces interceptados para recibir un veredicto educativo. También
  permite limpiar la ronda. Un clic inseguro fija el mensaje como comprometido
  y bloqueado, y no puede revertirse como seguro ni liberarse. Los clics se
  registran, pero nunca abren destinos externos.
- **Analítica:** se habilita cuando se respondieron todos los mensajes de la
  ronda. Muestra aciertos, fallos, amenazas detectadas, falsos positivos y
  negativos, exposición a clics inseguros y gráficos locales; permite exportar
  CSV o JSON una vez desbloqueada. También resume por nivel los intentos de
  contención, su tiempo, precisión táctica y errores. Las secuencias registran
  solo categorías de acciones, sin guardar los comandos escritos ni asociar
  identidad personal; el envío permanece en la aplicación local y protegido
  por CSRF. Los intentos pueden descargarse como CSV anonimizado con escape de
  fórmulas, y la guía de respuesta vincula cada escenario con fases de
  referencia de NIST SP 800-61.

Todos los POST requieren el token CSRF de la sesión. Las direcciones de ejemplo
usan dominios reservados y no se realizan solicitudes de red.

## Pruebas

```powershell
py -m unittest discover -s tests -v
```
