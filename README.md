Actúa como un ingeniero de software y redactor técnico especializado en documentación de proyectos de ciberseguridad y tesis de grado.

Tu tarea es redactar una versión mejorada, clara, bien estructurada y fácil de leer del archivo `README.md` para el proyecto **Ertpo External Attackers** (repositorio `https://github.com/nicolasactrabajo/Ertpo-External-Attackers.git`).

Contexto y reglas obligatorias del proyecto:
1. Es una aplicación web local en Python/Flask para entrenamiento y análisis en DFIR (respuesta a incidentes) y clasificación de correos sintéticos.
2. Opera 100 % en entorno local, en navegador, sin interacción con el sistema operativo real del host, sin enviar correos reales, sin crear archivos ejecutables y sin realizar solicitudes de red externas ni visitar URLs mostradas (el análisis de enlaces se limita a procesar texto).
3. Mantiene estética tipo SOC (`#0B1220`), 6 niveles con restricciones de tiempo alineadas a NIST SP 800-61 (entre 75 s y 165 s) y flujo estricto por terminal/comandos.
4. `core/emulator.py` es de solo lectura: NO proponer ni asumir cambios estructurales sobre su lógica central.
5. Las vistas y funcionalidades incluyen:
   - **Simulaciones:** escenarios individuales y campañas mixtas (hasta 50 mensajes) con remitentes ficticios, dominios reservados y cantidad configurable de amenazas aleatorias, con opción de reemplazar o conservar la ronda anterior.
   - **Receptor:** investigación sin revelar la etiqueta real, revelación de auditoría, clics interceptados con veredicto educativo (un clic inseguro marca el mensaje como comprometido y bloqueado de forma irreversible, sin abrir destinos externos) y limpieza de ronda.
   - **Analítica:** se habilita al completar toda la ronda; muestra métricas de clasificación (aciertos, fallos, falsos positivos/negativos, exposición a clics inseguros), métricas de precisión táctica, tiempos, errores y secuencias anonimizadas por categoría de acción (sin guardar comandos literales ni identidad personal), *debriefing* post-incidente vinculado a fases de NIST SP 800-61 y exportación segura en CSV/JSON con escape anti-fórmulas y protección CSRF en peticiones `POST`.
6. Requisitos y ejecución en Windows/PowerShell:
   - Python 3.10 o superior.
   - Comandos exactos:
     `py -m venv .venv`
     `.\.venv\Scripts\Activate.ps1`
     `pip install -r requirements.txt`
     `flask --app app run --debug`
   - URL local: `http://127.0.0.1:5000`.
   - Base local `data/telemetry.db` creada en el primer arranque y variable de entorno `ERTPO_SECRET_KEY` para el secreto de sesión.
7. Pruebas automatizadas:
   - `py -m unittest discover -s tests -v`
8. Estructura de carpetas presente en el proyecto:
   - `app.py`, `core/`, `data/`, `static/`, `templates/`, `tests/`, `README.md`, `requirements.txt`.

Instrucciones de redacción:
- Escribe en español claro, preciso y profesional, apto para acompañar un trabajo de tesis sin sonar inflado ni inventar funciones que no existan.
- Usa encabezados, viñetas breves y bloques de código bien formateados para que sea fácil de leer de un vistazo.
- Evita párrafos largos y densos; prioriza la claridad técnica y la trazabilidad con el código.
- Entrega únicamente el contenido final listo para copiar en `README.md`.
