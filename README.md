# Ertpo External Attackers

**Plataforma local de simulación y análisis de incidentes de ciberseguridad (DFIR)**

## 1. Descripción del proyecto

**Ertpo External Attackers** es una aplicación web desarrollada en Python y Flask, orientada al entrenamiento en análisis forense digital y respuesta a incidentes (*Digital Forensics and Incident Response*, DFIR).

La plataforma permite trabajar con escenarios de correos electrónicos sintéticos para practicar la identificación de amenazas, evaluar decisiones durante una investigación y analizar los resultados obtenidos al finalizar cada ejercicio.

El sistema funciona completamente en un entorno local y utiliza una interfaz inspirada en los centros de operaciones de seguridad (SOC). Su diseño contempla seis niveles de dificultad, con restricciones de tiempo que van desde los 75 hasta los 165 segundos, según el nivel seleccionado.

El desarrollo toma como referencia los principios de respuesta a incidentes establecidos en **NIST SP 800-61**, incorporando actividades de análisis, toma de decisiones y revisión posterior al incidente.

## 2. Objetivo y alcance

El propósito de Ertpo External Attackers es proporcionar un entorno controlado en el que los usuarios puedan desarrollar y evaluar habilidades relacionadas con la detección y gestión de amenazas presentes en correos electrónicos.

La aplicación permite:

- Identificar correos potencialmente maliciosos.
- Examinar remitentes, dominios y contenido de mensajes.
- Aplicar comandos de investigación mediante una terminal integrada.
- Evaluar decisiones de clasificación y respuesta.
- Analizar los resultados de cada ronda.
- Revisar errores y situaciones de exposición a amenazas.
- Obtener métricas para evaluar el desempeño durante el ejercicio.

Los mensajes utilizados son sintéticos y están diseñados exclusivamente con fines educativos. No corresponden a comunicaciones reales ni representan necesariamente incidentes ocurridos.

## 3. Entorno de ejecución y seguridad

La aplicación está diseñada para funcionar exclusivamente en un entorno local, accesible mediante un navegador web.

Su funcionamiento se encuentra delimitado por las siguientes condiciones:

- No interactúa con el sistema operativo real del equipo.
- No envía correos electrónicos reales.
- No genera archivos ejecutables.
- No realiza solicitudes hacia servicios externos.
- No visita las direcciones URL que aparecen en los mensajes.
- El análisis de enlaces se limita al procesamiento del texto presentado en la simulación.

Estas restricciones permiten realizar ejercicios de análisis sin que las acciones del usuario produzcan efectos sobre sistemas externos.

La información de funcionamiento se almacena localmente en una base de datos SQLite, ubicada en `data/telemetry.db`.

## 4. Funcionalidades principales

### 4.1. Simulaciones

Esta sección permite iniciar ejercicios de análisis mediante escenarios individuales o campañas que combinan distintos tipos de mensajes.

Entre sus características se encuentran:

- Ejecución de escenarios individuales.
- Creación de campañas mixtas de hasta 50 mensajes.
- Uso de remitentes ficticios y dominios reservados.
- Configuración de la cantidad de amenazas aleatorias.
- Posibilidad de reemplazar la ronda anterior o conservarla al iniciar una nueva.

Los escenarios permiten trabajar con diferentes situaciones de seguridad y evaluar la capacidad de distinguir entre mensajes legítimos y potencialmente maliciosos.

### 4.2. Receptor

El receptor constituye el espacio principal de investigación. Desde esta sección, el usuario examina los mensajes y utiliza los comandos disponibles para determinar su clasificación.

La investigación se realiza sin revelar inicialmente la etiqueta real de cada mensaje, evitando que el usuario conozca la respuesta antes de completar el análisis.

Sus principales funcionalidades son:

- Consulta de información asociada a cada mensaje.
- Investigación mediante comandos en una terminal integrada.
- Revelación de la clasificación real para fines de auditoría.
- Interceptación de clics sobre enlaces.
- Evaluación educativa de las decisiones de interacción.
- Limpieza de la ronda actual.

**Control de clics y exposición:**

Los enlaces no conducen a sitios externos. Cuando el usuario realiza un clic, la aplicación intercepta la acción y presenta un veredicto educativo.

Si se produce un clic inseguro, el mensaje queda marcado como comprometido y bloqueado de forma irreversible durante esa ronda. Esto permite registrar la exposición y considerarla posteriormente en las métricas de evaluación.

### 4.3. Analítica

La sección de analítica se habilita una vez completada la totalidad de los mensajes de una ronda.

Su finalidad es entregar una visión general del desempeño y facilitar la revisión de las decisiones tomadas durante el ejercicio.

**Métricas de clasificación:**

- Aciertos y fallos de clasificación.
- Falsos positivos.
- Falsos negativos.
- Exposición a clics inseguros.

**Métricas de desempeño:**

- Precisión táctica.
- Tiempos de ejecución.
- Errores cometidos durante la investigación.
- Secuencias de acciones realizadas durante la ronda.

Las secuencias se registran mediante categorías de acciones anonimizadas. No se almacenan los comandos literales ejecutados ni la identidad personal del usuario como parte de esta telemetría.

**Debriefing posterior al incidente:**

La plataforma incorpora una revisión posterior al ejercicio (*debriefing*), que permite relacionar los resultados obtenidos con las fases de respuesta a incidentes descritas en NIST SP 800-61.

Esto facilita identificar decisiones acertadas, errores de clasificación y oportunidades de mejora en el proceso de investigación.

**Exportación de resultados:**

Los datos de analítica pueden exportarse en formatos CSV y JSON para su revisión y análisis posterior.

Las exportaciones contemplan medidas de seguridad, entre ellas:

- Escape de valores para prevenir la ejecución de fórmulas al abrir archivos CSV en aplicaciones de hojas de cálculo.
- Protección CSRF en las solicitudes `POST` utilizadas por las operaciones correspondientes.

## 5. Diseño de la simulación

La interfaz utiliza una estética inspirada en los entornos SOC, con una paleta visual basada en el color oscuro `#0B1220`.

El sistema contempla seis niveles de dificultad, cada uno con una restricción de tiempo específica dentro del rango de 75 a 165 segundos.

La interacción se desarrolla mediante una terminal integrada y un conjunto definido de comandos. Este enfoque busca mantener un flujo de trabajo ordenado, en el que cada decisión forme parte del proceso de investigación.

La estructura de los ejercicios permite evaluar tanto el resultado final como las acciones realizadas para llegar a una conclusión.

## 6. Tecnologías utilizadas

| Tecnología | Uso dentro del proyecto |
|---|---|
| Python 3.10 o superior | Lenguaje principal de desarrollo. |
| Flask | Framework para la aplicación web. |
| SQLite | Almacenamiento local de datos y telemetría. |
| HTML y CSS | Estructura y presentación de las vistas. |
| JavaScript | Interacciones de la interfaz. |
| Unittest | Ejecución de pruebas automatizadas. |

## 7. Estructura del proyecto

La organización general del repositorio es la siguiente:

```text
Ertpo-External-Attackers/
│
├── app.py
│
├── core/
│   └── emulator.py
│
├── data/
│   └── telemetry.db
│
├── static/
│
├── templates/
│
├── tests/
│
├── README.md
│
└── requirements.txt
```

**Descripción de los componentes:**

- `app.py`: punto de entrada de la aplicación Flask y gestión de sus rutas.
- `core/`: contiene los componentes centrales de la simulación. `emulator.py` proporciona la lógica de emulación utilizada por la aplicación.
- `data/`: directorio destinado al almacenamiento local de información. La base de datos `telemetry.db` se crea durante el primer arranque.
- `static/`: contiene los recursos estáticos de la interfaz, como hojas de estilo y archivos JavaScript.
- `templates/`: almacena las plantillas HTML utilizadas para representar las distintas vistas.
- `tests/`: contiene las pruebas automatizadas del proyecto.
- `requirements.txt`: especifica las dependencias necesarias para ejecutar la aplicación.

## 8. Requisitos previos

Para ejecutar el proyecto se necesita:

- Windows 10 o Windows 11.
- Python 3.10 o superior.
- PowerShell.
- Git, para clonar el repositorio.

## 9. Instalación y ejecución

### 9.1. Clonar el repositorio

Abrir PowerShell y ejecutar:

```powershell
git clone https://github.com/nicolasactrabajo/Ertpo-External-Attackers.git
```

Ingresar al directorio del proyecto:

```powershell
cd Ertpo-External-Attackers
```

### 9.2. Crear el entorno virtual

Crear un entorno virtual para mantener aisladas las dependencias del proyecto:

```powershell
py -m venv .venv
```

Activarlo:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 9.3. Instalar las dependencias

Con el entorno virtual activado, ejecutar:

```powershell
pip install -r requirements.txt
```

### 9.4. Configurar la clave de sesión

La aplicación utiliza la variable de entorno `ERTPO_SECRET_KEY` para establecer el secreto de las sesiones.

En PowerShell se puede definir mediante:

```powershell
$env:ERTPO_SECRET_KEY = "reemplazar-por-una-clave-segura"
```

Esta configuración corresponde a la sesión actual de PowerShell.

### 9.5. Iniciar la aplicación

Ejecutar:

```powershell
flask --app app run --debug
```

Una vez iniciada, la aplicación estará disponible en el navegador mediante la siguiente dirección:

```text
http://127.0.0.1:5000
```

La base de datos local `data/telemetry.db` se genera durante el primer arranque de la aplicación, por lo que no es necesario crearla manualmente.

Para finalizar la ejecución, detener el servidor desde PowerShell utilizando `Ctrl + C`.

## 10. Pruebas automatizadas

El proyecto incorpora pruebas automatizadas ubicadas en el directorio `tests/`.

Para ejecutarlas, utilizar:

```powershell
py -m unittest discover -s tests -v
```

Este comando permite descubrir y ejecutar las pruebas disponibles, mostrando en consola el resultado de cada una.

La ejecución de estas pruebas facilita comprobar el comportamiento de los componentes evaluados y detectar posibles errores durante el desarrollo.

## 11. Consideraciones de desarrollo

El proyecto mantiene una separación entre la lógica de emulación, las rutas de la aplicación, las vistas y el almacenamiento de información.

En particular, `core/emulator.py` constituye un componente central de la simulación y se considera de solo lectura para las tareas de documentación y mantenimiento que no requieran expresamente modificar su implementación.

Por lo tanto, las mejoras de interfaz, documentación y funcionalidades complementarias deben respetar su funcionamiento actual y evitar introducir cambios estructurales innecesarios en su lógica.

## 12. Referencias

- **NIST SP 800-61:** *Computer Security Incident Handling Guide*. National Institute of Standards and Technology. Documento de referencia para los procesos de respuesta y gestión de incidentes de seguridad.
- **Flask Documentation:** documentación oficial del framework utilizado para desarrollar la aplicación web.
- **Python Documentation:** documentación oficial del lenguaje y sus herramientas de ejecución y pruebas.

---

**Ertpo External Attackers**  
Plataforma local de entrenamiento y análisis DFIR.
