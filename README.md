# ByteMe — Plataforma de Pentesting Continuo

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-lightgrey)](https://flask.palletsprojects.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)](LICENSE)

ByteMe es una plataforma web de pentesting continuo de código abierto. Permite
escanear hosts y redes con Nmap, correlacionar los servicios detectados con CVEs
de la base de datos NVD (NIST), y programar escaneos automáticos periódicos. Los
resultados se presentan en un dashboard web y se pueden exportar como informes PDF.

---

## Características

- **Escaneo Nmap** automatizado con detección de servicios y versiones (`-sV -sC`)
- **Correlación NVD**: búsqueda de CVEs en la API 2.0 del NIST para cada servicio detectado
- **Explicador de vulnerabilidades**: traduce las descripciones técnicas de CVE al español
  mediante un motor de reglas con 15 categorías (RCE, SQLi, XSS, DoS, etc.)
- **Scheduler**: escaneos automáticos periódicos configurables (APScheduler)
- **Dashboard web**: gráficos de distribución de severidad y puertos abiertos por objetivo
- **Informes PDF**: exportación de resultados completos o por escaneo (ReportLab)
- **Detección de privilegios**: usa SYN scan (`-sS`) con privilegios de administrador
  o TCP-connect scan (`-sT`) sin ellos
- **Interfaz oscura**: Bootstrap 5.3 con tema oscuro (cian #00d4ff / morado #8b5cf6)

---

## Requisitos

| Componente | Versión mínima |
|------------|----------------|
| Python     | 3.11           |
| Nmap       | 7.90           |
| Windows    | 10 / 11        |

> ByteMe está diseñado para Windows. El escáner usa
> `ctypes.windll.shell32.IsUserAnAdmin()` para detectar privilegios de administrador.

---

## Instalación

### 1. Instalar Nmap

Descarga el instalador desde [nmap.org](https://nmap.org/download.html) y ejecuta
la instalación estándar. Por defecto se instala en
`C:\Program Files (x86)\Nmap\nmap.exe`.

Si lo instalas en otra ruta, configura la variable de entorno `NMAP_PATH` antes de
ejecutar ByteMe (ver sección [Configuración](#configuración)).

### 2. Clonar el repositorio

```cmd
git clone https://github.com/TU_USUARIO/ByteMe.git
cd ByteMe
```

### 3. Crear un entorno virtual e instalar dependencias

```cmd
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### 4. Ejecutar la aplicación

```cmd
python app.py
```

Abre el navegador en `http://localhost:5000`.

La primera ejecución crea automáticamente la base de datos SQLite (`byteme.db`) y
el directorio `reports/` para los informes PDF.

> **Nota sobre privilegios**: para usar SYN scan (`-sS`), más preciso, ejecuta
> la aplicación desde un símbolo del sistema con permisos de administrador.
> Sin permisos de administrador se usa TCP-connect scan (`-sT`), que también funciona.

---

## Configuración

Todas las constantes se centralizan en `config.py`. Las más relevantes se pueden
sobreescribir con variables de entorno:

| Variable de entorno | Descripción | Valor por defecto |
|---------------------|-------------|-------------------|
| `NMAP_PATH` | Ruta al ejecutable de Nmap | `C:\Program Files (x86)\Nmap\nmap.exe` |
| `BYTEME_SECRET` | Clave secreta de Flask (sesiones) | `byteme-dev-secret-change-in-prod` |

**En producción**, establece `BYTEME_SECRET` con un valor aleatorio seguro:

```cmd
set BYTEME_SECRET=tu-clave-secreta-aqui
python app.py
```

---

## Estructura del proyecto

```
ByteMe/
├── app.py              # Aplicación Flask (11 rutas)
├── config.py           # Constantes globales
├── database.py         # Capa de persistencia SQLite (5 tablas)
├── scanner.py          # Integración con Nmap + correlación NVD
├── nvd.py              # Cliente API NVD 2.0
├── vulnexplainer.py    # Motor de explicación de CVEs en español
├── scheduler.py        # Escaneos automáticos (APScheduler)
├── pdf_report.py       # Generador de informes PDF (ReportLab)
├── requirements.txt    # Dependencias Python
├── templates/          # Plantillas Jinja2
│   ├── base.html
│   ├── index.html      # Dashboard
│   ├── targets.html    # Gestión de objetivos
│   ├── scans.html      # Historial de escaneos
│   ├── scan_detail.html
│   ├── vulnerabilities.html
│   └── report.html     # Centro de informes PDF
└── static/
    └── css/
        └── byteme.css  # Tema oscuro
```

---

## Uso básico

1. **Añadir un objetivo**: ve a *Objetivos* → introduce una IP, hostname o URL.
2. **Lanzar un escaneo**: pulsa el botón *Escanear* junto al objetivo.
   El escaneo se ejecuta en segundo plano; consulta el historial para ver el estado.
3. **Ver resultados**: en *Escaneos* → *Ver detalle* se muestran los puertos abiertos
   y las vulnerabilidades detectadas con su explicación en español.
4. **Programar escaneos automáticos**: en el dashboard, activa el scheduler
   e indica el intervalo en horas.
5. **Exportar informe PDF**: desde *Informes* descarga un resumen completo o
   el informe de un escaneo concreto.

---

## Limitaciones conocidas

- La API pública de NVD tiene un límite de 5 peticiones cada 30 segundos sin clave
  de API. ByteMe aplica una pausa fija de 6,5 segundos entre peticiones para
  respetarlo. Si dispones de una clave NVD puedes reducir este valor en `config.py`.
- El ejecutable de Nmap debe estar instalado en el sistema; ByteMe no lo incluye.
- Solo funciona en Windows (dependencia de `ctypes.windll` para la detección de
  privilegios).

---

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).
