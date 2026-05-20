"""
Traduce descripciones técnicas de CVE a español coloquial mediante
coincidencia de patrones sobre la descripción original en inglés.
"""

import re

_CATEGORIES = [
    {
        "id": "rce",
        "title": "Ejecución Remota de Código (RCE)",
        "keywords": [
            "remote code execution", "arbitrary code", "execute arbitrary",
            "code execution", "run arbitrary", "remote command execution",
        ],
        "plain": (
            "Este fallo permite que un atacante <b>ejecute cualquier programa</b> "
            "en el sistema afectado directamente desde internet, sin necesitar "
            "acceso físico ni contraseña. Es como si alguien pudiera usar tu "
            "ordenador a distancia y hacer lo que quiera con él."
        ),
        "plain_text": (
            "Este fallo permite que un atacante ejecute cualquier programa en el "
            "sistema afectado directamente desde internet, sin necesitar acceso "
            "físico ni contraseña."
        ),
        "impact": "Compromiso total del sistema",
        "action": "Aplica el parche del fabricante de inmediato. Si no existe, aísla el servicio de la red.",
        "color": "danger",
    },
    {
        "id": "sqli",
        "title": "Inyección SQL",
        "keywords": [
            "sql injection", "sql query", "database query", "sql statement",
            "unsanitized sql", "blind sql",
        ],
        "plain": (
            "Un atacante puede <b>manipular la base de datos</b> del sistema "
            "escribiendo código malicioso donde se espera texto normal (como en "
            "un formulario de búsqueda). Puede leer todos los datos, modificarlos "
            "o incluso borrar toda la información almacenada."
        ),
        "plain_text": (
            "Un atacante puede manipular la base de datos escribiendo código "
            "malicioso en formularios o URLs, permitiéndole leer, modificar o "
            "borrar información privada."
        ),
        "impact": "Robo o destrucción de datos",
        "action": "Actualiza la aplicación. Verifica que no haya datos sensibles expuestos.",
        "color": "danger",
    },
    {
        "id": "xss",
        "title": "Cross-Site Scripting (XSS)",
        "keywords": [
            "cross-site scripting", "xss", "javascript injection",
            "html injection", "script tag", "<script",
        ],
        "plain": (
            "Esta vulnerabilidad permite <b>inyectar código JavaScript</b> "
            "malicioso en páginas web que otros usuarios visitan. El atacante "
            "puede robar cookies de sesión, credenciales o redirigir a sitios falsos."
        ),
        "plain_text": (
            "Esta vulnerabilidad permite inyectar código JavaScript malicioso "
            "en páginas web que otros usuarios visitan, permitiendo robar "
            "información sensible."
        ),
        "impact": "Robo de sesiones y credenciales",
        "action": "Escapa toda entrada de usuario antes de mostrarla en HTML.",
        "color": "warning",
    },
    {
        "id": "authbypass",
        "title": "Omisión de Autenticación",
        "keywords": [
            "bypass authentication", "authentication bypass", "privilege escalation",
            "unauthorized access", "gain access", "without proper authentication",
        ],
        "plain": (
            "Un atacante puede <b>acceder a áreas protegidas</b> del sistema "
            "sin necesidad de introducir usuario y contraseña válidos. Es como "
            "entrar a una casa sin tener las llaves."
        ),
        "plain_text": (
            "Un atacante puede acceder a áreas protegidas del sistema sin "
            "necesidad de credenciales válidas."
        ),
        "impact": "Acceso no autorizado a funciones",
        "action": "Implementa verificación de sesión en todos los endpoints.",
        "color": "danger",
    },
    {
        "id": "infodisc",
        "title": "Divulgación de Información",
        "keywords": [
            "information disclosure", "information exposure", "sensitive information",
            "data exposure", "read sensitive", "unintended information",
        ],
        "plain": (
            "El sistema <b>expone información sensible</b> que no debería ser "
            "visible: rutas internas, versiones de software, configuraciones "
            "o datos de usuarios."
        ),
        "plain_text": (
            "El sistema expone información sensible que no debería ser visible "
            "como rutas internas, versiones o datos de usuarios."
        ),
        "impact": "Exposición de datos confidenciales",
        "action": "Configura el servidor para no mostrar mensajes de error detallados.",
        "color": "info",
    },
    {
        "id": "csrf",
        "title": "Falsificación de Solicitud en Cruz (CSRF)",
        "keywords": [
            "csrf", "cross-site request forgery", "session fixation",
            "forged request", "unauthorized request",
        ],
        "plain": (
            "Un atacante puede <b>obligar a un usuario</b> a realizar acciones "
            "no deseadas en una web donde está autenticado (como cambiar su "
            "contraseña o realizar transferencias) sin que el usuario lo note."
        ),
        "plain_text": (
            "Un atacante puede obligar a un usuario autenticado a realizar "
            "acciones no deseadas en una web sin su consentimiento."
        ),
        "impact": "Acciones no autorizadas en nombre del usuario",
        "action": "Implementa tokens CSRF en todos los formularios.",
        "color": "warning",
    },
    {
        "id": "ssrf",
        "title": "Falsificación de Solicitud del Lado del Servidor (SSRF)",
        "keywords": [
            "ssrf", "server-side request forgery", "internal service",
            "access internal", "make request",
        ],
        "plain": (
            "Esta flaw permite que un atacante haga que el servidor "
            "<b>realice peticiones a sistemas internos</b> que no deberían "
            "ser accesibles desde internet (bases de datos, paneles de admin)."
        ),
        "plain_text": (
            "Esta vulnerabilidad permite que el servidor realice peticiones "
            "a sistemas internos no expuestos a internet."
        ),
        "impact": "Acceso a servicios internos",
        "action": "Valida y filtra todas las URLs que el servidor puede solicitar.",
        "color": "danger",
    },
    {
        "id": "path traversal",
        "title": "Recorrido de Ruta (Path Traversal)",
        "keywords": [
            "path traversal", "directory traversal", "../", "dot dot",
            "file inclusion", "local file inclusion",
        ],
        "plain": (
            "Un atacante puede <b>acceder a archivos fuera</b> del directorio "
            "permitido usando rutas como \"../../etc/passwd\". Puede leer "
            "configuraciones, claves o cualquier archivo del sistema."
        ),
        "plain_text": (
            "Un atacante puede acceder a archivos fuera del directorio "
            "permitido usando rutas relativas como ../../"
        ),
        "impact": "Lectura de archivos sensibles del sistema",
        "action": "Valida y sanitiza todas las rutas de archivo.",
        "color": "danger",
    },
    {
        "id": "dos",
        "title": "Denegación de Servicio (DoS)",
        "keywords": [
            "denial of service", "dos", "resource exhaustion", "crash",
            "unavailable", "outage", "hang", "infinite loop",
        ],
        "plain": (
            "Esta vulnerabilidad permite que un atacante <b>colapse el sistema</b> "
            "o lo haga muy lento, haciendo que deje de responder a usuarios legítimos."
        ),
        "plain_text": (
            "Esta vulnerabilidad permite que un atacante colapse el sistema "
            "o lo haga dejar de responder."
        ),
        "impact": "Indisponibilidad del servicio",
        "action": "Implementa límites de tasa y validación de entrada.",
        "color": "secondary",
    },
    {
        "id": "weakcrypt",
        "title": "Cifrado Débil",
        "keywords": [
            "weak encryption", "weak cipher", "insecure cipher", "broken crypto",
            "md5", "sha1", "rc4", "des",
        ],
        "plain": (
            "El sistema usa <b>algoritmos de cifrado obsoletos</b> o demasiado "
            "débiles para proteger datos sensibles. Un atacante puede descifrar "
            "la información interceptada."
        ),
        "plain_text": (
            "El sistema usa algoritmos de cifrado obsoletos que pueden ser "
            "descifrados por atacantes."
        ),
        "impact": "Compromiso de datos cifrados",
        "action": "Actualiza a AES-256 o algoritmos actuales.",
        "color": "warning",
    },
    {
        "id": "defaultcreds",
        "title": "Credenciales por Defecto",
        "keywords": [
            "default credentials", "default password", "default username",
            "no password", "empty password", "admin admin",
        ],
        "plain": (
            "El sistema usa <b>contraseñas de fábrica</b> que son bien conocidas "
            "y no han sido cambiadas. Cualquiera que busque puede encontrar "
            "estas credenciales en internet y acceder al sistema."
        ),
        "plain_text": (
            "El sistema usa contraseñas de fábrica que son bien conocidas "
            "y no han sido cambiadas."
        ),
        "impact": "Acceso no autorizado trivial",
        "action": "Cambia todas las credenciales por defecto inmediatamente.",
        "color": "danger",
    },
    {
        "id": "buffer overflow",
        "title": "Desbordamiento de Búfer",
        "keywords": [
            "buffer overflow", "stack overflow", "heap overflow",
            "memory corruption", "write what where",
        ],
        "plain": (
            "Esta vulnerabilidad permite que un atacante <b>escriba más allá</b> "
            "de la memoria asignada, potencialmente ejecutando código malicioso "
            "o causando comportamientos inesperados."
        ),
        "plain_text": (
            "Esta vulnerabilidad permite escribir más allá de la memoria "
            "asignada, potencialmente ejecutando código malicioso."
        ),
        "impact": "Ejecución de código arbitrario",
        "action": "Usa lenguajes con gestión segura de memoria o valida límites.",
        "color": "danger",
    },
    {
        "id": "mitm",
        "title": "Ataque Man-in-the-Middle",
        "keywords": [
            "man-in-the-middle", "mitm", "intercept", "eavesdrop",
            "sniffing", "network sniffing",
        ],
        "plain": (
            "Un atacante en la misma red puede <b>interceptar la comunicación</b> "
            "entre el usuario y el servidor, viendo o modificando los datos "
            "intercambiados (contraseñas, datos personales)."
        ),
        "plain_text": (
            "Un atacante puede interceptar la comunicación entre usuario "
            "y servidor, viendo o modificando datos."
        ),
        "impact": "Robo o manipulación de datos en tránsito",
        "action": "Implementa TLS en todas las comunicaciones.",
        "color": "warning",
    },
    {
        "id": "upload",
        "title": "Subida de Archivos Peligrosa",
        "keywords": [
            "file upload", "unrestricted file upload", "malicious file",
            "upload executable", "php file", "web shell",
        ],
        "plain": (
            "El sistema permite <b>subir archivos ejecutables</b> (como scripts "
            "PHP o executables) que luego pueden ser ejecutados por el servidor, "
            "dando control total al atacante."
        ),
        "plain_text": (
            "El sistema permite subir archivos ejecutables que pueden ser "
            "ejecutados por el servidor, dando control al atacante."
        ),
        "impact": "Ejecución remota de código",
        "action": "Solo permite extensiones seguras y guarda fuera del webroot.",
        "color": "danger",
    },
    {
        "id": "privEsc",
        "title": "Escalada de Privilegios",
        "keywords": [
            "privilege escalation", "privilege", "root", "admin",
            "gain privileges", "elevate privileges",
        ],
        "plain": (
            "Un atacante con acceso limitado puede <b>elevar sus privilegios</b> "
            "hasta convertirse en administrador o root, teniendo control total "
            "del sistema."
        ),
        "plain_text": (
            "Un atacante con acceso limitado puede elevarse a administrador "
            "o root del sistema."
        ),
        "impact": "Control total del sistema",
        "action": "Aplica principio de mínimo privilegio.",
        "color": "danger",
    },
]


def explain(cve_description: str) -> dict:
    """
    Analiza una descripción de CVE y devuelve un diccionario con:
    - title: título de la categoría encontrada
    - plain: explicación en español coloquial (HTML)
    - plain_text: versión sin HTML
    - impact: impacto esperado
    - action: acción recomendada
    - color: clase Bootstrap para badges
    - matched: booleano indicando si se encontró categoría
    """
    if not cve_description:
        return _default_explain()

    desc_lower = cve_description.lower()

    for cat in _CATEGORIES:
        for kw in cat["keywords"]:
            if kw.lower() in desc_lower:
                return {
                    "title": cat["title"],
                    "plain": cat["plain"],
                    "plain_text": cat["plain_text"],
                    "impact": cat["impact"],
                    "action": cat["action"],
                    "color": cat["color"],
                    "matched": True,
                }

    return _default_explain()


def _default_explain() -> dict:
    return {
        "title": "Vulnerabilidad Genérica",
        "plain": (
            "Esta vulnerabilidad tiene un impacto que depende del contexto "
            "específico del sistema afectado. Se recomienda investigar "
            "detenidamente la descripción completa del CVE."
        ),
        "plain_text": (
            "Esta vulnerabilidad tiene un impacto que depende del contexto "
            "específico del sistema afectado."
        ),
        "impact": "Variable según contexto",
        "action": "Revisa la descripción completa del CVE y consulta fuentes oficiales.",
        "color": "secondary",
        "matched": False,
    }


def severity_label(cvss: float) -> str:
    """Devuelve una etiqueta de severidad basada en el score CVSS."""
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"