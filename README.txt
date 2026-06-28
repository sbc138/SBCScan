AUTENTICADOR DE LOGS DE SEGURIDAD - README

Este script permite analizar archivos de logs de autenticación tanto de sistemas Linux como de Windows, con el objetivo de detectar actividad sospechosa y posibles ataques de fuerza bruta.

FUNCIONALIDADES PRINCIPALES:
- Soporte para logs de autenticación de Linux (`/var/log/auth.log`) y eventos de seguridad de Windows (formato XML exportado desde el Visor de Eventos).
- Detección de:
  • Intentos fallidos de inicio de sesión
  • Usuarios o IPs sospechosas (por superar umbrales)
  • Ataques de fuerza bruta (por número elevado de errores)
  • Eventos de seguridad críticos (cuentas creadas/eliminadas, cambios de grupo, privilegios elevados, etc.)
- Permite definir un rango de fechas a analizar.
- Exporta resultados a archivos JSON y XML.
- Salida en consola en formato legible y con colores para facilitar la revisión.

USO:
Al ejecutar el script, el usuario debe indicar si desea analizar logs de Linux o Windows, proporcionar la ruta del archivo y el rango de fechas. El sistema generará un análisis detallado y preguntará si se desea exportar los resultados.