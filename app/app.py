"""!
@file app.py
@brief Aplicación web de SecureDev con mitigación XSS, cabeceras HTTP,
       monitorización Prometheus y respuesta activa (Rate Limiting).
"""
import logging
from flask import Flask, request, make_response
from markupsafe import escape
from prometheus_flask_exporter import PrometheusMetrics
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

logging.basicConfig(level=logging.INFO)
app = Flask(__name__)
metrics = PrometheusMetrics(app)

# Acción de respuesta ante incidentes: limitar a 15 peticiones por minuto por IP
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["15 per minute"]
)


@limiter.request_filter
def exempt_metrics():
    """!
    @brief Exime /metrics del límite de tasa.
    @return bool True si la petición es el scrape de Prometheus.
    @note Evita que el raspado de Prometheus consuma la cuota y reciba HTTP 429.
    """
    return request.path == "/metrics"


@app.after_request
def add_security_headers(response):
    """!
    @brief Aplica las cabeceras de seguridad a TODAS las respuestas.
    @param response Respuesta HTTP saliente (200, 404, 429, etc.).
    @return Response Respuesta con cabeceras de seguridad.
    @note MITIGACIÓN (CWE-693, CWE-1021, CWE-497): cubre las alertas de OWASP ZAP
          en todas las rutas, no solo en '/'.
    """
    response.headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cross-Origin-Embedder-Policy'] = 'require-corp'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    response.headers['Server'] = 'SecureDev'
    return response


@app.errorhandler(429)
def ratelimit_handler(e):
    """!
    @brief Respuesta ante exceso de peticiones.
    @return Response HTTP 429 y registro del incidente en logs para auditoría.
    """
    app.logger.warning(f"INCIDENTE BLOQUEADO (HTTP 429) desde IP {get_remote_address()}: {e.description}")
    return make_response("<h1>429 Too Many Requests - Bloqueado por politica de seguridad</h1>", 429)


@app.route('/')
def index():
    """!
    @brief Ruta principal de la aplicación con mitigación XSS.
    @return Response Respuesta HTTP con entrada escapada.
    @note MITIGACIÓN (CWE-79): Uso de escape() para neutralizar etiquetas <script>.
    @note MITIGACIÓN (CWE-117): la entrada se registra con !r para evitar inyección en logs.
    """
    user_input = request.args.get('input', '')
    if "<script>" in user_input.lower():
        app.logger.warning(f"INTENTO DE XSS DETECTADO Y NEUTRALIZADO desde {get_remote_address()}: {user_input!r}")
    safe_input = escape(user_input)
    return make_response(f'<h1>{safe_input}</h1>')


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000) 