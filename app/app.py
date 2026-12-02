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
    app,
    key_func=get_remote_address,
    default_limits=["15 per minute"]
)

@app.errorhandler(429)
def ratelimit_handler(e):
    app.logger.warning(f"INCIDENTE BLOQUEADO (HTTP 429) desde IP {get_remote_address()}: {e.description}")
    return make_response("<h1>429 Too Many Requests - Bloqueado por politica de seguridad</h1>", 429)

@app.route('/')
def index():
    user_input = request.args.get('input', '')
    if "<script>" in user_input.lower():
        app.logger.warning(f"INTENTO DE XSS DETECTADO Y NEUTRALIZADO desde {get_remote_address()}: {user_input}")
    safe_input = escape(user_input)
    response = make_response(f'<h1>{safe_input}</h1>')
    response.headers['Content-Security-Policy'] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cross-Origin-Embedder-Policy'] = 'require-corp'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    return response

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)