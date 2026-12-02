"""!
@file app.py
@brief Aplicación web de SecureDev (Versión Mitigada y Endurecida).
@details Mitiga XSS Reflejado/DOM (CWE-79) con markupsafe.escape y aplica las
         cabeceras de seguridad recomendadas por OWASP ZAP.
"""
from flask import Flask, request, make_response
from markupsafe import escape

app = Flask(__name__)

@app.route('/')
def index():
    """!
    @brief Ruta principal con sanitización XSS y cabeceras HTTP seguras.
    @return Response Respuesta HTTP endurecida.
    @note MITIGACIÓN (CWE-79 / CWE-693 / CWE-1021 / CWE-497): Escapado de entrada
          y políticas estrictas de contenido, origen, caché y marco.
    """
    user_input = request.args.get('input', '')
    safe_input = escape(user_input)
    response = make_response(f'<h1>{safe_input}</h1>')
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cross-Origin-Embedder-Policy'] = 'require-corp'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate'
    response.headers['Server'] = 'SecureDev'
    return response

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)