"""!
@file app.py
@brief Aplicación web de SecureDev (Versión Mitigada y Segura).
@details Se aplicó sanitización de caracteres HTML mediante markupsafe.escape
         y cabeceras de seguridad HTTP para mitigar XSS Reflejado (CWE-79).
"""
from flask import Flask, request, make_response
from markupsafe import escape

app = Flask(__name__)

@app.route('/')
def index():
    """!
    @brief Ruta principal de la aplicación con mitigación XSS.
    @return Response Respuesta HTTP con entrada escapada y cabeceras de seguridad.
    @note MITIGACIÓN (CWE-79): Uso de escape() para neutralizar etiquetas <script>.
    """
    user_input = request.args.get('input', '')
    safe_input = escape(user_input)
    response = make_response(f'<h1>{safe_input}</h1>')
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    return response

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)