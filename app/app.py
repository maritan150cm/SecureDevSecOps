"""!
@file app.py
@brief Aplicación web inicial de SecureDev (Versión Vulnerable - Línea Base).
@details Contiene una ruta principal que refleja entrada de usuario sin sanitizar (XSS Reflejado).
"""
from flask import Flask, request

app = Flask(__name__)

@app.route('/')
def index():
    """!
    @brief Ruta principal de la aplicación.
    @return str HTML renderizado directamente con el parámetro 'input'.
    @warning VULNERABILIDAD (CWE-79): La entrada del usuario se inserta sin escapado.
    """
    user_input = request.args.get('input', '')
    return f'<h1>{user_input}</h1>'

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)