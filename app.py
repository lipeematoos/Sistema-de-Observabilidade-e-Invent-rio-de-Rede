"""
Aplicação Web para Observabilidade e Inventário de Rede
Backend Flask que executa o script de observabilidade e serve uma interface web.
"""

from flask import Flask, render_template, request, jsonify
import subprocess
import threading
import time
import sys
import os

app = Flask(__name__)

# Variáveis globais para armazenar resultados
resultados = {
    "status": "idle",
    "progress": [],
    "relatorio": "",
    "ativos": [],
    "interfaces": [],
    "topologia": [],
    "saude": [],
    "gargalos": []
}

"""
Aplicação Web para Observabilidade e Inventário de Rede
Backend Flask que executa o script de observabilidade e serve uma interface web.
"""

from flask import Flask, render_template, request, jsonify
import subprocess
import threading
import time
import sys
import os

app = Flask(__name__)

# Variáveis globais para armazenar resultados
resultados = {
    "status": "idle",
    "progress": [],
    "relatorio": "",
    "ativos": [],
    "interfaces": [],
    "topologia": [],
    "saude": [],
    "gargalos": []
}

def executar_observabilidade():
    """Executa o sistema de observabilidade usando subprocess."""
    global resultados
    resultados["status"] = "running"
    resultados["progress"] = []
    resultados["relatorio"] = ""

    try:
        # Executar o script Python diretamente
        python_exe = sys.executable
        script_path = os.path.join(os.path.dirname(__file__), 'observabilidade_rede.py')
        
        # Executar com timeout
        result = subprocess.run(
            [python_exe, script_path],
            capture_output=True,
            text=True,
            timeout=300,  # 5 minutos timeout
            cwd=os.path.dirname(__file__)
        )
        
        # Capturar saída
        relatorio = result.stdout
        if result.stderr:
            relatorio += "\nERROS:\n" + result.stderr
            
        resultados["relatorio"] = relatorio
        resultados["status"] = "completed"

    except subprocess.TimeoutExpired:
        resultados["status"] = "error"
        resultados["relatorio"] = "Erro: Timeout na execução (5 minutos)"
    except Exception as e:
        resultados["status"] = "error"
        resultados["relatorio"] = f"Erro: {str(e)}"
        resultados["relatorio"] = f"Erro: {str(e)}"
    finally:
        sys.stdout = old_stdout

@app.route('/')
def index():
    """Página principal."""
    return render_template('index.html')

@app.route('/executar', methods=['POST'])
def executar():
    """Endpoint para executar a observabilidade."""
    if resultados["status"] == "running":
        return jsonify({"status": "running", "message": "Execução já em andamento"})

    # Iniciar execução em thread separada
    thread = threading.Thread(target=executar_observabilidade)
    thread.daemon = True
    thread.start()

    return jsonify({"status": "started", "message": "Execução iniciada"})

@app.route('/status')
def status():
    """Endpoint para verificar status da execução."""
    return jsonify({
        "status": resultados["status"],
        "progress": resultados["progress"],
        "relatorio": resultados["relatorio"]
    })

if __name__ == '__main__':
    app.run(debug=True, host='127.0.0.1', port=5000)